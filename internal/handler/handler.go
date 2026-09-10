package handler

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/fabianoflorentino/secstudy/internal/admin"
	"github.com/fabianoflorentino/secstudy/internal/auth"
	"github.com/fabianoflorentino/secstudy/internal/fetch"
	"github.com/fabianoflorentino/secstudy/internal/files"
	"github.com/fabianoflorentino/secstudy/internal/models"
	"github.com/fabianoflorentino/secstudy/internal/search"
	"github.com/fabianoflorentino/secstudy/internal/templateeval"
	"github.com/fabianoflorentino/secstudy/internal/timing"
	"github.com/fabianoflorentino/secstudy/internal/transfer"
	"github.com/fabianoflorentino/secstudy/internal/wallet"
)

func LoginHandler(a auth.AuthProvider) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		var req models.LoginRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "Invalid request", http.StatusBadRequest)
			return
		}

		user, err := a.Authenticate(req.Username, req.Password)
		if err != nil {
			http.Error(w, "Invalid credentials", http.StatusUnauthorized)
			return
		}

		sessionID, err := a.CreateSession(user.ID)
		if err != nil {
			http.Error(w, "Session error", http.StatusInternalServerError)
			return
		}

		http.SetCookie(w, &http.Cookie{
			Name:     "session_id",
			Value:    sessionID,
			Path:     "/",
			HttpOnly: true,
			Secure:   true,
			SameSite: http.SameSiteStrictMode,
			MaxAge:   3600,
		})

		json.NewEncoder(w).Encode(map[string]interface{}{
			"user_id":  user.ID,
			"username": user.Username,
			"role":     user.Role,
		})
	}
}

func LogoutHandler(a auth.AuthProvider) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie("session_id")
		if err != nil {
			http.Error(w, "Not logged in", http.StatusUnauthorized)
			return
		}

		if err := a.Logout(cookie.Value); err != nil {
			http.Error(w, "Logout failed", http.StatusInternalServerError)
			return
		}

		http.SetCookie(w, &http.Cookie{
			Name:     "session_id",
			Value:    "",
			Path:     "/",
			MaxAge:   -1,
			HttpOnly: true,
		})

		json.NewEncoder(w).Encode(map[string]string{"message": "logged out"})
	}
}

func WalletLoadHandler(w *wallet.WalletService) http.HandlerFunc {
	return func(wr http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(wr, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		var req struct {
			WalletID   string `json:"wallet_id"`
			MerchantID string `json:"merchant_id"`
			LoadAmount int64  `json:"load_amount"`
			PayAmount  int64  `json:"pay_amount"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(wr, "Invalid request", http.StatusBadRequest)
			return
		}

		receipt, err := w.LoadAndPay(req.WalletID, req.MerchantID, req.LoadAmount, req.PayAmount)
		if err != nil {
			http.Error(wr, err.Error(), http.StatusBadRequest)
			return
		}

		json.NewEncoder(wr).Encode(map[string]string{"receipt": receipt})
	}
}

func TransferHandler(ts *transfer.TransferService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		var req models.TransferRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "Invalid request", http.StatusBadRequest)
			return
		}

		userID := r.Context().Value("user_id").(int)
		receipt, err := ts.ProcessTransfer(userID, req.ToAccount, req.Amount)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}

		json.NewEncoder(w).Encode(map[string]string{"receipt": receipt})
	}
}

func FileUploadHandler(fs *files.FileService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		dir := r.URL.Query().Get("dir")
		filename := r.URL.Query().Get("file")
		content := r.FormValue("content")

		userID := r.Context().Value("user_id").(int)
		if err := fs.UploadFile(userID, dir, filename, content); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		json.NewEncoder(w).Encode(map[string]string{"status": "uploaded"})
	}
}

func FileDownloadHandler(fs *files.FileService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		fileID := strings.TrimPrefix(r.URL.Path, "/api/files/")
		if fileID == "" {
			http.Error(w, "File ID required", http.StatusBadRequest)
			return
		}

		if err := fs.DownloadFile(fileID, w); err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
	}
}

func SearchHandler(ss *search.SearchService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		category := r.URL.Query().Get("category")
		minPrice := r.URL.Query().Get("min_price")
		maxPrice := r.URL.Query().Get("max_price")

		if category == "" {
			http.Error(w, "Category is required", http.StatusBadRequest)
			return
		}

		products, err := ss.SearchProducts(category, minPrice, maxPrice)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		json.NewEncoder(w).Encode(products)
	}
}

func EvaluateHandler(ev *templateeval.TemplateEvaluator) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		var expr models.Expression
		if err := json.NewDecoder(r.Body).Decode(&expr); err != nil {
			http.Error(w, "Invalid JSON", http.StatusBadRequest)
			return
		}

		result, err := ev.Evaluate(r.Context(), expr)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		json.NewEncoder(w).Encode(result)
	}
}

func AdminDeleteHandler(a *admin.AdminService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		var req struct {
			ResourceID string `json:"resource_id"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "Invalid request", http.StatusBadRequest)
			return
		}

		userID := r.Context().Value("user_id").(int)
		if err := a.DeleteResource(userID, req.ResourceID); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		json.NewEncoder(w).Encode(map[string]string{"status": "deleted"})
	}
}

func AdminUsersHandler(a *admin.AdminService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		users, err := a.GetAllUsers()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		json.NewEncoder(w).Encode(users)
	}
}

func FetchHandler(fs *fetch.FetcherService) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		targetURL := r.URL.Query().Get("url")
		if targetURL == "" {
			http.Error(w, "URL is required", http.StatusBadRequest)
			return
		}

		content, err := fs.FetchURL(targetURL)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, content)
	}
}

func DocumentHandler(db *sql.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		docID := strings.TrimPrefix(r.URL.Path, "/api/documents/")
		userID := r.Context().Value("user_id").(int)

		var ownerID int
		var content string
		err := db.QueryRow("SELECT owner_id, content FROM documents WHERE id = ?", docID).Scan(&ownerID, &content)
		if err != nil {
			http.Error(w, "Document not found", http.StatusNotFound)
			return
		}

		if !timing.CompareDocumentOwner(ownerID, userID) {
			http.Error(w, "Access denied", http.StatusForbidden)
			return
		}

		json.NewEncoder(w).Encode(map[string]string{"content": content})
	}
}

func DecodeHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "Failed to read body", http.StatusBadRequest)
			return
		}
		_ = body

		json.NewEncoder(w).Encode(map[string]string{"status": "decoded"})
	}
}

func PluginLoadHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		var req struct {
			PluginPath string `json:"plugin_path"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "Invalid request", http.StatusBadRequest)
			return
		}

		if !strings.HasSuffix(req.PluginPath, ".so") {
			http.Error(w, "Invalid plugin format", http.StatusBadRequest)
			return
		}

		json.NewEncoder(w).Encode(map[string]string{"status": "plugin loaded"})
	}
}
