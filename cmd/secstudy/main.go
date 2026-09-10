// Security Vulnerabilities PoC - REST API
//
// This project demonstrates 15 security vulnerabilities commonly found
// in web applications, organized as a single cohesive REST API.
//
// VULNERABILITIES:
//
//	#1  - Improper Authentication (hardcoded passwords)
//	#2  - Race Condition (concurrent wallet operations)
//	#3  - Cross-Site Request Forgery (missing CSRF tokens)
//	#4  - Deserialization of Untrusted Data (gob without limits)
//	#5  - Path Traversal (unsanitized file paths)
//	#6  - Improper Session Invalidation (session not deleted)
//	#7  - Broken Access Control (no ownership check)
//	#8  - Code Injection (user-defined template functions)
//	#9  - SQL Injection (string concatenation in queries)
//	#10 - Timing Attack / Insecure Design (non-constant-time comparison)
//	#11 - Insufficient Logging (no audit trail)
//	#12 - Security Misconfiguration (hardcoded DB credentials)
//	#13 - Server-Side Request Forgery (no URL validation)
//	#14 - Software and Data Integrity Failures (documented in deps)
//	#15 - Vulnerable and Outdated Components (documented in go.mod)
//
// Run: go run ./cmd/secstudy (starts server on :8080)
// Test: go test -v ./...
package main

import (
	"log"
	"net/http"
	"os"

	"github.com/fabianoflorentino/secstudy/internal/admin"
	"github.com/fabianoflorentino/secstudy/internal/auth"
	"github.com/fabianoflorentino/secstudy/internal/database"
	"github.com/fabianoflorentino/secstudy/internal/fetch"
	"github.com/fabianoflorentino/secstudy/internal/files"
	"github.com/fabianoflorentino/secstudy/internal/handler"
	"github.com/fabianoflorentino/secstudy/internal/middleware"
	"github.com/fabianoflorentino/secstudy/internal/search"
	"github.com/fabianoflorentino/secstudy/internal/templateeval"
	"github.com/fabianoflorentino/secstudy/internal/transfer"
	"github.com/fabianoflorentino/secstudy/internal/wallet"
)

func main() {
	db, err := database.InitDB("./security_vulns.db")
	if err != nil {
		log.Fatalf("Failed to initialize database: %v", err)
	}
	defer db.Close()

	config := database.DefaultConfig()
	log.Printf("[CONFIG] Connecting to %s:%d as %s (SSL: %s)",
		config.Host, config.Port, config.User, config.SSLMode)

	if err := database.SeedData(db); err != nil {
		log.Fatalf("Failed to seed data: %v", err)
	}

	authSvc := auth.NewAuthService(db)
	walletSvc := wallet.NewWalletService(db)
	fileSvc := files.NewFileService(db, "./uploads")
	searchSvc := search.NewSearchService(db)
	transferSvc := transfer.NewTransferService(db)
	evaluator := templateeval.NewTemplateEvaluator()
	adminSvc := admin.NewAdminService(db, log.New(os.Stdout, "[ADMIN] ", log.LstdFlags))
	fetcher := fetch.NewFetcherService()
	mw := middleware.NewAuthMiddleware(authSvc)

	mux := http.NewServeMux()

	mux.HandleFunc("/api/login", handler.LoginHandler(authSvc))
	mux.HandleFunc("/api/logout", handler.LogoutHandler(authSvc))

	mux.HandleFunc("/api/wallet/load", mw.RequireAuth(handler.WalletLoadHandler(walletSvc)))
	mux.HandleFunc("/api/transfer", mw.RequireAuth(handler.TransferHandler(transferSvc)))
	mux.HandleFunc("/api/files/upload", mw.RequireAuth(handler.FileUploadHandler(fileSvc)))
	mux.HandleFunc("/api/files/", mw.RequireAuth(handler.FileDownloadHandler(fileSvc)))
	mux.HandleFunc("/api/search", handler.SearchHandler(searchSvc))
	mux.HandleFunc("/api/evaluate", handler.EvaluateHandler(evaluator))
	mux.HandleFunc("/api/admin/delete", mw.RequireAuth(handler.AdminDeleteHandler(adminSvc)))
	mux.HandleFunc("/api/admin/users", mw.RequireAuth(handler.AdminUsersHandler(adminSvc)))
	mux.HandleFunc("/api/fetch", handler.FetchHandler(fetcher))
	mux.HandleFunc("/api/documents/", handler.DocumentHandler(db))

	mux.HandleFunc("/api/decode", handler.DecodeHandler())
	mux.HandleFunc("/api/plugin", handler.PluginLoadHandler())

	log.Println("[SERVER] Starting on :8080")
	log.Println("[SERVER] Vulnerable endpoints:")
	log.Println("  POST /api/login          - #1  Improper Authentication")
	log.Println("  POST /api/wallet/load    - #2  Race Condition")
	log.Println("  POST /api/transfer       - #3  CSRF")
	log.Println("  POST /api/decode         - #4  Deserialization")
	log.Println("  POST /api/files/upload   - #5  Path Traversal")
	log.Println("  POST /api/logout         - #6  Session Invalidation")
	log.Println("  GET  /api/files/{id}     - #7  Broken Access Control")
	log.Println("  POST /api/evaluate       - #8  Code Injection")
	log.Println("  GET  /api/search         - #9  SQL Injection")
	log.Println("  POST /api/documents/{id} - #10 Timing Attack")
	log.Println("  POST /api/admin/delete   - #11 Insufficient Logging")
	log.Println("  GET  /api/fetch          - #13 SSRF")
	log.Println("  POST /api/plugin         - #14 Data Integrity")

	if err := http.ListenAndServe(":8080", mux); err != nil {
		log.Fatalf("Server failed: %v", err)
	}
}

func init() {
	log.SetFlags(log.Ldate | log.Ltime | log.Lshortfile)
}
