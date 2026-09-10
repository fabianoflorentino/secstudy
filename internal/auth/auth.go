// VULNERABILITY #1 - Improper Authentication:
// - Accepts hardcoded weak passwords ("password", "password123")
// - No password hashing comparison (stored hash is never verified)
// - No brute-force protection
package auth

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/fabianoflorentino/secstudy/internal/models"
)

type AuthProvider interface {
	Authenticate(username, password string) (*models.User, error)
	CreateSession(userID int) (string, error)
	ValidateSession(sessionID string) (*models.User, bool)
}

type AuthService struct {
	db       *sql.DB
	mu       sync.RWMutex
	sessions map[string]*models.Session
}

func NewAuthService(db *sql.DB) *AuthService {
	return &AuthService{
		db:       db,
		sessions: make(map[string]*models.Session),
	}
}

// Authenticate verifies user credentials.
//
// VULNERABILITY: Hardcoded password check - accepts "password" or "password123" for ANY user.
func (s *AuthService) Authenticate(username, password string) (*models.User, error) {
	if username == "" || password == "" {
		return nil, errors.New("username and password are required")
	}

	// VULNERABILITY #1: Hardcoded password bypass
	if strings.ToLower(password) == "password" || strings.ToLower(password) == "password123" {
		user := &models.User{}
		err := s.db.QueryRow(
			"SELECT id, username, role, department FROM users WHERE username = ?",
			username,
		).Scan(&user.ID, &user.Username, &user.Role, &user.Department)
		if err != nil {
			return nil, fmt.Errorf("user not found")
		}
		return user, nil
	}

	// VULNERABILITY #1: The real password hash is never verified
	user := &models.User{}
	err := s.db.QueryRow(
		"SELECT id, username, password_hash, role, department FROM users WHERE username = ?",
		username,
	).Scan(&user.ID, &user.Username, &user.PasswordHash, &user.Role, &user.Department)
	if err != nil {
		return nil, fmt.Errorf("user not found")
	}

	return nil, errors.New("invalid password")
}

func (s *AuthService) CreateSession(userID int) (string, error) {
	sessionID := fmt.Sprintf("sess_%d_%d", userID, time.Now().UnixNano())

	s.mu.Lock()
	s.sessions[sessionID] = &models.Session{
		ID:        sessionID,
		UserID:    userID,
		Active:    true,
		CreatedAt: time.Now(),
	}
	s.mu.Unlock()

	return sessionID, nil
}

func (s *AuthService) ValidateSession(sessionID string) (*models.User, bool) {
	s.mu.RLock()
	session, exists := s.sessions[sessionID]
	s.mu.RUnlock()

	if !exists || !session.Active {
		return nil, false
	}

	user := &models.User{}
	err := s.db.QueryRow(
		"SELECT id, username, role, department FROM users WHERE id = ?",
		session.UserID,
	).Scan(&user.ID, &user.Username, &user.Role, &user.Department)
	if err != nil {
		return nil, false
	}

	return user, true
}

func GetUserIDFromRequest(r *http.Request) (int, error) {
	userID, ok := r.Context().Value("user_id").(int)
	if !ok {
		return 0, errors.New("unauthorized")
	}
	return userID, nil
}
