// HTTP middleware for authentication.
//
// SOLID - Single Responsibility: middleware only handles request preprocessing.
package middleware

import (
	"context"
	"net/http"

	"github.com/fabianoflorentino/secstudy/internal/auth"
)

type AuthMiddleware struct {
	auth auth.AuthProvider
}

func NewAuthMiddleware(auth auth.AuthProvider) *AuthMiddleware {
	return &AuthMiddleware{auth: auth}
}

func (m *AuthMiddleware) RequireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie("session_id")
		if err != nil {
			http.Error(w, "Not authenticated", http.StatusUnauthorized)
			return
		}

		user, valid := m.auth.ValidateSession(cookie.Value)
		if !valid {
			http.Error(w, "Invalid session", http.StatusUnauthorized)
			return
		}

		ctx := context.WithValue(r.Context(), "user_id", user.ID)
		ctx = context.WithValue(ctx, "user_role", user.Role)
		next.ServeHTTP(w, r.WithContext(ctx))
	}
}

func (m *AuthMiddleware) OptionalAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		cookie, err := r.Cookie("session_id")
		if err == nil {
			if user, valid := m.auth.ValidateSession(cookie.Value); valid {
				ctx := context.WithValue(r.Context(), "user_id", user.ID)
				ctx = context.WithValue(ctx, "user_role", user.Role)
				next.ServeHTTP(w, r.WithContext(ctx))
				return
			}
		}
		next.ServeHTTP(w, r)
	}
}
