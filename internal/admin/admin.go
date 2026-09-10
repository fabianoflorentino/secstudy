// VULNERABILITY #11 - Insufficient Logging (CWE-778):
// Privileged operations are executed without adequate audit logging.
package admin

import (
	"database/sql"
	"errors"
	"fmt"
	"log"

	"github.com/fabianoflorentino/secstudy/internal/models"
)

type AdminService struct {
	db     *sql.DB
	logger *log.Logger
}

func NewAdminService(db *sql.DB, logger *log.Logger) *AdminService {
	return &AdminService{db: db, logger: logger}
}

// DeleteResource deletes a resource by ID.
//
// VULNERABILITY #11: No audit logging of who performed the deletion.
func (s *AdminService) DeleteResource(userID int, resourceID string) error {
	_, err := s.db.Exec("DELETE FROM products WHERE id = ?", resourceID)
	if err != nil {
		return fmt.Errorf("failed to delete resource: %w", err)
	}
	return nil
}

// ModifyResource modifies a resource's details.
//
// VULNERABILITY #11: No audit logging for modifications.
func (s *AdminService) ModifyResource(userID int, resourceID, field, value string) error {
	query := fmt.Sprintf("UPDATE products SET %s = ? WHERE id = ?", field)
	_, err := s.db.Exec(query, value, resourceID)
	if err != nil {
		return fmt.Errorf("failed to modify resource: %w", err)
	}
	return nil
}

// ElevateUserRole changes a user's role.
//
// VULNERABILITY #11: Role elevation without audit logging.
func (s *AdminService) ElevateUserRole(adminID, targetUserID int, newRole string) error {
	if newRole != "admin" && newRole != "analyst" && newRole != "user" {
		return errors.New("invalid role")
	}

	_, err := s.db.Exec("UPDATE users SET role = ? WHERE id = ?", newRole, targetUserID)
	if err != nil {
		return fmt.Errorf("failed to elevate user: %w", err)
	}

	s.logger.Printf("User %d role changed to %s", targetUserID, newRole)
	return nil
}

func (s *AdminService) GetAllUsers() ([]models.User, error) {
	rows, err := s.db.Query("SELECT id, username, role, department FROM users")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var users []models.User
	for rows.Next() {
		var u models.User
		if err := rows.Scan(&u.ID, &u.Username, &u.Role, &u.Department); err != nil {
			return nil, err
		}
		users = append(users, u)
	}
	return users, nil
}
