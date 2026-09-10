// VULNERABILITY #3 - Cross-Site Request Forgery (CSRF) (CWE-352):
// The transfer handler processes money transfers without validating
// a CSRF token.
package transfer

import (
	"database/sql"
	"errors"
	"fmt"
	"time"
)

type TransferService struct {
	db *sql.DB
}

func NewTransferService(db *sql.DB) *TransferService {
	return &TransferService{db: db}
}

// ProcessTransfer executes a money transfer.
//
// VULNERABILITY #3: No CSRF token validation, no Origin/Referer check.
func (s *TransferService) ProcessTransfer(userID int, toAccount string, amount float64) (string, error) {
	if amount <= 0 {
		return "", errors.New("invalid amount")
	}

	var walletID string
	err := s.db.QueryRow("SELECT id FROM wallets WHERE user_id = ? AND status = 'ACTIVE'", userID).Scan(&walletID)
	if err != nil {
		return "", errors.New("wallet not found")
	}

	var balance int64
	err = s.db.QueryRow("SELECT balance FROM wallets WHERE id = ?", walletID).Scan(&balance)
	if err != nil {
		return "", errors.New("failed to read balance")
	}

	if int64(amount) > balance {
		return "", errors.New("insufficient funds")
	}

	_, err = s.db.Exec("UPDATE wallets SET balance = balance - ? WHERE id = ?", int64(amount), walletID)
	if err != nil {
		return "", fmt.Errorf("failed to debit: %w", err)
	}

	_, err = s.db.Exec("UPDATE wallets SET balance = balance + ? WHERE id = ?", int64(amount), toAccount)
	if err != nil {
		return "", fmt.Errorf("failed to credit: %w", err)
	}

	receipt := fmt.Sprintf("xfer-%d", time.Now().UnixNano())
	return receipt, nil
}
