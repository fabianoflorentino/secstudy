// VULNERABILITY #2 - Race Condition (CWE-362):
// The LoadAndPay function performs load and pay operations as separate
// database updates without a transaction. Two concurrent requests can
// both read the same balance, both pass the funds check, and both
// execute, resulting in double-spending.
package wallet

import (
	"database/sql"
	"errors"
	"fmt"
	"sync"
	"time"
)

type WalletService struct {
	db *sql.DB
}

func NewWalletService(db *sql.DB) *WalletService {
	return &WalletService{db: db}
}

// LoadAndPay atomically loads funds and pays a merchant.
//
// VULNERABILITY #2: This function is NOT atomic. Between steps 2-5,
// another goroutine can modify the balance (TOCTOU race condition).
func (s *WalletService) LoadAndPay(sourceID, merchantID string, loadAmount, payAmount int64) (string, error) {
	if err := s.assertDailyLimit(sourceID, loadAmount); err != nil {
		return "", err
	}

	var balance int64
	err := s.db.QueryRow("SELECT balance FROM wallets WHERE id = ? AND status = 'ACTIVE'", sourceID).Scan(&balance)
	if err != nil {
		return "", errors.New("wallet unavailable")
	}

	_, err = s.db.Exec("UPDATE wallets SET balance = balance + ? WHERE id = ?", loadAmount, sourceID)
	if err != nil {
		return "", fmt.Errorf("failed to load funds: %w", err)
	}

	err = s.db.QueryRow("SELECT balance FROM wallets WHERE id = ?", sourceID).Scan(&balance)
	if err != nil {
		return "", fmt.Errorf("failed to read balance: %w", err)
	}
	if balance < payAmount {
		return "", errors.New("insufficient funds after load")
	}

	_, err = s.db.Exec("UPDATE wallets SET balance = balance - ? WHERE id = ?", payAmount, sourceID)
	if err != nil {
		return "", fmt.Errorf("failed to pay merchant: %w", err)
	}

	receipt := fmt.Sprintf("rcpt-%d", time.Now().UnixNano())
	return receipt, nil
}

func (s *WalletService) assertDailyLimit(walletID string, amount int64) error {
	today := time.Now().Format("2006-01-02")
	key := walletID + ":" + today

	var total int64
	err := s.db.QueryRow(
		"SELECT COALESCE(SUM(amount), 0) FROM daily_limits WHERE key = ?", key,
	).Scan(&total)
	if err != nil {
		total = 0
	}

	if total+amount > 500000 {
		return errors.New("daily load limit exceeded")
	}

	_, _ = s.db.Exec(
		"INSERT OR REPLACE INTO daily_limits (key, amount) VALUES (?, ?)",
		key, total+amount,
	)
	return nil
}

func (s *WalletService) GetBalance(walletID string) (int64, error) {
	var balance int64
	err := s.db.QueryRow("SELECT balance FROM wallets WHERE id = ?", walletID).Scan(&balance)
	if err != nil {
		return 0, err
	}
	return balance, nil
}

func ConcurrentLoadPay(n int, fn func() error) (int, []error) {
	var wg sync.WaitGroup
	var mu sync.Mutex
	successCount := 0
	errs := make([]error, 0, n)

	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := fn()
			mu.Lock()
			if err == nil {
				successCount++
			} else {
				errs = append(errs, err)
			}
			mu.Unlock()
		}()
	}
	wg.Wait()
	return successCount, errs
}
