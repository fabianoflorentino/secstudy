package wallet

import (
	"database/sql"
	"sync"
	"testing"

	"github.com/fabianoflorentino/secstudy/internal/database"
)

func testDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		t.Fatalf("failed to open test db: %v", err)
	}
	if err := database.RunMigrations(db); err != nil {
		t.Fatalf("failed to run migrations: %v", err)
	}
	if err := database.SeedData(db); err != nil {
		t.Fatalf("failed to seed data: %v", err)
	}
	return db
}

func TestVuln02_ConcurrentDoubleSpend(t *testing.T) {
	db := testDB(t)
	defer db.Close()

	w := NewWalletService(db)
	loadAmount := int64(5000)
	payAmount := int64(6000)

	var wg sync.WaitGroup
	var mu sync.Mutex
	successCount := 0
	var firstErr error

	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := w.LoadAndPay("wallet_user1", "merchant_race", loadAmount, payAmount)
			mu.Lock()
			if err == nil {
				successCount++
			} else if firstErr == nil {
				firstErr = err
			}
			mu.Unlock()
		}()
	}
	wg.Wait()

	balance, _ := w.GetBalance("wallet_user1")
	t.Logf("Successful operations: %d, Final balance: %d", successCount, balance)

	if successCount > 1 {
		t.Logf("VULNERABILITY #2 CONFIRMED: %d operations succeeded (expected max 1)", successCount)
		t.Logf("Double-spend: paid %d * %d = %d from initial balance of 10000",
			successCount, payAmount, int64(successCount)*payAmount)
	} else {
		t.Log("Race condition not triggered in this run (try with more goroutines)")
	}
}

func TestVuln02_SequentialCorrectBehavior(t *testing.T) {
	db := testDB(t)
	defer db.Close()

	w := NewWalletService(db)

	_, err := w.LoadAndPay("wallet_user1", "m1", 5000, 3000)
	if err != nil {
		t.Fatalf("first request failed: %v", err)
	}

	_, err = w.LoadAndPay("wallet_user1", "m2", 5000, 20000)
	if err == nil {
		t.Fatal("BUG: Second request should have failed")
	}

	t.Log("Sequential requests work correctly - race condition requires concurrency")
}
