# Vulnerability #2 — Race Condition

## Identification

| Field | Value |
|---|---|
| **CWE** | CWE-362 — Shared Resource Manipulation (Race Condition) / TOCTOU |
| **Severity** | **High** (double-spend / financial inconsistency) |
| **Project file** | `internal/wallet/wallet.go` |
| **Function** | `LoadAndPay` — lines 28–59 |
| **Endpoint** | `POST /api/wallet/load` → `WalletLoadHandler` (`internal/handler/handler.go:91`) |
| **Related test** | `internal/wallet/wallet_test.go:26` (`TestVuln02_ConcurrentDoubleSpend`) |

---

## 1. What it is

A **race condition** happens when two or more goroutines access and modify the
same data concurrently without synchronization, producing unpredictable results.
In the **TOCTOU** variant (*Time Of Check, Time Of Use*), the program checks a
condition and only later uses the value, but the state changes between the check
and the use.

The `LoadAndPay` function performs **multiple operations on the wallet balance**
as separate steps, without a transaction or lock:

1. Checks the daily limit (`assertDailyLimit`).
2. Retrieves the wallet (`SELECT balance`).
3. Adds funds (`UPDATE ... SET balance = balance + ?`).
4. Re-reads the balance.
5. Subtracts the payment (`UPDATE ... SET balance = balance - ?`).

Two concurrent calls can pass the same checks and execute **twice**, resulting
in a **double-spend** (duplicate spend).

---

## 2. Impact

- **Double-spend:** the same balance is used twice (load and pay two transactions
  with insufficient credit).
- **Financial inconsistency:** balances diverge from the real value.
- **Daily limit bypass:** `assertDailyLimit` is also non-atomic
  (`internal/wallet/wallet.go:61-82`) and can be bypassed through concurrency.

---

## 3. Vulnerable Code (in the project)

`internal/wallet/wallet.go:28-59`:

```go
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
```

The problem is the **`SELECT` + `UPDATE` sequence without atomicity**: between
the steps, another goroutine can modify the balance.

---

## 4. How to Fix

### 4.1 Wrap everything in a transaction

Run the operations inside a **single database transaction** (`BEGIN` /
`COMMIT`). With `database/sql`:

```go
func (s *WalletService) LoadAndPay(sourceID, merchantID string, loadAmount, payAmount int64) (string, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return "", err
	}
	defer tx.Rollback()

	if err := s.assertDailyLimitTx(tx, sourceID, loadAmount); err != nil {
		return "", err
	}

	var balance int64
	if err := tx.QueryRow(
		"SELECT balance FROM wallets WHERE id = ? AND status = 'ACTIVE'", sourceID,
	).Scan(&balance); err != nil {
		return "", errors.New("wallet unavailable")
	}

	if _, err := tx.Exec("UPDATE wallets SET balance = balance + ? WHERE id = ?", loadAmount, sourceID); err != nil {
		return "", fmt.Errorf("failed to load funds: %w", err)
	}

	if err := tx.QueryRow("SELECT balance FROM wallets WHERE id = ?", sourceID).Scan(&balance); err != nil {
		return "", fmt.Errorf("failed to read balance: %w", err)
	}
	if balance < payAmount {
		return "", errors.New("insufficient funds after load")
	}

	if _, err := tx.Exec("UPDATE wallets SET balance = balance - ? WHERE id = ?", payAmount, sourceID); err != nil {
		return "", fmt.Errorf("failed to pay merchant: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return "", fmt.Errorf("failed to commit: %w", err)
	}

	return fmt.Sprintf("rcpt-%d", time.Now().UnixNano()), nil
}
```

> For databases such as PostgreSQL/MySQL, also consider
> `SELECT ... FOR UPDATE` to lock the row during the read inside the transaction.

### 4.2 Alternative: per-wallet mutex

If the state lives in memory, protect the operation with `sync.Mutex` (or `RWMutex`):

```go
s.mu.Lock()
defer s.mu.Unlock()
// ... verification and update operations ...
```

### 4.3 Rule of thumb

- Never rely on **read → decide → write** without atomicity for
  financial/accounting data.
- Run the tests with `go test -race ./...` to detect races.