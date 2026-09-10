package models

import "time"

type User struct {
	ID           int    `json:"id"`
	Username     string `json:"username"`
	PasswordHash string `json:"-"`
	Role         string `json:"role"`
	Department   string `json:"department"`
}

type Wallet struct {
	ID      string `json:"id"`
	UserID  int    `json:"user_id"`
	Balance int64  `json:"balance"`
	Status  string `json:"status"`
}

type Product struct {
	ID          int     `json:"id"`
	Name        string  `json:"name"`
	Description string  `json:"description"`
	Category    string  `json:"category"`
	Price       float64 `json:"price"`
	Stock       int     `json:"stock"`
}

type FileRecord struct {
	ID      int    `json:"id"`
	Name    string `json:"name"`
	OwnerID int    `json:"owner_id"`
	Path    string `json:"path"`
	Size    int64  `json:"size"`
}

type Session struct {
	ID        string    `json:"id"`
	UserID    int       `json:"user_id"`
	Active    bool      `json:"active"`
	CreatedAt time.Time `json:"created_at"`
}

type LoginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type TransferRequest struct {
	ToAccount string  `json:"to_account"`
	Amount    float64 `json:"amount"`
}

type Expression struct {
	Template   string            `json:"template"`
	Variables  map[string]string `json:"variables"`
	FuncDefs   map[string]string `json:"funcs,omitempty"`
	TimeoutSec int               `json:"timeout_sec"`
}

type EvalResult struct {
	Output   string `json:"output"`
	Error    string `json:"error,omitempty"`
	Duration int64  `json:"duration_ms"`
}
