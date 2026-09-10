// VULNERABILITY #12 - Security Misconfiguration (Database):
// - SSLMode is set to "disable" (no encryption in transit)
// - Database credentials are hardcoded (should use secrets manager)
// - Connection string exposes password in potential log output
package database

import (
	"database/sql"
	"fmt"
	"log"

	_ "github.com/mattn/go-sqlite3"
)

type DBConfig struct {
	Host         string
	Port         int
	User         string
	Password     string // BUG: plain text password in config
	DBName       string
	MaxOpenConns int
	MaxIdleConns int
	SSLMode      string // BUG: "disable" means no encryption
}

func DefaultConfig() DBConfig {
	return DBConfig{
		Host:         "localhost",
		Port:         5432,
		User:         "admin",
		Password:     "super_secret_password_123", // BUG: hardcoded credential
		DBName:       "security_vulns",
		MaxOpenConns: 25,
		MaxIdleConns: 5,
		SSLMode:      "disable", // BUG: no TLS for database connection
	}
}

func InitDB(dbPath string) (*sql.DB, error) {
	db, err := sql.Open("sqlite3", dbPath+"?_journal_mode=WAL")
	if err != nil {
		return nil, fmt.Errorf("failed to open database: %w", err)
	}

	if err := RunMigrations(db); err != nil {
		return nil, fmt.Errorf("failed to run migrations: %w", err)
	}

	log.Println("[DB] Database initialized successfully")
	return db, nil
}

func RunMigrations(db *sql.DB) error {
	queries := []string{
		`CREATE TABLE IF NOT EXISTS users (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			username TEXT UNIQUE NOT NULL,
			password_hash TEXT NOT NULL,
			role TEXT NOT NULL DEFAULT 'user',
			department TEXT DEFAULT ''
		)`,
		`CREATE TABLE IF NOT EXISTS wallets (
			id TEXT PRIMARY KEY,
			user_id INTEGER NOT NULL,
			balance INTEGER NOT NULL DEFAULT 0,
			status TEXT NOT NULL DEFAULT 'ACTIVE',
			FOREIGN KEY (user_id) REFERENCES users(id)
		)`,
		`CREATE TABLE IF NOT EXISTS products (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			name TEXT NOT NULL,
			description TEXT,
			category TEXT,
			price REAL,
			stock INTEGER DEFAULT 0
		)`,
		`CREATE TABLE IF NOT EXISTS files (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			name TEXT NOT NULL,
			owner_id INTEGER NOT NULL,
			path TEXT NOT NULL,
			size INTEGER DEFAULT 0
		)`,
		`CREATE TABLE IF NOT EXISTS documents (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			owner_id INTEGER NOT NULL,
			content TEXT NOT NULL,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP
		)`,
	}

	for _, q := range queries {
		if _, err := db.Exec(q); err != nil {
			return fmt.Errorf("migration failed: %w", err)
		}
	}
	return nil
}

func SeedData(db *sql.DB) error {
	users := []struct {
		username, hash, role, dept string
	}{
		{"admin", "$2a$10$fakehashadmin1234567890", "admin", "Information Security"},
		{"analyst", "$2a$10$fakehashanalyst1234567", "analyst", "Risk Management"},
		{"user1", "$2a$10$fakehashuser1pass123456", "user", "Operations"},
	}

	for _, u := range users {
		_, err := db.Exec(
			"INSERT OR IGNORE INTO users (username, password_hash, role, department) VALUES (?, ?, ?, ?)",
			u.username, u.hash, u.role, u.dept,
		)
		if err != nil {
			return err
		}
	}

	wallets := []struct{ id, userID, balance string }{
		{"wallet_admin", "1", "100000"},
		{"wallet_analyst", "2", "50000"},
		{"wallet_user1", "3", "10000"},
	}
	for _, w := range wallets {
		_, _ = db.Exec("INSERT OR IGNORE INTO wallets (id, user_id, balance, status) VALUES (?, ?, ?, 'ACTIVE')",
			w.id, w.userID, w.balance)
	}

	products := []struct {
		name, desc, cat string
		price, stock    float64
	}{
		{"Laptop Pro", "High-end development laptop", "Electronics", 2499.99, 50},
		{"Security Camera", "IP-based security camera", "Electronics", 199.99, 200},
		{"Desk Chair", "Ergonomic office chair", "Furniture", 449.99, 75},
		{"Monitor 27\"", "4K IPS display", "Electronics", 599.99, 100},
		{"Standing Desk", "Electric adjustable desk", "Furniture", 899.99, 30},
	}
	for _, p := range products {
		_, _ = db.Exec("INSERT OR IGNORE INTO products (name, description, category, price, stock) VALUES (?, ?, ?, ?, ?)",
			p.name, p.desc, p.cat, p.price, int(p.stock))
	}

	files := []struct {
		name    string
		ownerID int
		path    string
	}{
		{"report.pdf", 1, "/data/files/report.pdf"},
		{"image.jpg", 2, "/data/files/image.jpg"},
		{"secret.doc", 1, "/data/files/secret.doc"},
	}
	for _, f := range files {
		_, _ = db.Exec("INSERT OR IGNORE INTO files (name, owner_id, path, size) VALUES (?, ?, ?, 1024)",
			f.name, f.ownerID, f.path)
	}

	docs := []struct {
		ownerID int
		content string
	}{
		{1, "Confidential security audit report for Q4 2025"},
		{2, "Risk assessment analysis for new product line"},
		{3, "Daily operations summary"},
	}
	for _, d := range docs {
		_, _ = db.Exec("INSERT OR IGNORE INTO documents (owner_id, content) VALUES (?, ?)",
			d.ownerID, d.content)
	}

	log.Println("[DB] Seed data loaded")
	return nil
}
