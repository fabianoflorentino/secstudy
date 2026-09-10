package search

import (
	"database/sql"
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

func TestVuln09_SQLInjection_Category(t *testing.T) {
	db := testDB(t)
	defer db.Close()

	svc := NewSearchService(db)

	injectedCategory := "' OR '1'='1"
	products, err := svc.SearchProducts(injectedCategory, "", "")
	if err != nil {
		t.Fatalf("search failed: %v", err)
	}

	seededCount := 5
	if len(products) >= seededCount {
		t.Logf("VULNERABILITY #9 CONFIRMED: SQL injection returned %d products (expected %d for a single category)",
			len(products), seededCount)
		for _, p := range products {
			t.Logf("  - %s (category: %s, price: %.2f)", p.Name, p.Category, p.Price)
		}
	} else {
		t.Logf("Injection returned %d products (injection may not have worked with this DB)", len(products))
	}
}

func TestVuln09_SQLInjection_MinPrice(t *testing.T) {
	db := testDB(t)
	defer db.Close()

	svc := NewSearchService(db)

	injectedMin := "0 OR 1=1"
	products, err := svc.SearchProducts("Electronics", injectedMin, "")
	if err != nil {
		t.Fatalf("search failed: %v", err)
	}

	t.Logf("Search with injected minPrice returned %d products", len(products))
	if len(products) > 3 {
		t.Logf("VULNERABILITY #9 CONFIRMED: Injection in price filter returned extra products")
	}
}

func TestVuln09_SafeSearchWorks(t *testing.T) {
	db := testDB(t)
	defer db.Close()

	svc := NewSearchService(db)

	minP := 200.0
	products, err := svc.SearchProductsSafe("Electronics", &minP, nil)
	if err != nil {
		t.Fatalf("safe search failed: %v", err)
	}

	for _, p := range products {
		if p.Category != "Electronics" {
			t.Errorf("Expected Electronics, got %s", p.Category)
		}
		if p.Price < 200 {
			t.Errorf("Expected price >= 200, got %.2f", p.Price)
		}
	}

	t.Logf("Safe search returned %d Electronics products with price >= 200", len(products))
}
