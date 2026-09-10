// VULNERABILITY #9 - SQL Injection (CWE-89):
// The SearchProducts function concatenates user input directly into
// SQL queries instead of using parameterized queries.
package search

import (
	"database/sql"
	"fmt"

	"github.com/fabianoflorentino/secstudy/internal/models"
)

type SearchService struct {
	db *sql.DB
}

func NewSearchService(db *sql.DB) *SearchService {
	return &SearchService{db: db}
}

// SearchProducts searches products by category and price range.
//
// VULNERABILITY #9: User input is concatenated directly into the SQL query.
func (s *SearchService) SearchProducts(category, minPrice, maxPrice string) ([]models.Product, error) {
	query := "SELECT id, name, description, category, price, stock FROM products WHERE category = '" + category + "'"

	if minPrice != "" {
		query += " AND price >= " + minPrice
	}

	if maxPrice != "" {
		query += " AND price <= " + maxPrice
	}

	rows, err := s.db.Query(query)
	if err != nil {
		return nil, fmt.Errorf("search query failed: %w", err)
	}
	defer rows.Close()

	return scanProducts(rows)
}

// SearchProductsSafe is the SECURE version using parameterized queries.
func (s *SearchService) SearchProductsSafe(category string, minPrice, maxPrice *float64) ([]models.Product, error) {
	query := "SELECT id, name, description, category, price, stock FROM products WHERE category = ?"
	args := []interface{}{category}

	if minPrice != nil {
		query += " AND price >= ?"
		args = append(args, *minPrice)
	}
	if maxPrice != nil {
		query += " AND price <= ?"
		args = append(args, *maxPrice)
	}

	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, fmt.Errorf("search query failed: %w", err)
	}
	defer rows.Close()

	return scanProducts(rows)
}

func scanProducts(rows *sql.Rows) ([]models.Product, error) {
	var products []models.Product
	for rows.Next() {
		var p models.Product
		if err := rows.Scan(&p.ID, &p.Name, &p.Description, &p.Category, &p.Price, &p.Stock); err != nil {
			return nil, fmt.Errorf("error scanning product row: %w", err)
		}
		products = append(products, p)
	}
	return products, nil
}
