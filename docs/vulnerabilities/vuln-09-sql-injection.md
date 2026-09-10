# Vulnerability #9 — SQL Injection

## Identification

| Field | Value |
|---|---|
| **CWE** | CWE-89 — Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection') |
| **Severity** | **Critical** (arbitrary read/write/removal of data) |
| **Project file** | `internal/search/search.go` |
| **Function** | `SearchProducts` — lines 24–42 |
| **Endpoint** | `GET /api/search?category=&min_price=&max_price=` → `SearchHandler` (`internal/handler/handler.go:179`) |
| **Related test** | `internal/search/search_test.go:25` (`TestVuln09_*`) |

---

## 1. What it is

**SQL Injection** occurs when user input is **concatenated directly** into a SQL
query. SQL ends up mixing **data with code**, letting the attacker change the
intent of the query.

The `SearchProducts` function concatenates `category`, `minPrice`, and `maxPrice`
directly into the SQL string using `+` (string concatenation):

```go
query := "SELECT ... WHERE category = '" + category + "'"
if minPrice != "" {
	query += " AND price >= " + minPrice
}
if maxPrice != "" {
	query += " AND price <= " + maxPrice
}
```

**Example payloads:**

```
category = "'; DROP TABLE products; --"
minPrice = "0 OR 1=1"
```

---

## 2. Impact

- **Filter bypass** (`OR 1=1`) → list data that should not be visible.
- **Data exfiltration** from other tables (`UNION SELECT`).
- **Data destruction** (`DROP TABLE`, `DELETE`).
- In scenarios with multiple statements enabled, even **command execution** on
  the database.

---

## 3. Vulnerable Code (in the project)

`internal/search/search.go:24-42`:

```go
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
```

---

## 4. How to Fix

### 4.1 Use **prepared statements** with placeholders

The project already contains the secure version `SearchProductsSafe` (`internal/search/search.go:45-65`):

```go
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
```

**Key differences:**

- `?` (placeholder) instead of concatenating the value.
- `minPrice`/`maxPrice` as `*float64` (typed) and passed as parameters.
- The parameters are sent **separate from the SQL** — the driver treats the data
  as a value, never as code.

### 4.2 General anti-SQLi rules

| Rule | How |
|---|---|
| Never concatenate input into SQL | Use `?` / `$1` placeholders with `args` |
| Type the input | Convert to `float64`/`int` before use |
| Input validation | Reject payloads outside the expected format |
| Least privilege | DB user without `DROP`/`DDL` in production |

---

## 5. Summary / Checklist

- [ ] Replace concatenation with **prepared statements**.
- [ ] Pass values as typed parameters.
- [ ] Validate/normalize inputs in the handler.
- [ ] Review other queries in the project (e.g., `admin.go:38` builds an `UPDATE`
  with `fmt.Sprintf`, also worth reviewing).