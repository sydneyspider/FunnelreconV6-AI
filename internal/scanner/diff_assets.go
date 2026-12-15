// v6 asset history for monitoring: new hosts and new prioritized findings,
// stored alongside endpoint signatures in the same -diff-db SQLite file.
package scanner

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"sort"
	"time"
)

// SaveNewAssets records values of one kind ("host", "finding") for a scope
// and returns those never seen before. One transaction per call.
func SaveNewAssets(ctx context.Context, path, scopeKey, kind string, values []string) (map[string]bool, error) {
	if path == "" {
		return nil, fmt.Errorf("diff database path cannot be empty")
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err = f.Chmod(0600); err != nil {
		f.Close()
		return nil, err
	}
	f.Close()
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		return nil, err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if _, err := db.ExecContext(ctx, `PRAGMA busy_timeout = 5000`); err != nil {
		return nil, err
	}
	if _, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS assets (
		scope TEXT NOT NULL, kind TEXT NOT NULL, value TEXT NOT NULL,
		first_seen TEXT NOT NULL, PRIMARY KEY (scope, kind, value)
	)`); err != nil {
		return nil, err
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	stmt, err := tx.PrepareContext(ctx, `INSERT OR IGNORE INTO assets (scope, kind, value, first_seen) VALUES (?, ?, ?, ?)`)
	if err != nil {
		return nil, err
	}
	defer stmt.Close()
	sorted := append([]string(nil), values...)
	sort.Strings(sorted)
	when := time.Now().UTC().Format(time.RFC3339)
	fresh := map[string]bool{}
	for _, v := range sorted {
		res, err := stmt.ExecContext(ctx, scopeKey, kind, v, when)
		if err != nil {
			return nil, err
		}
		if n, err := res.RowsAffected(); err == nil && n > 0 {
			fresh[v] = true
		}
	}
	if err := stmt.Close(); err != nil {
		return nil, err
	}
	return fresh, tx.Commit()
}
