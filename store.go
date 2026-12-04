package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"gitlab.gutocarvalho.net/open/bolha/escudo/internal/shield"
	"gitlab.gutocarvalho.net/open/gcn/goweb/sqlitekit"
)

// One row per window; the numbers go as JSON because they are only ever read whole
// (docs/decisions/0002-one-row-per-window.md).
const schema = `CREATE TABLE IF NOT EXISTS windows (
	start    INTEGER PRIMARY KEY, -- unix seconds
	end_at   INTEGER NOT NULL,
	complete INTEGER NOT NULL,
	data     TEXT NOT NULL
)`

type store struct{ db *sql.DB }

func openStore(path string) (*store, error) {
	db, err := sqlitekit.Open(path, false, schema)
	if err != nil {
		return nil, err
	}
	return &store{db: db}, nil
}

func (s *store) save(w shield.Window) error {
	b, err := json.Marshal(w)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT OR REPLACE INTO windows (start, end_at, complete, data) VALUES (?, ?, ?, ?)`,
		w.Start.Unix(), w.End.Unix(), w.Complete, string(b))
	return err
}

// recent returns up to n windows, newest first.
func (s *store) recent(n int) ([]shield.Window, error) {
	rows, err := s.db.Query(`SELECT data FROM windows ORDER BY start DESC LIMIT ?`, n)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []shield.Window
	for rows.Next() {
		var data string
		if err := rows.Scan(&data); err != nil {
			return nil, err
		}
		var w shield.Window
		if err := json.Unmarshal([]byte(data), &w); err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

// lastStart is the start of the newest window, or the zero time when there is none.
func (s *store) lastStart() (time.Time, error) {
	var start int64
	err := s.db.QueryRow(`SELECT start FROM windows ORDER BY start DESC LIMIT 1`).Scan(&start)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, err
	}
	return time.Unix(start, 0), nil
}
