package main

import (
	"database/sql"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"gitlab.gutocarvalho.net/open/base/goweb/sqlitekit"
	"gitlab.gutocarvalho.net/open/bolha/escudo/internal/shield"
)

// One row per hour; the numbers go as JSON because they are only ever read whole
// (docs/decisions/0002-one-row-per-window.md). The 12-hour "windows" table of 0.1/0.2 is
// left in place, unread, so going back to 0.2 keeps working; a later release drops it.
const schema = `CREATE TABLE IF NOT EXISTS hours (
	start    INTEGER PRIMARY KEY, -- unix seconds
	end_at   INTEGER NOT NULL,
	complete INTEGER NOT NULL,
	data     TEXT NOT NULL
)`

// keepHours is how far back the periods look: the longest tab and the one before it.
const keepHours = 2 * 168

type store struct {
	db *sql.DB

	mu    sync.Mutex
	dirty bool
	snap  *snapshot
}

// snapshot is every period, built once per stored hour instead of on every request.
type snapshot struct {
	newest  time.Time                // end of the newest stored hour; zero when there is none
	periods map[string]shield.Window // by period name
	prev    map[string]shield.Window // the period just before, for the change tile
}

func openStore(path string) (*store, error) {
	db, err := sqlitekit.Open(path, false, schema)
	if err != nil {
		return nil, err
	}
	return &store{db: db, dirty: true}, nil
}

func (s *store) save(w shield.Window) error {
	b, err := json.Marshal(w)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`INSERT OR REPLACE INTO hours (start, end_at, complete, data) VALUES (?, ?, ?, ?)`,
		w.Start.Unix(), w.End.Unix(), w.Complete, string(b))
	if err == nil {
		s.mu.Lock()
		s.dirty = true
		s.mu.Unlock()
	}
	return err
}

func scanHours(rows *sql.Rows) ([]shield.Window, error) {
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

// recent returns up to n hours, newest first.
func (s *store) recent(n int) ([]shield.Window, error) {
	rows, err := s.db.Query(`SELECT data FROM hours ORDER BY start DESC LIMIT ?`, n)
	if err != nil {
		return nil, err
	}
	return scanHours(rows)
}

// since returns the hours that start at or after t, oldest first.
func (s *store) since(t time.Time) ([]shield.Window, error) {
	rows, err := s.db.Query(`SELECT data FROM hours WHERE start >= ? ORDER BY start`, t.Unix())
	if err != nil {
		return nil, err
	}
	return scanHours(rows)
}

// lastStart is the start of the newest hour, or the zero time when there is none.
func (s *store) lastStart() (time.Time, error) {
	var start int64
	err := s.db.QueryRow(`SELECT start FROM hours ORDER BY start DESC LIMIT 1`).Scan(&start)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, err
	}
	return time.Unix(start, 0), nil
}

// periods returns the snapshot, rebuilding it when an hour was stored since the last one.
func (s *store) periods() (*snapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.dirty && s.snap != nil {
		return s.snap, nil
	}
	last, err := s.lastStart()
	if err != nil {
		return nil, err
	}
	snap := &snapshot{periods: map[string]shield.Window{}, prev: map[string]shield.Window{}}
	if !last.IsZero() {
		snap.newest = last.Add(time.Hour)
		hours, err := s.since(snap.newest.Add(-keepHours * time.Hour))
		if err != nil {
			return nil, err
		}
		for _, p := range shield.Periods {
			snap.periods[p.Name] = shield.Sum(hours, p, snap.newest)
			snap.prev[p.Name] = shield.Sum(hours, p, snap.newest.Add(-time.Duration(p.Hours)*time.Hour))
		}
	}
	s.snap, s.dirty = snap, false
	return snap, nil
}
