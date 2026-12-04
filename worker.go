package main

import (
	"context"
	"log"
	"time"

	"gitlab.gutocarvalho.net/open/bolha/escudo/internal/shield"
)

const (
	collectDelay = 10 * time.Minute // a window is read this long after it closes, so late lines are in
	tickEvery    = 10 * time.Minute
	maxBackfill  = 28 // 14 days, what Loki keeps
)

// worker reads every closed window that is not in the database yet. It runs inside the web
// process: one process, one SQLite writer (docs/decisions/0003-one-process.md).
type worker struct {
	cfg   config
	store *store
	lk    shield.Querier
}

func (wk *worker) run(ctx context.Context) {
	for {
		wk.tick(ctx, time.Now())
		select {
		case <-ctx.Done():
			return
		case <-time.After(tickEvery):
		}
	}
}

// from is where collecting resumes: after the newest stored window, else ESCUDO_SINCE, else
// the last closed window only.
func (wk *worker) from(now time.Time) (time.Time, error) {
	last, err := wk.store.lastStart()
	if err != nil {
		return time.Time{}, err
	}
	if !last.IsZero() {
		return shield.Next(last, wk.cfg.loc), nil
	}
	if !wk.cfg.since.IsZero() {
		return wk.cfg.since, nil
	}
	return shield.Prev(shield.Floor(now.Add(-collectDelay), wk.cfg.loc), wk.cfg.loc), nil
}

func (wk *worker) tick(ctx context.Context, now time.Time) {
	from, err := wk.from(now)
	if err != nil {
		log.Printf("worker: %v", err)
		return
	}
	for _, win := range shield.Due(now, from, collectDelay, maxBackfill, wk.cfg.loc) {
		c, cancel := context.WithTimeout(ctx, 5*time.Minute)
		w, err := shield.Collect(c, wk.lk, wk.cfg.shield, win[0], win[1])
		cancel()
		if err != nil {
			log.Printf("worker: window %s: %v (will retry)", win[0].Format(time.RFC3339), err)
			return // keep the order: never store a later window before this one
		}
		if err := wk.store.save(w); err != nil {
			log.Printf("worker: save %s: %v", win[0].Format(time.RFC3339), err)
			return
		}
		log.Printf("worker: window %s: %d requests, %d blocked, coverage %.2f, complete %v",
			win[0].Format(time.RFC3339), w.Requests, w.Blocked, w.Coverage, w.Complete)
	}
}
