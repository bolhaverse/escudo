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
	maxBackfill  = 28                  // 14 days, what Loki keeps
	lokiKeeps    = 13 * 24 * time.Hour // older windows are not re-read: their lines may be gone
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
	defer wk.fillAnubis(ctx, now)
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

// fillAnubis adds the Anubis numbers to stored windows that lack them: windows stored before
// ESCUDO_ANUBIS_SELECTOR was set, or whose Anubis query failed. Only that field is fetched and
// merged, so the WAF numbers of an older window are never re-read once Loki has dropped them.
func (wk *worker) fillAnubis(ctx context.Context, now time.Time) {
	if wk.cfg.shield.AnubisSelector == "" {
		return
	}
	ws, err := wk.store.recent(maxBackfill)
	if err != nil {
		log.Printf("worker: anubis: %v", err)
		return
	}
	for _, w := range ws {
		if w.Anubis != nil || now.Sub(w.End) > lokiKeeps {
			continue
		}
		c, cancel := context.WithTimeout(ctx, 2*time.Minute)
		a, err := shield.CollectAnubis(c, wk.lk, wk.cfg.shield, w.End)
		cancel()
		if err != nil {
			log.Printf("worker: window %s: %v (will retry)", w.Start.Format(time.RFC3339), err)
			return
		}
		w.Anubis = a
		if err := wk.store.save(w); err != nil {
			log.Printf("worker: save %s: %v", w.Start.Format(time.RFC3339), err)
			return
		}
		log.Printf("worker: window %s: anubis filled in, %d challenges, %d denied", w.Start.Format(time.RFC3339), a.Challenges, a.Denied)
	}
}
