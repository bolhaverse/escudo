package main

import (
	"context"
	"log"
	"time"

	"gitlab.gutocarvalho.net/open/bolha/escudo/internal/shield"
)

const (
	collectDelay = 10 * time.Minute // an hour is read this long after it closes, so late lines are in
	tickEvery    = 5 * time.Minute
	maxBackfill  = 14 * 24             // hours: what Loki keeps
	lokiKeeps    = 13 * 24 * time.Hour // older hours are not re-read: their lines may be gone
	trailingMax  = 2 * time.Hour       // trailing counts only for an hour this fresh
	queryBudget  = 2 * time.Minute     // per Loki call batch
)

// worker reads every closed hour that is not in the database yet. It runs inside the web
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

// from is where collecting resumes: after the newest stored hour, else ESCUDO_SINCE, else
// the last closed day.
func (wk *worker) from(now time.Time) (time.Time, error) {
	last, err := wk.store.lastStart()
	if err != nil {
		return time.Time{}, err
	}
	if !last.IsZero() {
		return last.Add(time.Hour), nil
	}
	if !wk.cfg.since.IsZero() {
		return wk.cfg.since, nil
	}
	return shield.Floor(now.Add(-collectDelay), wk.cfg.loc).Add(-24 * time.Hour), nil
}

func (wk *worker) tick(ctx context.Context, now time.Time) {
	defer wk.fillAnubis(ctx, now)
	from, err := wk.from(now)
	if err != nil {
		log.Printf("worker: %v", err)
		return
	}
	due := shield.Due(now, from, collectDelay, maxBackfill, wk.cfg.loc)
	for i, win := range due {
		c, cancel := context.WithTimeout(ctx, 5*time.Minute)
		w, err := shield.Collect(c, wk.lk, wk.cfg.shield, win[0], win[1])
		// the distinct counts of the longer tabs are only shown for the newest hour: read
		// them for the last hour due, never while catching up on older ones
		if err == nil && i == len(due)-1 && now.Sub(win[1]) < trailingMax {
			w.Trailing = map[string]shield.Distinct{}
			for _, name := range shield.TrailingSpans {
				p, _ := shield.PeriodByName(name)
				w.Trailing[name] = shield.Trailing(c, wk.lk, wk.cfg.shield, win[1], time.Duration(p.Hours)*time.Hour)
			}
		}
		cancel()
		if err != nil {
			log.Printf("worker: hour %s: %v (will retry)", win[0].Format(time.RFC3339), err)
			return // keep the order: never store a later hour before this one
		}
		if err := wk.store.save(w); err != nil {
			log.Printf("worker: save %s: %v", win[0].Format(time.RFC3339), err)
			return
		}
		log.Printf("worker: hour %s: %d requests, %d blocked, coverage %.2f",
			win[0].Format(time.RFC3339), w.Requests, w.Blocked, w.Coverage)
	}
}

// fillAnubis adds the Anubis numbers to stored hours that lack them: hours stored before
// ESCUDO_ANUBIS was on, or whose Anubis query failed. Only that field is fetched and merged,
// so the WAF numbers of an older hour are never re-read once Loki has dropped them.
func (wk *worker) fillAnubis(ctx context.Context, now time.Time) {
	if wk.cfg.shield.AnubisSelector == "" {
		return
	}
	ws, err := wk.store.since(now.Add(-lokiKeeps))
	if err != nil {
		log.Printf("worker: anubis: %v", err)
		return
	}
	for _, w := range ws {
		if w.Anubis != nil {
			continue
		}
		c, cancel := context.WithTimeout(ctx, queryBudget)
		a, err := shield.CollectAnubis(c, wk.lk, wk.cfg.shield, w.Start, w.End)
		cancel()
		if err != nil {
			log.Printf("worker: hour %s: %v (will retry)", w.Start.Format(time.RFC3339), err)
			return
		}
		w.Anubis = a
		if err := wk.store.save(w); err != nil {
			log.Printf("worker: save %s: %v", w.Start.Format(time.RFC3339), err)
			return
		}
	}
}
