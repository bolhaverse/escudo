package shield

import "time"

// Hours are the stored unit: [h, h+1h) in the configured time zone. Pages and the API show
// periods summed from them (Sum).

// Floor returns the hour boundary at or before t.
func Floor(t time.Time, loc *time.Location) time.Time {
	t = t.In(loc)
	return time.Date(t.Year(), t.Month(), t.Day(), t.Hour(), 0, 0, 0, loc)
}

// Due lists the hours to collect at now: every closed hour (closed for at least delay, so
// late log lines are in) that starts at or after from, oldest first, at most limit (the
// newest ones).
func Due(now, from time.Time, delay time.Duration, limit int, loc *time.Location) [][2]time.Time {
	lastEnd := Floor(now.Add(-delay), loc)
	start := Floor(from, loc)
	if !start.Equal(from.In(loc)) {
		start = start.Add(time.Hour) // an hour that started before from is not whole
	}
	var out [][2]time.Time
	for s := start; !s.Add(time.Hour).After(lastEnd); s = s.Add(time.Hour) {
		out = append(out, [2]time.Time{s, s.Add(time.Hour)})
	}
	if len(out) > limit {
		out = out[len(out)-limit:]
	}
	return out
}
