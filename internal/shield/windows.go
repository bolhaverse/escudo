package shield

import "time"

// Windows are 12 hours long and start at 00:00 and 12:00 in the configured time zone.

// Floor returns the window boundary at or before t.
func Floor(t time.Time, loc *time.Location) time.Time {
	t = t.In(loc)
	h := 0
	if t.Hour() >= 12 {
		h = 12
	}
	return time.Date(t.Year(), t.Month(), t.Day(), h, 0, 0, 0, loc)
}

// Next returns the boundary after b (b must be a boundary).
func Next(b time.Time, loc *time.Location) time.Time {
	b = b.In(loc)
	if b.Hour() < 12 {
		return time.Date(b.Year(), b.Month(), b.Day(), 12, 0, 0, 0, loc)
	}
	return time.Date(b.Year(), b.Month(), b.Day()+1, 0, 0, 0, 0, loc)
}

// Prev returns the boundary before b (b must be a boundary).
func Prev(b time.Time, loc *time.Location) time.Time {
	b = b.In(loc)
	if b.Hour() >= 12 {
		return time.Date(b.Year(), b.Month(), b.Day(), 0, 0, 0, 0, loc)
	}
	return time.Date(b.Year(), b.Month(), b.Day()-1, 12, 0, 0, 0, loc)
}

// Due lists the windows to collect at now: every closed window (closed for at least delay,
// so late log lines are in) that starts at or after from, oldest first, at most limit.
func Due(now, from time.Time, delay time.Duration, limit int, loc *time.Location) [][2]time.Time {
	lastEnd := Floor(now.Add(-delay), loc)
	start := Floor(from, loc)
	if !start.Equal(from.In(loc)) {
		start = Next(start, loc) // a window that started before from is not whole
	}
	var out [][2]time.Time
	for s := start; !Next(s, loc).After(lastEnd); s = Next(s, loc) {
		out = append(out, [2]time.Time{s, Next(s, loc)})
	}
	if len(out) > limit {
		out = out[len(out)-limit:]
	}
	return out
}
