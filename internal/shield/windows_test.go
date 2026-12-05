package shield

import (
	"testing"
	"time"
)

func TestHours(t *testing.T) {
	loc, err := time.LoadLocation("America/Sao_Paulo")
	if err != nil {
		t.Fatal(err)
	}
	at := func(d, h, m int) time.Time { return time.Date(2026, 12, d, h, m, 0, 0, loc) }
	if got := Floor(at(4, 13, 30), loc); !got.Equal(at(4, 13, 0)) {
		t.Errorf("Floor: %v", got)
	}
	// at 14:05 the 13:00 hour is not due yet (10 min delay); at 14:15 it is
	if d := Due(at(4, 14, 5), at(4, 13, 0), 10*time.Minute, 336, loc); len(d) != 0 {
		t.Errorf("due too early: %v", d)
	}
	if d := Due(at(4, 14, 15), at(4, 13, 0), 10*time.Minute, 336, loc); len(d) != 1 || !d[0][0].Equal(at(4, 13, 0)) || !d[0][1].Equal(at(4, 14, 0)) {
		t.Errorf("due: %v", d)
	}
	// from inside an hour starts at the next whole one
	if d := Due(at(4, 14, 15), at(4, 8, 41), 10*time.Minute, 336, loc); len(d) != 5 || !d[0][0].Equal(at(4, 9, 0)) {
		t.Errorf("partial from: %v", d)
	}
	// midnight crosses the day
	if d := Due(at(5, 0, 15), at(4, 23, 0), 10*time.Minute, 336, loc); len(d) != 1 || !d[0][1].Equal(at(5, 0, 0)) {
		t.Errorf("midnight: %v", d)
	}
	// a long gap gives the newest hours only
	if d := Due(at(30, 13, 15), at(1, 0, 0), 10*time.Minute, 336, loc); len(d) != 336 || !d[335][1].Equal(at(30, 13, 0)) {
		t.Errorf("limit: %d %v", len(d), d[len(d)-1])
	}
}
