package shield

import (
	"testing"
	"time"
)

func TestWindows(t *testing.T) {
	loc, err := time.LoadLocation("America/Sao_Paulo")
	if err != nil {
		t.Fatal(err)
	}
	at := func(d, h, m int) time.Time { return time.Date(2026, 12, d, h, m, 0, 0, loc) }
	if got := Floor(at(4, 13, 30), loc); !got.Equal(at(4, 12, 0)) {
		t.Errorf("Floor afternoon: %v", got)
	}
	if got := Floor(at(4, 11, 59), loc); !got.Equal(at(4, 0, 0)) {
		t.Errorf("Floor morning: %v", got)
	}
	if got := Next(at(4, 12, 0), loc); !got.Equal(at(5, 0, 0)) {
		t.Errorf("Next: %v", got)
	}
	if got := Prev(at(4, 0, 0), loc); !got.Equal(at(3, 12, 0)) {
		t.Errorf("Prev: %v", got)
	}
	// at 00:05 the 12:00-24:00 window is not due yet (10 min delay); at 00:15 it is
	if d := Due(at(5, 0, 5), at(4, 12, 0), 10*time.Minute, 28, loc); len(d) != 0 {
		t.Errorf("due too early: %v", d)
	}
	if d := Due(at(5, 0, 15), at(4, 12, 0), 10*time.Minute, 28, loc); len(d) != 1 || !d[0][0].Equal(at(4, 12, 0)) || !d[0][1].Equal(at(5, 0, 0)) {
		t.Errorf("due: %v", d)
	}
	// from inside a window starts at the next whole one
	if d := Due(at(5, 0, 15), at(4, 8, 41), 10*time.Minute, 28, loc); len(d) != 1 || !d[0][0].Equal(at(4, 12, 0)) {
		t.Errorf("partial from: %v", d)
	}
	// a long gap gives the newest windows only
	if d := Due(at(30, 13, 0), at(1, 0, 0), 10*time.Minute, 28, loc); len(d) != 28 || !d[27][1].Equal(at(30, 12, 0)) {
		t.Errorf("limit: %d %v", len(d), d[len(d)-1])
	}
}
