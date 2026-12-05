package shield

import (
	"testing"
	"time"
)

func hour(start time.Time, blocked int64, slots int) Window {
	return Window{Start: start, End: start.Add(time.Hour), Slots: slots, HoursIn: 1, HoursWanted: 1,
		Requests: 100, Blocked: blocked, Addresses: 7,
		Sites:      []Site{{"example.org", 90, blocked - 1}, {"example.net", 10, 1}},
		Reasons:    map[string]int64{"crowdsec": blocked},
		Categories: map[string]int64{"api": blocked},
		Bots:       []BotCount{{"Crawly", 5, 2}},
		Anubis:     &Anubis{Challenges: 10, Passed: 2, Denied: 3, Rules: map[string]int64{"ai": 3}, Sites: []AnubisSite{{"example.org", 10, 2, 3}}},
	}
}

func hoursFrom(start time.Time, n int) []Window {
	var out []Window
	for i := 0; i < n; i++ {
		out = append(out, hour(start.Add(time.Duration(i)*time.Hour), 10, 12))
	}
	return out
}

func TestSum(t *testing.T) {
	start := time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
	hours := hoursFrom(start, 30)
	end := start.Add(30 * time.Hour)
	p6, _ := PeriodByName("6h")
	hours[29].Trailing = map[string]Distinct{"6h": {Addresses: 30, Bots: map[string]int64{"Crawly": 4}}}

	w := Sum(hours, p6, end)
	if w.HoursIn != 6 || w.HoursWanted != 6 || w.Requests != 600 || w.Blocked != 60 || !w.Complete || w.Coverage != 1 {
		t.Fatalf("totals: %+v", w)
	}
	if w.Sites[0] != (Site{"example.org", 540, 54}) || w.Reasons["crowdsec"] != 60 || w.Categories["api"] != 60 {
		t.Fatalf("parts: %+v", w)
	}
	if w.Addresses != 30 || w.Bots[0] != (BotCount{"Crawly", 30, 4}) {
		t.Fatalf("distinct counts must come from the newest hour's trailing: %d %+v", w.Addresses, w.Bots)
	}
	if w.Anubis == nil || w.Anubis.Challenges != 60 || w.Anubis.Rules["ai"] != 18 || w.Anubis.Sites[0].Denied != 18 {
		t.Fatalf("anubis: %+v", w.Anubis)
	}

	// 1h takes the hour's own distinct counts; 48h has none
	p1, _ := PeriodByName("1h")
	if w := Sum(hours, p1, end); w.Addresses != 7 || w.Bots[0].Addresses != 2 {
		t.Fatalf("1h: %+v", w)
	}
	p48, _ := PeriodByName("48h")
	w = Sum(hours, p48, end)
	if w.Addresses != -1 || w.Bots[0].Addresses != -1 {
		t.Fatal("48h must leave distinct counts unknown")
	}
	// fewer hours than the period wants: incomplete, and says how many
	if w.HoursIn != 30 || w.HoursWanted != 48 || w.Complete {
		t.Fatalf("short period: %d/%d %v", w.HoursIn, w.HoursWanted, w.Complete)
	}

	// a gap inside the period counts as hours without logs
	gap := append(append([]Window{}, hours[:26]...), hours[27:]...)
	if w := Sum(gap, p6, end); w.HoursIn != 5 || w.Complete || w.Blocked != 50 {
		t.Fatalf("gap: %+v", w)
	}
	// a short gap in one hour does not spoil a day
	p24, _ := PeriodByName("24h")
	short := append([]Window{}, hours...)
	short[20].Slots = 9
	if w := Sum(short, p24, end); !w.Complete {
		t.Fatalf("3 missing slots in 24h must stay complete: %.3f", w.Coverage)
	}
	// one hour without Anubis numbers: no Anubis block for the period
	short[25].Anubis = nil
	if w := Sum(short, p6, end); w.Anubis != nil {
		t.Fatal("a period with an hour lacking Anubis must not show it")
	}
	// the newest hour is not the period's end: no distinct counts
	if w := Sum(hours, p6, end.Add(-time.Hour)); w.Addresses != -1 {
		t.Fatal("distinct counts belong to the newest hour only")
	}
}
