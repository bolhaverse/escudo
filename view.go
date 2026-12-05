package main

import (
	"strconv"
	"strings"
	"time"

	"gitlab.gutocarvalho.net/open/bolha/escudo/internal/shield"
)

type shieldWindow = shield.Window

// view is a window ready for the template: every number already formatted for the language.
type view struct {
	Period     string
	Complete   bool
	Coverage   string
	Requests   string
	Blocked    string
	BlockedPct string
	Addresses  string
	Change     string // blocked against the previous period: "+12%", "−3%", "" without one
	HoursIn    int    // hours stored in the period
	HoursWant  int    // hours the period spans
	Unknown    bool   // distinct counts not available (periods past 24 hours, or a failed query)
	Sites      []siteRow
	Reasons    []row
	Categories []row
	Bots       []botRow
	Anubis     *anubisView // nil when the window has no Anubis numbers
}

type anubisView struct {
	Challenges, Passed, Denied string
	Rules                      []row
	Sites                      []anubisSiteRow
}

type anubisSiteRow struct{ Site, Challenges, Passed, Denied string }

type siteRow struct{ Site, Requests, Blocked, Pct string }
type row struct{ Key, N string }
type botRow struct{ Name, Requests, Addresses string }

func newView(lang string, loc *time.Location, w shield.Window, prev *shield.Window) *view {
	v := &view{
		Period:     period(lang, loc, w.Start, w.End),
		Complete:   w.Complete,
		Coverage:   strconv.Itoa(int(w.Coverage*100)) + "%",
		Requests:   count(lang, w.Requests),
		Blocked:    count(lang, w.Blocked),
		BlockedPct: pct(lang, w.Blocked, w.Requests),
		Addresses:  count(lang, w.Addresses),
		HoursIn:    w.HoursIn,
		HoursWant:  w.HoursWanted,
		Unknown:    w.Addresses < 0,
	}
	if prev != nil && prev.Blocked > 0 && prev.Complete && w.Complete {
		d := float64(w.Blocked-prev.Blocked) / float64(prev.Blocked) * 100
		sign := "+"
		if d < 0 {
			sign, d = "−", -d
		}
		v.Change = sign + strconv.Itoa(int(d+0.5)) + "%"
	}
	for _, s := range w.Sites {
		v.Sites = append(v.Sites, siteRow{s.Site, count(lang, s.Requests), count(lang, s.Blocked), pct(lang, s.Blocked, s.Requests)})
	}
	for _, k := range shield.Reasons {
		if n := w.Reasons[k]; n > 0 {
			v.Reasons = append(v.Reasons, row{k, count(lang, n)})
		}
	}
	for _, k := range shield.Categories {
		if n := w.Categories[k]; n > 0 {
			v.Categories = append(v.Categories, row{k, count(lang, n)})
		}
	}
	for _, b := range w.Bots {
		v.Bots = append(v.Bots, botRow{b.Name, count(lang, b.Requests), count(lang, b.Addresses)})
	}
	if a := w.Anubis; a != nil {
		av := &anubisView{Challenges: count(lang, a.Challenges), Passed: count(lang, a.Passed), Denied: count(lang, a.Denied)}
		for _, k := range shield.AnubisRules {
			if n := a.Rules[k]; n > 0 {
				av.Rules = append(av.Rules, row{k, count(lang, n)})
			}
		}
		for _, s := range a.Sites {
			av.Sites = append(av.Sites, anubisSiteRow{s.Site, count(lang, s.Challenges), count(lang, s.Passed), count(lang, s.Denied)})
		}
		v.Anubis = av
	}
	return v
}

// count formats n with the language's thousands separator; "–" when unknown (-1).
func count(lang string, n int64) string {
	if n < 0 {
		return "–"
	}
	s := strconv.FormatInt(n, 10)
	sep := ","
	if lang == "pt" {
		sep = "."
	}
	var b strings.Builder
	for i, c := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			b.WriteString(sep)
		}
		b.WriteRune(c)
	}
	return b.String()
}

func pct(lang string, part, whole int64) string {
	if whole == 0 {
		return "0%"
	}
	s := strconv.FormatFloat(float64(part)/float64(whole)*100, 'f', 1, 64)
	if lang == "pt" {
		s = strings.Replace(s, ".", ",", 1)
	}
	return s + "%"
}

// period writes a period as "4/12 12:00 – 5/12 00:00" (pt) or "Dec 4 12:00 – Dec 5 00:00"
// (en), in the configured time zone.
func period(lang string, loc *time.Location, start, end time.Time) string {
	f := "Jan 2 15:04"
	if lang == "pt" {
		f = "2/1 15:04"
	}
	return start.In(loc).Format(f) + " – " + end.In(loc).Format(f)
}
