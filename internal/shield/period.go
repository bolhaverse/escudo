package shield

import "time"

// Period is a tab of the page: the last Hours closed hours.
type Period struct {
	Name  string
	Hours int
}

// Periods, in the order of the tabs. DefaultPeriod is what the home page opens on.
var Periods = []Period{{"1h", 1}, {"6h", 6}, {"12h", 12}, {"24h", 24}, {"48h", 48}, {"7d", 168}}

const DefaultPeriod = "24h"

// TrailingSpans are the periods longer than an hour whose distinct counts are read from Loki
// at every hour (they cannot be summed); longer periods show them as unknown.
var TrailingSpans = []string{"6h", "12h", "24h"}

// PeriodByName returns the period called name.
func PeriodByName(name string) (Period, bool) {
	for _, p := range Periods {
		if p.Name == name {
			return p, true
		}
	}
	return Period{}, false
}

// Sum adds up the stored hours that fall in [end-p.Hours, end). hours may hold others: only
// those inside count, and missing hours count as hours without logs. Distinct counts come
// from the newest hour's Trailing (or the hour itself for 1h), else they are unknown (-1).
func Sum(hours []Window, p Period, end time.Time) Window {
	start := end.Add(-time.Duration(p.Hours) * time.Hour)
	w := Window{Start: start, End: end, HoursWanted: p.Hours, Reasons: map[string]int64{}, Categories: map[string]int64{},
		Addresses: -1, Sites: []Site{}, Bots: []BotCount{}}
	sites := map[string]*Site{}
	bots := map[string]*BotCount{}
	var newest *Window
	slots := 0
	anubisAll := true
	var an *Anubis
	anSites := map[string]*AnubisSite{}
	for i := range hours {
		h := &hours[i]
		if h.Start.Before(start) || !h.End.After(start) || h.End.After(end) {
			continue
		}
		w.HoursIn++
		slots += h.Slots
		if newest == nil || h.End.After(newest.End) {
			newest = h
		}
		w.Requests += h.Requests
		w.Blocked += h.Blocked
		for _, s := range h.Sites {
			if sites[s.Site] == nil {
				sites[s.Site] = &Site{Site: s.Site}
			}
			sites[s.Site].Requests += s.Requests
			sites[s.Site].Blocked += s.Blocked
		}
		for k, n := range h.Reasons {
			w.Reasons[k] += n
		}
		for k, n := range h.Categories {
			w.Categories[k] += n
		}
		for _, b := range h.Bots {
			if bots[b.Name] == nil {
				bots[b.Name] = &BotCount{Name: b.Name, Addresses: -1}
			}
			bots[b.Name].Requests += b.Requests
		}
		if h.Anubis == nil {
			anubisAll = false
			continue
		}
		if an == nil {
			an = &Anubis{Rules: map[string]int64{}}
		}
		an.Challenges += h.Anubis.Challenges
		an.Passed += h.Anubis.Passed
		an.Denied += h.Anubis.Denied
		for k, n := range h.Anubis.Rules {
			an.Rules[k] += n
		}
		for _, s := range h.Anubis.Sites {
			if anSites[s.Site] == nil {
				anSites[s.Site] = &AnubisSite{Site: s.Site}
			}
			anSites[s.Site].Challenges += s.Challenges
			anSites[s.Site].Passed += s.Passed
			anSites[s.Site].Denied += s.Denied
		}
	}
	for _, s := range sites {
		w.Sites = append(w.Sites, *s)
	}
	sortSites(w.Sites)
	// a period with hours lacking Anubis numbers would undercount: no block then
	if an != nil && anubisAll {
		for _, s := range anSites {
			an.Sites = append(an.Sites, *s)
		}
		sortAnubisSites(an.Sites)
		w.Anubis = an
	}

	// distinct counts only when the newest hour is the period's last one
	var d *Distinct
	if newest != nil && newest.End.Equal(end) {
		if p.Hours == 1 {
			d = &Distinct{Addresses: newest.Addresses, Bots: map[string]int64{}}
			for _, b := range newest.Bots {
				d.Bots[b.Name] = b.Addresses
			}
		} else if t, ok := newest.Trailing[p.Name]; ok {
			d = &t
		}
	}
	if d != nil {
		w.Addresses = d.Addresses
	}
	for _, b := range bots {
		if d != nil {
			if n, ok := d.Bots[b.Name]; ok {
				b.Addresses = n
			}
		}
		w.Bots = append(w.Bots, *b)
	}
	sortBots(w.Bots)

	// coverage over the whole period: a short gap in one hour does not spoil a day
	w.Slots = slots
	w.Coverage = float64(slots) / float64(p.Hours*slotsPerHour)
	w.Complete = w.Coverage >= 0.95
	return w
}
