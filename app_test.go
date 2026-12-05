package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"gitlab.gutocarvalho.net/open/bolha/escudo/internal/loki"
	"gitlab.gutocarvalho.net/open/bolha/escudo/internal/shield"
)

// sample is one complete hour; blocked splits over two sites, reasons and categories.
func sample(start time.Time, blocked int64, complete bool) shield.Window {
	slots := 12
	if !complete {
		slots = 4
	}
	return shield.Window{
		Start: start, End: start.Add(time.Hour), Complete: complete, Coverage: float64(slots) / 12, Slots: slots,
		HoursIn: 1, HoursWanted: 1,
		Requests: 51441, Blocked: blocked, Addresses: 321, Hosts: 3,
		Sites:      []shield.Site{{Site: "example.org", Requests: 51417, Blocked: blocked - 5}, {Site: "small.example", Requests: 24, Blocked: 5}},
		Reasons:    map[string]int64{"crowdsec": blocked - 20, "modsecurity": 20},
		Categories: map[string]int64{"api": blocked - 3, "secrets": 3},
		Bots:       []shield.BotCount{{Name: "Crawly", Requests: 900, Addresses: 22}},
	}
}

// day is n hours from start, each with the given blocked count.
func day(start time.Time, n int, blocked int64) []shield.Window {
	var out []shield.Window
	for i := 0; i < n; i++ {
		out = append(out, sample(start.Add(time.Duration(i)*time.Hour), blocked, true))
	}
	return out
}

func TestHomeShowsPeriod(t *testing.T) {
	loc := saoPaulo(t)
	s1 := time.Date(2026, 12, 3, 0, 0, 0, 0, loc)
	hours := append(day(s1, 24, 50), day(s1.Add(24*time.Hour), 24, 60)...)
	for i := range hours[24:] {
		hours[24+i].Anubis = &shield.Anubis{Challenges: 1000, Passed: 100, Denied: 50,
			Rules: map[string]int64{"ai": 30, "cloud": 20}, Sites: []shield.AnubisSite{{Site: "example.org", Challenges: 1000, Passed: 100, Denied: 50}}}
	}
	hours[47].Trailing = map[string]shield.Distinct{"24h": {Addresses: 4321, Bots: map[string]int64{"Crawly": 99}}, "6h": {Addresses: 1500}}
	ts := testServer(t, hours...)
	_, body := get(t, ts.URL+"/?lang=pt")
	// 24h by default: 24 × 51.441 requests, 24 × 60 blocked, +20% against the day before
	for _, want := range []string{"1.234.584", "1.440", "4.321", "&#43;20%", "example.org", "Crawly", "4/12 00:00 – 5/12 00:00",
		"24.000", "robôs de IA", "recusados pelo Anubis", "regras OWASP", "arquivos secretos", "ajuda.bolha.us",
		`<a href="/" aria-current="page">24 horas</a>`, `<a href="/?p=7d">7 dias</a>`} {
		if !strings.Contains(body, want) {
			t.Errorf("pt page lacks %q", want)
		}
	}
	_, body = get(t, ts.URL+"/?lang=en&p=6h")
	for _, want := range []string{"308,646", "Dec 4 18:00 – Dec 5 00:00", "help.bolha.us", `aria-current="page">6 hours`} {
		if !strings.Contains(body, want) {
			t.Errorf("en 6h page lacks %q", want)
		}
	}
	if strings.Contains(body, "incomplete") || strings.Contains(body, "counted only up to 24 hours") {
		t.Error("complete 6h shown as incomplete or without distinct counts")
	}
	// 6h has no trailing counts stored here: unknown, explained
	_, body = get(t, ts.URL+"/?lang=en&p=48h")
	for _, want := range []string{"counted only up to 24 hours", "–", "2,469,168"} {
		if !strings.Contains(body, want) {
			t.Errorf("en 48h page lacks %q", want)
		}
	}
	if strings.Contains(body, "refused by Anubis") {
		t.Error("a period with hours lacking Anubis numbers must not show the Anubis block")
	}
	if strings.Contains(body, "vs previous") {
		t.Error("no change tile without a whole previous period")
	}
	if res, _ := get(t, ts.URL+"/?p=3h"); res.StatusCode != 404 {
		t.Errorf("unknown period: %d", res.StatusCode)
	}
}

func TestHomeIncompleteAndEmpty(t *testing.T) {
	ts := testServer(t)
	if res, body := get(t, ts.URL+"/"); res.StatusCode != 200 || !strings.Contains(body, "has not closed yet") {
		t.Fatalf("empty home: %d", res.StatusCode)
	}
	start := time.Date(2026, 12, 4, 0, 0, 0, 0, saoPaulo(t))
	ts = testServer(t, sample(start, 100, false))
	if _, body := get(t, ts.URL+"/?p=1h"); !strings.Contains(body, "This period is incomplete") || strings.Contains(body, "vs previous") {
		t.Fatal("incomplete hour not flagged")
	}
	if _, body := get(t, ts.URL+"/"); !strings.Contains(body, "only 1 of its 24 hours") {
		t.Fatal("a day with one hour must say how many it has")
	}
}

func TestAPI(t *testing.T) {
	loc := saoPaulo(t)
	s1 := time.Date(2026, 12, 4, 0, 0, 0, 0, loc)
	ts := testServer(t, day(s1, 24, 10)...)
	res, body := get(t, ts.URL+"/api/v1/periods/12h")
	var w map[string]any
	if res.StatusCode != 200 || json.Unmarshal([]byte(body), &w) != nil || w["blocked"].(float64) != 120 || w["period"] != "12h" || w["previous_blocked"].(float64) != 120 {
		t.Fatalf("period: %d %s", res.StatusCode, body)
	}
	if _, ok := w["Hosts"]; ok || strings.Contains(body, "hosts\"") {
		t.Error("the number of WAF hosts is internal")
	}
	if res.Header.Get("Content-Security-Policy") == "" {
		t.Error("API without security headers")
	}
	if _, latest := get(t, ts.URL+"/api/v1/windows/latest"); latest != body {
		t.Error("windows/latest must be the rolling 12 hours")
	}
	if res, _ := get(t, ts.URL+"/api/v1/periods/3h"); res.StatusCode != 404 {
		t.Errorf("unknown period: %d", res.StatusCode)
	}
	res, body = get(t, ts.URL+"/api/v1/hours?limit=2")
	var list struct{ Hours []map[string]any }
	if res.StatusCode != 200 || json.Unmarshal([]byte(body), &list) != nil || len(list.Hours) != 2 {
		t.Fatalf("hours: %d %s", res.StatusCode, body)
	}
	for _, bad := range []string{"0", "169", "x"} {
		if res, body := get(t, ts.URL+"/api/v1/hours?limit="+bad); res.StatusCode != 400 || !strings.Contains(body, "error") {
			t.Errorf("limit=%s: %d", bad, res.StatusCode)
		}
	}
	empty := testServer(t)
	if res, _ := get(t, empty.URL+"/api/v1/periods/24h"); res.StatusCode != 404 {
		t.Errorf("period on empty: %d", res.StatusCode)
	}
	if _, body := get(t, empty.URL+"/api/v1/hours"); !strings.Contains(body, `"hours":[]`) {
		t.Errorf("empty list: %s", body)
	}
	if res, _ := get(t, empty.URL+"/api/v1/windows"); res.StatusCode != 404 {
		t.Errorf("the 12-hour list is gone: %d", res.StatusCode)
	}
}

func TestStatus(t *testing.T) {
	loc := saoPaulo(t)
	start := time.Date(2026, 12, 4, 12, 0, 0, 0, loc)
	srv := newTestServer(t, "bolha", sample(start, 10, true))
	ts := testServerFor(t, srv)
	srv.now = func() time.Time { return start.Add(time.Hour + 20*time.Minute) }
	if _, body := get(t, ts.URL+"/status"); !strings.HasPrefix(body, "fresh") {
		t.Fatalf("status: %s", body)
	}
	srv.now = func() time.Time { return start.Add(3 * time.Hour) }
	if res, body := get(t, ts.URL+"/status"); res.StatusCode != 200 || !strings.HasPrefix(body, "stale") {
		t.Fatalf("stale status: %d %s", res.StatusCode, body)
	}
	if _, body := get(t, testServer(t).URL+"/status"); !strings.HasPrefix(body, "stale") {
		t.Fatal("no hour must be stale")
	}
}

// fakeLoki answers every query with one sample and full coverage.
type fakeLoki struct{ calls int }

func (f *fakeLoki) Instant(context.Context, string, time.Time) ([]loki.Sample, error) {
	f.calls++
	return []loki.Sample{{Labels: map[string]string{"vhost": "example.org", "server": "example.org", "reason": "crowdsec", "msg": "explicit deny"}, Value: 10}}, nil
}

func (f *fakeLoki) Range(context.Context, string, time.Time, time.Time, time.Duration) ([]loki.Series, error) {
	v := make([]float64, 144)
	for i := range v {
		v[i] = 1
	}
	return []loki.Series{{Labels: map[string]string{"host": "a"}, Values: v}}, nil
}

func TestWorker(t *testing.T) {
	loc := saoPaulo(t)
	srv := newTestServer(t, "bolha")
	cfg := srv.cfg
	cfg.shield = shield.Config{Selector: `{job="waf"}`, Sites: []string{"example.org"}}
	wk := &worker{cfg: cfg, store: srv.store, lk: &fakeLoki{}}
	now := time.Date(2026, 12, 5, 0, 20, 0, 0, loc)
	wk.tick(context.Background(), now)
	ws, _ := srv.store.recent(100)
	if len(ws) != 24 || !ws[0].Start.Equal(time.Date(2026, 12, 4, 23, 0, 0, 0, loc)) || !ws[0].Complete {
		t.Fatalf("first tick must collect the last closed day: %d", len(ws))
	}
	if len(ws[0].Trailing) != 3 || ws[1].Trailing != nil {
		t.Fatalf("trailing counts are for the newest hour only: %v %v", ws[0].Trailing, ws[1].Trailing)
	}
	wk.tick(context.Background(), now.Add(5*time.Minute))
	if ws, _ := srv.store.recent(100); len(ws) != 24 {
		t.Fatal("a stored hour is collected again")
	}
	wk.tick(context.Background(), now.Add(5*time.Hour)) // 05:20: five hours behind
	if ws, _ := srv.store.recent(100); len(ws) != 29 || !ws[0].Start.Equal(time.Date(2026, 12, 5, 4, 0, 0, 0, loc)) {
		t.Fatalf("gaps not filled: %d", len(ws))
	}
	// ESCUDO_SINCE on an empty database starts there
	srv2 := newTestServer(t, "bolha")
	cfg.since = time.Date(2026, 12, 4, 20, 0, 0, 0, loc)
	(&worker{cfg: cfg, store: srv2.store, lk: &fakeLoki{}}).tick(context.Background(), now)
	if ws, _ := srv2.store.recent(100); len(ws) != 4 {
		t.Fatalf("since: %d hours", len(ws))
	}
}

func TestConfigRequired(t *testing.T) {
	requiredEnv(t)
	c, err := loadConfig()
	if err != nil || c.loc.String() != "America/Sao_Paulo" || len(c.shield.Sites) != 1 || c.shield.Selector == "" {
		t.Fatalf("defaults: %+v %v", c, err)
	}
	for k, v := range map[string]string{
		"ESCUDO_LOKI_URL": "loki:3100", "ESCUDO_SITES": "", "ESCUDO_BOTS": "x", "ESCUDO_TZ": "Mars/Base",
		"ESCUDO_SINCE": "2026-12-04T25", "ESCUDO_EXPECTED_HOSTS": "-1", "ESCUDO_LOKI_SELECTOR": `{job=~".+"}`,
		"ESCUDO_ANUBIS": "yes", "ESCUDO_ANUBIS_SELECTOR": `{container=~".+"}`,
	} {
		t.Run(k, func(t *testing.T) {
			requiredEnv(t)
			t.Setenv(k, v)
			if _, err := loadConfig(); err == nil {
				t.Errorf("%s=%q accepted", k, v)
			}
		})
	}
	if c.shield.AnubisSelector != "" {
		t.Fatal("Anubis must be off by default")
	}
	t.Setenv("ESCUDO_ANUBIS", "on")
	if c, err := loadConfig(); err != nil || c.shield.AnubisSelector != `{container="anubis"}` {
		t.Fatalf("anubis on: %q %v", c.shield.AnubisSelector, err)
	}
	t.Setenv("ESCUDO_SINCE", "2026-12-04T12")
	if c, err := loadConfig(); err != nil || c.since.Hour() != 12 {
		t.Fatalf("since: %v %v", c.since, err)
	}
}

func TestWorkerFillsAnubis(t *testing.T) {
	loc := saoPaulo(t)
	srv := newTestServer(t, "bolha")
	cfg := srv.cfg
	cfg.shield = shield.Config{Selector: `{job="waf"}`, Sites: []string{"example.org"}}
	cfg.since = time.Date(2026, 12, 4, 23, 0, 0, 0, loc)
	now := time.Date(2026, 12, 5, 0, 20, 0, 0, loc)
	(&worker{cfg: cfg, store: srv.store, lk: &fakeLoki{}}).tick(context.Background(), now)
	ws, _ := srv.store.recent(10)
	if len(ws) != 1 || ws[0].Anubis != nil {
		t.Fatalf("without a selector there are no Anubis numbers: %+v", ws)
	}
	before := ws[0]
	// the selector set later: the stored window gets its Anubis numbers, the rest untouched
	cfg.shield.AnubisSelector = `{container="anubis"}`
	lk := &fakeLoki{}
	(&worker{cfg: cfg, store: srv.store, lk: lk}).tick(context.Background(), now.Add(10*time.Minute))
	ws, _ = srv.store.recent(10)
	if len(ws) != 1 || ws[0].Anubis == nil || ws[0].Anubis.Denied != 10 || lk.calls != 1 {
		t.Fatalf("Anubis not filled in with one query: calls %d, %+v", lk.calls, ws[0].Anubis)
	}
	if ws[0].Requests != before.Requests || ws[0].Blocked != before.Blocked || !ws[0].CollectedAt.Equal(before.CollectedAt) {
		t.Fatal("filling Anubis in must not touch the WAF numbers")
	}
	(&worker{cfg: cfg, store: srv.store, lk: lk}).tick(context.Background(), now.Add(20*time.Minute))
	if lk.calls != 1 {
		t.Fatal("a window with Anubis numbers is queried again")
	}
	// too old for Loki: left alone
	srv2 := newTestServer(t, "bolha")
	cfg.shield.AnubisSelector = ""
	cfg.since = time.Time{}
	(&worker{cfg: cfg, store: srv2.store, lk: &fakeLoki{}}).tick(context.Background(), now)
	cfg.shield.AnubisSelector = `{container="anubis"}`
	lk = &fakeLoki{}
	(&worker{cfg: cfg, store: srv2.store, lk: lk}).fillAnubis(context.Background(), now.Add(14*24*time.Hour))
	if lk.calls != 0 {
		t.Fatal("a window older than Loki keeps must not be re-read")
	}
}
