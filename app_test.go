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

func sample(start time.Time, blocked int64, complete bool) shield.Window {
	return shield.Window{
		Start: start, End: start.Add(12 * time.Hour), Complete: complete, Coverage: 1,
		Requests: 1234567, Blocked: blocked, Addresses: 321, Hosts: 3,
		Sites:      []shield.Site{{Site: "example.org", Requests: 1234000, Blocked: blocked - 5}, {Site: "small.example", Requests: 567, Blocked: 5}},
		Reasons:    map[string]int64{"crowdsec": blocked - 20, "modsecurity": 20},
		Categories: map[string]int64{"api": blocked - 3, "secrets": 3},
		Bots:       []shield.BotCount{{Name: "Crawly", Requests: 900, Addresses: 22}},
	}
}

func TestHomeShowsWindow(t *testing.T) {
	loc := saoPaulo(t)
	s1 := time.Date(2026, 12, 4, 0, 0, 0, 0, loc)
	last := sample(s1.Add(12*time.Hour), 1200, true)
	last.Anubis = &shield.Anubis{Challenges: 34908, Passed: 4260, Denied: 2664,
		Rules: map[string]int64{"ai": 1508, "cloud": 866}, Sites: []shield.AnubisSite{{Site: "example.org", Challenges: 34908, Passed: 4260, Denied: 2664}}}
	ts := testServer(t, sample(s1, 1000, true), last)
	_, body := get(t, ts.URL+"/?lang=pt")
	for _, want := range []string{"34.908", "robôs de IA", "redes de nuvem", "recusados pelo Anubis", "1.234.567", "1.200", "example.org", "&#43;20%", "Crawly", "4/12 12:00 – 5/12 00:00", "regras OWASP", "arquivos secretos", "ajuda.bolha.us"} {
		if !strings.Contains(body, want) {
			t.Errorf("pt page lacks %q", want)
		}
	}
	_, body = get(t, ts.URL+"/?lang=en")
	for _, want := range []string{"1,234,567", "Dec 4 12:00 – Dec 5 00:00", "help.bolha.us"} {
		if !strings.Contains(body, want) {
			t.Errorf("en page lacks %q", want)
		}
	}
	if strings.Contains(body, "incomplete") {
		t.Error("complete window shown as incomplete")
	}
	if ts := testServer(t, sample(s1, 1000, true)); true {
		if _, body := get(t, ts.URL+"/?lang=en"); strings.Contains(body, "refused by Anubis") {
			t.Error("a window without Anubis numbers must not show the Anubis block")
		}
	}
}

func TestHomeIncompleteAndEmpty(t *testing.T) {
	ts := testServer(t)
	if res, body := get(t, ts.URL+"/"); res.StatusCode != 200 || !strings.Contains(body, "has not closed yet") {
		t.Fatalf("empty home: %d", res.StatusCode)
	}
	ts = testServer(t, sample(time.Date(2026, 12, 4, 0, 0, 0, 0, saoPaulo(t)), 100, false))
	if _, body := get(t, ts.URL+"/"); !strings.Contains(body, "This window is incomplete") || strings.Contains(body, "vs previous") {
		t.Fatal("incomplete window not flagged")
	}
}

func TestAPI(t *testing.T) {
	loc := saoPaulo(t)
	s1 := time.Date(2026, 12, 4, 0, 0, 0, 0, loc)
	ts := testServer(t, sample(s1, 1000, true), sample(s1.Add(12*time.Hour), 1200, true))
	res, body := get(t, ts.URL+"/api/v1/windows/latest")
	var w map[string]any
	if res.StatusCode != 200 || json.Unmarshal([]byte(body), &w) != nil || w["blocked"].(float64) != 1200 {
		t.Fatalf("latest: %d %s", res.StatusCode, body)
	}
	if _, ok := w["Hosts"]; ok || strings.Contains(body, "hosts") {
		t.Error("the number of WAF hosts is internal")
	}
	if res.Header.Get("Content-Security-Policy") == "" {
		t.Error("API without security headers")
	}
	res, body = get(t, ts.URL+"/api/v1/windows?limit=1")
	var list struct{ Windows []map[string]any }
	if res.StatusCode != 200 || json.Unmarshal([]byte(body), &list) != nil || len(list.Windows) != 1 {
		t.Fatalf("windows: %d %s", res.StatusCode, body)
	}
	for _, bad := range []string{"0", "61", "x"} {
		if res, body := get(t, ts.URL+"/api/v1/windows?limit="+bad); res.StatusCode != 400 || !strings.Contains(body, "error") {
			t.Errorf("limit=%s: %d", bad, res.StatusCode)
		}
	}
	empty := testServer(t)
	if res, _ := get(t, empty.URL+"/api/v1/windows/latest"); res.StatusCode != 404 {
		t.Errorf("latest on empty: %d", res.StatusCode)
	}
	if _, body := get(t, empty.URL+"/api/v1/windows"); !strings.Contains(body, `"windows":[]`) {
		t.Errorf("empty list: %s", body)
	}
}

func TestStatus(t *testing.T) {
	loc := saoPaulo(t)
	start := time.Date(2026, 12, 4, 12, 0, 0, 0, loc)
	srv := newTestServer(t, "bolha", sample(start, 10, true))
	ts := testServerFor(t, srv)
	srv.now = func() time.Time { return start.Add(12*time.Hour + 30*time.Minute) }
	if _, body := get(t, ts.URL+"/status"); !strings.HasPrefix(body, "fresh") {
		t.Fatalf("status: %s", body)
	}
	srv.now = func() time.Time { return start.Add(25 * time.Hour) }
	if res, body := get(t, ts.URL+"/status"); res.StatusCode != 200 || !strings.HasPrefix(body, "stale") {
		t.Fatalf("stale status: %d %s", res.StatusCode, body)
	}
	if _, body := get(t, testServer(t).URL+"/status"); !strings.HasPrefix(body, "stale") {
		t.Fatal("no window must be stale")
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
	ws, _ := srv.store.recent(10)
	if len(ws) != 1 || !ws[0].Start.Equal(time.Date(2026, 12, 4, 12, 0, 0, 0, loc)) || !ws[0].Complete {
		t.Fatalf("first tick must collect only the last closed window: %+v", ws)
	}
	wk.tick(context.Background(), now.Add(5*time.Minute))
	if ws, _ := srv.store.recent(10); len(ws) != 1 {
		t.Fatal("a stored window is collected again")
	}
	wk.tick(context.Background(), now.Add(36*time.Hour)) // 2026-12-06 12:20: two windows behind
	if ws, _ := srv.store.recent(10); len(ws) != 4 || !ws[0].Start.Equal(time.Date(2026, 12, 6, 0, 0, 0, 0, loc)) {
		t.Fatalf("gaps not filled: %d", len(ws))
	}
	// ESCUDO_SINCE on an empty database starts there
	srv2 := newTestServer(t, "bolha")
	cfg.since = time.Date(2026, 12, 3, 12, 0, 0, 0, loc)
	(&worker{cfg: cfg, store: srv2.store, lk: &fakeLoki{}}).tick(context.Background(), now)
	if ws, _ := srv2.store.recent(10); len(ws) != 3 {
		t.Fatalf("since: %d windows", len(ws))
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
		"ESCUDO_SINCE": "2026-12-04T08", "ESCUDO_EXPECTED_HOSTS": "-1", "ESCUDO_LOKI_SELECTOR": `{job=~".+"}`,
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
	(&worker{cfg: cfg, store: srv2.store, lk: &fakeLoki{}}).tick(context.Background(), now)
	cfg.shield.AnubisSelector = `{container="anubis"}`
	lk = &fakeLoki{}
	(&worker{cfg: cfg, store: srv2.store, lk: lk}).fillAnubis(context.Background(), now.Add(14*24*time.Hour))
	if lk.calls != 0 {
		t.Fatal("a window older than Loki keeps must not be re-read")
	}
}
