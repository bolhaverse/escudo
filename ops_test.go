package main

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"gitlab.gutocarvalho.net/open/base/goweb/metrics"
)

func answer(h http.Handler, path string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	return rec
}

// /readyz follows the database; /livez and /healthz don't, so a database that is down never
// restarts the container.
func TestProbes(t *testing.T) {
	s := newTestServer(t, "bolha")
	h := s.routes()
	want := func(path string, code int) {
		t.Helper()
		if rec := answer(h, path); rec.Code != code {
			t.Errorf("%s: %d, want %d", path, rec.Code, code)
		}
	}
	want("/livez", 200)
	want("/readyz", 200)
	want("/healthz", 200)
	_ = s.store.db.Close()
	time.Sleep(1100 * time.Millisecond) // /readyz repeats an answer for a second
	want("/readyz", 503)
	want("/livez", 200)
	want("/healthz", 200)
}

// The app's own port has no /metrics, and what the listener shows has routes, never a path.
func TestMetrics(t *testing.T) {
	start := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	s := newTestServer(t, "bolha", sample(start, 5, true))
	s.now = func() time.Time { return start.Add(70 * time.Minute) }
	m := s.newMetrics()
	h := m.HTTP(s.routes())
	if rec := answer(h, "/metrics"); rec.Code != http.StatusNotFound {
		t.Errorf("/metrics on the app's port: %d, want 404", rec.Code)
	}
	answer(h, "/no-such-page-xyz")
	answer(h, "/api/v1/periods/24h")
	show := func(m *metrics.Registry) string {
		t.Helper()
		var b bytes.Buffer
		if err := m.Write(t.Context(), &b); err != nil {
			t.Fatal(err)
		}
		return b.String()
	}
	got := show(m)
	for _, want := range []string{
		`app_info{app="escudo"`,
		`app_health_status{check="database"} 0`,
		`app_health_status{check="hours"} 0`,
		`http_requests_total{method="GET",route="/api/v1/periods/{period}",code="200"} 1`,
		`http_requests_total{method="GET",route="/",code="404"} 2`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %s in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "no-such-page-xyz") {
		t.Error("a path reached the metrics")
	}
	s.now = func() time.Time { return start.Add(5 * time.Hour) }
	// a new registry: one repeats the health's answer for a moment
	if got := show(s.newMetrics()); !strings.Contains(got, `app_health_status{check="hours"} 1`) {
		t.Errorf("late hours are not degraded in:\n%s", got)
	}
}

func TestMetricsListenIsChecked(t *testing.T) {
	requiredEnv(t)
	if c, err := loadConfig(); err != nil || c.metrics.Listen != "" {
		t.Fatalf("default: %q, %v; want off", c.metrics.Listen, err)
	}
	t.Setenv("ESCUDO_METRICS_LISTEN", "9090")
	if _, err := loadConfig(); err == nil || !strings.Contains(err.Error(), "ESCUDO_METRICS_LISTEN") {
		t.Errorf("a port without a colon: %v", err)
	}
	t.Setenv("ESCUDO_METRICS_LISTEN", ":9090")
	if c, err := loadConfig(); err != nil || c.metrics.Listen != ":9090" {
		t.Errorf("%q, %v", c.metrics.Listen, err)
	}
}
