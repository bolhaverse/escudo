package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html/template"
	"io/fs"
	"log"
	"log/slog"
	"net/http"
	"runtime/debug"
	"strconv"
	"time"

	"gitlab.gutocarvalho.net/open/base/goweb/api"
	"gitlab.gutocarvalho.net/open/base/goweb/metrics"
	"gitlab.gutocarvalho.net/open/base/goweb/probe"
	"gitlab.gutocarvalho.net/open/bolha/escudo/internal/relnotes"
	"gitlab.gutocarvalho.net/open/bolha/escudo/internal/shield"
)

type server struct {
	cfg   config
	tmpl  *template.Template
	store *store
	now   func() time.Time

	probes *probe.Probes // /livez, /readyz and the stop
}

func newServer(cfg config, tmpl *template.Template, st *store) *server {
	s := &server{cfg: cfg, tmpl: tmpl, store: st, now: time.Now, probes: probe.New()}
	s.probes.Check("database", st.db.PingContext)
	return s
}

// newMetrics is what the ESCUDO_METRICS_LISTEN listener shows: the requests by route, the
// database and whether the hours are coming in.
func (s *server) newMetrics() *metrics.Registry {
	m := metrics.New("escudo", version)
	m.Health(s.health)
	return m
}

func (s *server) health(ctx context.Context) api.Health {
	h := api.Health{App: "escudo", Version: version, Checks: map[string]api.Check{
		"database": {Status: api.StatusOK, At: api.Time(s.now())},
		"hours":    {Status: api.StatusOK},
	}}
	if err := s.store.db.PingContext(ctx); err != nil {
		log.Printf("health: database: %v", err)
		h.Checks["database"] = api.Check{Status: api.StatusDown}
	}
	snap, err := s.store.periods()
	switch {
	case err != nil || snap.newest.IsZero():
		h.Checks["hours"] = api.Check{Status: api.StatusDegraded}
	case s.stale(snap.newest):
		h.Checks["hours"] = api.Check{Status: api.StatusDegraded, At: api.Time(snap.newest)}
	default:
		h.Checks["hours"] = api.Check{Status: api.StatusOK, At: api.Time(snap.newest)}
	}
	return h
}

// stale: the newest hour ended more than one cycle ago.
func (s *server) stale(end time.Time) bool {
	return s.now().After(end.Add(time.Hour + 2*collectDelay + 2*tickEvery))
}

func parseTemplates() (*template.Template, error) {
	return template.New("").ParseFS(templateFS, "templates/*.html")
}

func (s *server) routes() http.Handler {
	mux := http.NewServeMux()
	s.probes.Register(mux)                      // /livez and /readyz
	mux.Handle("GET /healthz", s.probes.Live()) // the old name, for the container healthcheck
	mux.HandleFunc("GET /robots.txt", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprint(w, "User-agent: *\nDisallow: /\n")
	})
	assets, err := fs.Sub(assetFS, "assets")
	if err != nil {
		panic(err)
	}
	mux.Handle("GET /assets/", http.StripPrefix("/assets/", http.FileServerFS(assets)))
	mux.HandleFunc("GET /{$}", s.handleIndex)
	mux.HandleFunc("GET /status", s.handleStatus)
	mux.HandleFunc("GET /api/v1/periods/{period}", s.handlePeriod)
	mux.HandleFunc("GET /api/v1/hours", s.handleHours)
	// 0.1/0.2 served 12-hour windows here; it is now the rolling 12 hours
	mux.HandleFunc("GET /api/v1/windows/latest", func(w http.ResponseWriter, r *http.Request) {
		r.SetPathValue("period", "12h")
		s.handlePeriod(w, r)
	})
	mux.HandleFunc("GET /release-notes", s.handleNotes)
	mux.Handle("GET /release-notes.json", relnotes.JSONHandler("escudo", version, releases))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		s.renderError(w, r, http.StatusNotFound)
	})
	return recoverPanics(securityHeaders(mux))
}

// securityHeaders go on every response. The CSP allows only the app's own files: no
// inline script or style, no third party. Loosen it per directive, with a comment
// saying why, when a page really needs more.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		// connect-src 'self': the bolha bar the edge injects (/__bolha/bar.js) fetches its
		// /__bolha/services.json from this same origin
		h.Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; script-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		h.Set("X-Robots-Tag", "noindex, nofollow")
		next.ServeHTTP(w, r)
	})
}

// recoverPanics turns a panic in one request into a 500 for that request only, and
// logs the stack. The visitor never sees the panic text.
func recoverPanics(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if v := recover(); v != nil {
				if v == http.ErrAbortHandler {
					panic(v)
				}
				slog.Error("panic", "method", r.Method, "path", r.URL.Path, "panic", fmt.Sprint(v), "stack", string(debug.Stack()))
				http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// page is what every template gets.
type page struct {
	Lang     string
	Family   string // bolha | gcn: picks the accent and the "part of" link (VISUAL.md)
	T        map[string]string
	Version  string
	Path     string
	Notes    bool
	Releases template.HTML
	Status   int
	W        *view // the period on the home page; nil before the first hour
	Tabs     []tab
}

// tab is one period link above the numbers.
type tab struct {
	Name, Label, Href string
	Current           bool
}

func (s *server) newPage(w http.ResponseWriter, r *http.Request) page {
	lang := s.language(w, r)
	return page{Lang: lang, Family: s.cfg.family, T: translations[lang], Version: version, Path: r.URL.Path}
}

func (s *server) handleIndex(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("p")
	if name == "" {
		name = shield.DefaultPeriod
	}
	if _, ok := shield.PeriodByName(name); !ok {
		s.renderError(w, r, http.StatusNotFound)
		return
	}
	p := s.newPage(w, r)
	for _, per := range shield.Periods {
		href := "/?p=" + per.Name
		if per.Name == shield.DefaultPeriod {
			href = "/"
		}
		p.Tabs = append(p.Tabs, tab{per.Name, p.T["p_"+per.Name], href, per.Name == name})
	}
	snap, err := s.store.periods()
	if err != nil {
		log.Printf("index: %v", err)
		s.renderError(w, r, http.StatusInternalServerError)
		return
	}
	if !snap.newest.IsZero() {
		prev := snap.prev[name]
		p.W = newView(p.Lang, s.cfg.loc, snap.periods[name], &prev)
	}
	s.render(w, http.StatusOK, "index.html", p)
}

// handleStatus is for the uptime monitor: always 200 (the container healthcheck is
// /healthz), with "fresh" when the newest hour is at most one cycle old, else "stale".
func (s *server) handleStatus(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	snap, err := s.store.periods()
	if err != nil {
		log.Printf("status: %v", err)
		fmt.Fprintln(w, "stale: database error")
		return
	}
	if snap.newest.IsZero() {
		fmt.Fprintln(w, "stale: no hour yet")
		return
	}
	end := snap.newest
	if s.stale(end) {
		fmt.Fprintf(w, "stale: newest hour ended %s\n", end.UTC().Format(time.RFC3339))
		return
	}
	fmt.Fprintf(w, "fresh: newest hour ended %s\n", end.UTC().Format(time.RFC3339))
}

// periodJSON is a period as the API shows it: the summed numbers and, when the period
// before it is complete too, how blocked changed.
type periodJSON struct {
	Period string `json:"period"`
	shield.Window
	PreviousBlocked *int64 `json:"previous_blocked,omitempty"`
}

func (s *server) handlePeriod(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("period")
	if _, ok := shield.PeriodByName(name); !ok {
		s.jsonError(w, http.StatusNotFound)
		return
	}
	snap, err := s.store.periods()
	if err != nil {
		log.Printf("api period: %v", err)
		s.jsonError(w, http.StatusInternalServerError)
		return
	}
	if snap.newest.IsZero() {
		s.jsonError(w, http.StatusNotFound)
		return
	}
	out := periodJSON{Period: name, Window: snap.periods[name]}
	if prev := snap.prev[name]; prev.Complete && out.Complete {
		out.PreviousBlocked = &prev.Blocked
	}
	s.json(w, out)
}

func (s *server) handleHours(w http.ResponseWriter, r *http.Request) {
	n := 24
	if v := r.URL.Query().Get("limit"); v != "" {
		var err error
		if n, err = strconv.Atoi(v); err != nil || n < 1 || n > 168 {
			s.jsonError(w, http.StatusBadRequest)
			return
		}
	}
	ws, err := s.store.recent(n)
	if err != nil {
		log.Printf("api hours: %v", err)
		s.jsonError(w, http.StatusInternalServerError)
		return
	}
	if ws == nil {
		ws = []shield.Window{}
	}
	s.json(w, map[string]any{"hours": ws})
}

func (s *server) json(w http.ResponseWriter, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		log.Printf("json: %v", err)
		s.jsonError(w, http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.Header().Set("Access-Control-Allow-Origin", "*") // public aggregates, no cookies involved
	w.Write(b)                                         // #nosec G104 -- the client went away
}

func (s *server) jsonError(w http.ResponseWriter, status int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	fmt.Fprintf(w, "{\"error\":%q}\n", http.StatusText(status))
}

func (s *server) handleNotes(w http.ResponseWriter, r *http.Request) {
	p := s.newPage(w, r)
	p.Notes, p.Releases = true, relnotes.HTML(releases)
	s.render(w, http.StatusOK, "notes.html", p)
}

// renderError shows a translated error page. Never put an internal error's text
// (database, upstream API, file paths) on a page: log it and show the status.
func (s *server) renderError(w http.ResponseWriter, r *http.Request, status int) {
	p := s.newPage(w, r)
	p.Status = status
	s.render(w, status, "error.html", p)
}

// render executes into a buffer first, so a template error becomes a clean 500
// instead of half a page.
func (s *server) render(w http.ResponseWriter, status int, name string, data page) {
	var buf bytes.Buffer
	if err := s.tmpl.ExecuteTemplate(&buf, name, data); err != nil {
		log.Printf("template %s: %v", name, err)
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	w.Write(buf.Bytes()) // #nosec G104 -- the client went away; nothing to do
}
