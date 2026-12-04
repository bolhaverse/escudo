package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"io/fs"
	"log"
	"net/http"
	"runtime/debug"
	"strconv"
	"time"

	"gitlab.gutocarvalho.net/open/bolha/escudo/internal/relnotes"
)

type server struct {
	cfg   config
	tmpl  *template.Template
	store *store
	now   func() time.Time
}

func newServer(cfg config, tmpl *template.Template, st *store) *server {
	return &server{cfg: cfg, tmpl: tmpl, store: st, now: time.Now}
}

func parseTemplates() (*template.Template, error) {
	return template.New("").ParseFS(templateFS, "templates/*.html")
}

func (s *server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprintln(w, "ok")
	})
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
	mux.HandleFunc("GET /api/v1/windows", s.handleWindows)
	mux.HandleFunc("GET /api/v1/windows/latest", s.handleLatest)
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
				log.Printf("panic: %s %s: %v\n%s", r.Method, r.URL.Path, v, debug.Stack())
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
	W        *view // the window on the home page; nil before the first one
}

func (s *server) newPage(w http.ResponseWriter, r *http.Request) page {
	lang := s.language(w, r)
	return page{Lang: lang, Family: s.cfg.family, T: translations[lang], Version: version, Path: r.URL.Path}
}

func (s *server) handleIndex(w http.ResponseWriter, r *http.Request) {
	p := s.newPage(w, r)
	ws, err := s.store.recent(2)
	if err != nil {
		log.Printf("index: %v", err)
		s.renderError(w, r, http.StatusInternalServerError)
		return
	}
	if len(ws) > 0 {
		var prev *shieldWindow
		if len(ws) > 1 {
			prev = &ws[1]
		}
		p.W = newView(p.Lang, s.cfg.loc, ws[0], prev)
	}
	s.render(w, http.StatusOK, "index.html", p)
}

// handleStatus is for the uptime monitor: always 200 (the container healthcheck is
// /healthz), with "fresh" when the newest window is at most one cycle old, else "stale".
func (s *server) handleStatus(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	ws, err := s.store.recent(1)
	if err != nil {
		log.Printf("status: %v", err)
		fmt.Fprintln(w, "stale: database error")
		return
	}
	if len(ws) == 0 {
		fmt.Fprintln(w, "stale: no window yet")
		return
	}
	end := ws[0].End
	if s.now().After(end.Add(12*time.Hour + 2*collectDelay + tickEvery)) {
		fmt.Fprintf(w, "stale: newest window ended %s\n", end.UTC().Format(time.RFC3339))
		return
	}
	fmt.Fprintf(w, "fresh: newest window ended %s\n", end.UTC().Format(time.RFC3339))
}

func (s *server) handleLatest(w http.ResponseWriter, r *http.Request) {
	ws, err := s.store.recent(1)
	if err != nil {
		log.Printf("api latest: %v", err)
		s.jsonError(w, http.StatusInternalServerError)
		return
	}
	if len(ws) == 0 {
		s.jsonError(w, http.StatusNotFound)
		return
	}
	s.json(w, ws[0])
}

func (s *server) handleWindows(w http.ResponseWriter, r *http.Request) {
	n := 14
	if v := r.URL.Query().Get("limit"); v != "" {
		var err error
		if n, err = strconv.Atoi(v); err != nil || n < 1 || n > 60 {
			s.jsonError(w, http.StatusBadRequest)
			return
		}
	}
	ws, err := s.store.recent(n)
	if err != nil {
		log.Printf("api windows: %v", err)
		s.jsonError(w, http.StatusInternalServerError)
		return
	}
	if ws == nil {
		ws = []shieldWindow{}
	}
	s.json(w, map[string]any{"windows": ws})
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
