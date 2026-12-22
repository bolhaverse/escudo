// escudo shows, every 12 hours, what the WAF in front of the community's services blocked:
// requests and blocks per site, who blocked, what was tried and which known bots were
// refused. It reads the WAF's logs from Loki and keeps only aggregates. See README.md.
package main

import (
	"context"
	"embed"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
	_ "time/tzdata" // distroless has no zoneinfo

	"gitlab.gutocarvalho.net/open/base/goweb/logkit"
	"gitlab.gutocarvalho.net/open/base/goweb/metrics"
	"gitlab.gutocarvalho.net/open/bolha/escudo/internal/loki"
	"gitlab.gutocarvalho.net/open/bolha/escudo/internal/shield"
)

//go:embed templates/*.html
var templateFS embed.FS

//go:embed assets
var assetFS embed.FS

// config holds every setting. All of them come from ESCUDO_* environment variables
// (see .env.example); nothing is read from disk.
type config struct {
	listen string // address to listen on, host:port; ":8080" listens on every address
	lang   string // language when the browser asks for neither pt nor en
	family string // bolha (yellow) or gcn (red): the look, see VISUAL.md

	data       string         // directory of the SQLite file
	lokiURL    string         // Loki base URL, read only
	lokiTenant string         // X-Scope-OrgID, when Loki is multi-tenant
	loc        *time.Location // hours and the page's times are in this zone
	since      time.Time      // with an empty database, collect from this hour (else the last day)
	shield     shield.Config

	metrics metrics.Config // the /metrics listener; off when empty
}

func env(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func loadConfig() (config, error) {
	c := config{
		listen: env("ESCUDO_LISTEN", ":8080"),
		lang:   env("ESCUDO_LANG", "en"),
		family: env("ESCUDO_FAMILY", "bolha"),
	}
	if c.family != "bolha" && c.family != "gcn" {
		return c, fmt.Errorf("ESCUDO_FAMILY must be bolha or gcn, got %q", c.family)
	}
	if _, _, err := net.SplitHostPort(c.listen); err != nil {
		return c, fmt.Errorf("ESCUDO_LISTEN must be host:port or :port, got %q", c.listen)
	}
	c.metrics.Listen = os.Getenv("ESCUDO_METRICS_LISTEN")
	if c.metrics.Check() != nil {
		return c, fmt.Errorf("ESCUDO_METRICS_LISTEN must be host:port or :port, got %q", c.metrics.Listen)
	}
	if _, ok := translations[c.lang]; !ok {
		return c, fmt.Errorf("ESCUDO_LANG must be pt or en, got %q", c.lang)
	}
	c.data = env("ESCUDO_DATA", "/data")
	c.lokiURL = os.Getenv("ESCUDO_LOKI_URL")
	if u, err := url.Parse(c.lokiURL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return c, fmt.Errorf("ESCUDO_LOKI_URL must be the Loki base URL, like http://loki.loki:3100, got %q", c.lokiURL)
	}
	c.lokiTenant = os.Getenv("ESCUDO_LOKI_TENANT")
	var err error
	if c.loc, err = time.LoadLocation(env("ESCUDO_TZ", "America/Sao_Paulo")); err != nil {
		return c, fmt.Errorf("ESCUDO_TZ: %v", err)
	}
	if v := os.Getenv("ESCUDO_SINCE"); v != "" {
		if c.since, err = parseHour(v, c.loc); err != nil {
			return c, fmt.Errorf("ESCUDO_SINCE: %v", err)
		}
	}
	c.shield.Selector = env("ESCUDO_LOKI_SELECTOR", `{job="bunkerweb",container="bunkerweb-bunkerweb-1"}`)
	if !shield.ValidSelector(c.shield.Selector) {
		return c, fmt.Errorf(`ESCUDO_LOKI_SELECTOR must be like {job="bunkerweb",container="x"}, got %q`, c.shield.Selector)
	}
	if c.shield.Sites, err = shield.ParseSites(os.Getenv("ESCUDO_SITES")); err != nil {
		return c, fmt.Errorf("ESCUDO_SITES must list the domains to count, like example.org,example.net: %v", err)
	}
	if c.shield.Bots, err = shield.ParseBots(os.Getenv("ESCUDO_BOTS")); err != nil {
		return c, fmt.Errorf("ESCUDO_BOTS: %v", err)
	}
	// ESCUDO_ANUBIS=on is enough with the usual container name; a selector given in the
	// environment of a Deployment can trip a WAF in front of the Kubernetes API (JSON in a string)
	switch v := os.Getenv("ESCUDO_ANUBIS"); v {
	case "on":
		c.shield.AnubisSelector = `{container="anubis"}`
	case "", "off":
	default:
		return c, fmt.Errorf("ESCUDO_ANUBIS must be on or off, got %q", v)
	}
	if v := os.Getenv("ESCUDO_ANUBIS_SELECTOR"); v != "" {
		c.shield.AnubisSelector = v
	}
	if c.shield.AnubisSelector != "" && !shield.ValidSelector(c.shield.AnubisSelector) {
		return c, fmt.Errorf(`ESCUDO_ANUBIS_SELECTOR must be like {container="anubis"}, got %q`, c.shield.AnubisSelector)
	}
	if v := os.Getenv("ESCUDO_EXPECTED_HOSTS"); v != "" {
		if c.shield.ExpectedHosts, err = strconv.Atoi(v); err != nil || c.shield.ExpectedHosts < 0 {
			return c, fmt.Errorf("ESCUDO_EXPECTED_HOSTS must be a number, got %q", v)
		}
	}
	return c, nil
}

// parseHour reads an hour written as 2006-01-02T15.
func parseHour(v string, loc *time.Location) (time.Time, error) {
	t, err := time.ParseInLocation("2006-01-02T15", v, loc)
	if err != nil {
		return time.Time{}, fmt.Errorf("want an hour like 2006-01-02T15, got %q", v)
	}
	return t, nil
}

// healthURL is where the container healthcheck finds the server. It follows
// ESCUDO_LISTEN: a wildcard or empty host means "this machine".
func healthURL(listen string) (string, error) {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return "", err
	}
	switch host {
	case "", "0.0.0.0", "::":
		host = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(host, port) + "/healthz", nil
}

func healthcheck() int {
	u, err := healthURL(env("ESCUDO_LISTEN", ":8080"))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get(u) // #nosec G107 -- local health probe, URL built from our own listen address
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}

func main() {
	health := flag.Bool("healthcheck", false, "probe the local server and exit (for the container healthcheck)")
	hour := flag.String("hour", "", "read one hour (2006-01-02T15) from Loki, print it as JSON and exit; saves nothing")
	flag.Parse()
	if *health {
		os.Exit(healthcheck())
	}
	if *hour == "" { // -hour is a command a person runs: plain text
		logkit.Init("escudo", version) // one JSON object per line from here on
	}
	cfg, err := loadConfig()
	if err != nil {
		logkit.Fatal(err)
	}
	lk := loki.New(cfg.lokiURL, cfg.lokiTenant)
	if *hour != "" {
		os.Exit(printHour(cfg, lk, *hour))
	}
	tmpl, err := parseTemplates()
	if err != nil {
		logkit.Fatal(err)
	}
	st, err := openStore(filepath.Join(cfg.data, "escudo.db"))
	if err != nil {
		logkit.Fatal(err)
	}
	s := newServer(cfg, tmpl, st)
	m := s.newMetrics()
	srv := &http.Server{
		Addr:              cfg.listen,
		Handler:           m.HTTP(s.routes()),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second, // keep every handler's own budget below this
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go (&worker{cfg: cfg, store: st, lk: lk}).run(ctx)
	if err := m.Start(ctx, cfg.metrics.Listen); err != nil {
		logkit.Fatal(err)
	}
	log.Printf("escudo %s listening on %s", version, cfg.listen)
	if err := s.probes.Serve(ctx, srv); err != nil { // returns after the requests in flight end
		logkit.Fatal(err)
	}
}

func printHour(cfg config, lk *loki.Client, v string) int {
	start, err := parseHour(v, cfg.loc)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	w, err := shield.Collect(ctx, lk, cfg.shield, start, start.Add(time.Hour))
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	enc.Encode(struct {
		shield.Window
		Hosts int `json:"hosts"`
	}{w, w.Hosts}) // #nosec G104 -- stdout
	return 0
}
