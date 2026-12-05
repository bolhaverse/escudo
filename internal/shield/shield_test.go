package shield

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	"gitlab.gutocarvalho.net/open/bolha/escudo/internal/loki"
)

// fake answers each query of Config.Queries by name; addresses and hosts are made up.
type fake struct {
	byName  map[string][]loki.Sample
	names   map[string]string // query text → name
	cover   []loki.Series
	asked   []string
	failOn  string
	atTimes []time.Time
}

func newFake(c Config) *fake {
	f := &fake{byName: map[string][]loki.Sample{}, names: map[string]string{}}
	for name, q := range c.Queries("1h") {
		f.names[q] = name
	}
	return f
}

func (f *fake) Instant(_ context.Context, q string, t time.Time) ([]loki.Sample, error) {
	name, ok := f.names[q]
	if !ok {
		return nil, fmt.Errorf("unknown query %q", q)
	}
	f.asked = append(f.asked, name)
	f.atTimes = append(f.atTimes, t)
	if name == f.failOn {
		return nil, fmt.Errorf("boom")
	}
	return f.byName[name], nil
}

func (f *fake) Range(_ context.Context, q string, start, end time.Time, step time.Duration) ([]loki.Series, error) {
	return f.cover, nil
}

func s(v float64, kv ...string) loki.Sample {
	l := map[string]string{}
	for i := 0; i+1 < len(kv); i += 2 {
		l[kv[i]] = kv[i+1]
	}
	return loki.Sample{Labels: l, Value: v}
}

func full(host string) loki.Series {
	v := make([]float64, 12)
	for i := range v {
		v[i] = 1
	}
	return loki.Series{Labels: map[string]string{"host": host}, Values: v}
}

var testCfg = Config{
	Selector: `{job="waf",container="waf-1"}`,
	Sites:    []string{"example.org", "example.net", "sub.example.org"},
	Bots:     []Bot{{Name: "Crawly", Match: "crawly.example"}},
}

func TestSiteOf(t *testing.T) {
	for host, want := range map[string]string{
		"example.org": "example.org", "elk.example.org": "example.org", "a.sub.example.org": "sub.example.org",
		"EXAMPLE.NET.": "example.net", "badexample.org": "", "example.org.evil.test": "", "": "",
	} {
		if got := testCfg.SiteOf(host); got != want {
			t.Errorf("SiteOf(%q) = %q, want %q", host, got, want)
		}
	}
}

func TestCollect(t *testing.T) {
	f := newFake(testCfg)
	f.byName["requests"] = []loki.Sample{s(1000, "vhost", "example.org"), s(500, "vhost", "elk.example.org"), s(200, "vhost", "example.net"), s(99, "vhost", "other.test")}
	f.byName["denied"] = []loki.Sample{s(100, "reason", "crowdsec", "server", "example.org"), s(5, "reason", "dnsbl", "server", "example.net"), s(3, "reason", "weird", "server", "example.net"), s(50, "reason", "crowdsec", "server", "other.test")}
	f.byName["banned"] = []loki.Sample{s(7, "reason", "bad behavior", "server", "elk.example.org")}
	f.byName["modsecurity"] = []loki.Sample{s(10, "server", "example.net")}
	f.byName["addresses"] = []loki.Sample{s(42)}
	f.byName["category:secrets"] = []loki.Sample{s(20)}
	f.byName["category:api"] = []loki.Sample{s(80)}
	f.byName["bot:0:requests"] = []loki.Sample{s(90)}
	f.byName["bot:0:addresses"] = []loki.Sample{s(3)}
	f.cover = []loki.Series{full("a"), full("b")}
	start := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	w, err := Collect(context.Background(), f, testCfg, start, start.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if w.Requests != 1700 || w.Blocked != 125 || w.Addresses != 42 || !w.Complete || w.Coverage != 1 {
		t.Fatalf("totals: %+v", w)
	}
	if len(w.Sites) != 2 || w.Sites[0] != (Site{"example.org", 1500, 107}) || w.Sites[1] != (Site{"example.net", 200, 18}) {
		t.Fatalf("sites: %+v", w.Sites)
	}
	if w.Reasons["crowdsec"] != 100 || w.Reasons["badbehavior"] != 7 || w.Reasons["modsecurity"] != 10 || w.Reasons["other"] != 3 || w.Reasons["dnsbl"] != 5 {
		t.Fatalf("reasons: %v", w.Reasons)
	}
	if w.Categories["secrets"] != 20 || w.Categories["api"] != 80 || w.Categories["other"] != 25 {
		t.Fatalf("categories: %v", w.Categories)
	}
	if len(w.Bots) != 1 || w.Bots[0] != (BotCount{"Crawly", 90, 3}) {
		t.Fatalf("bots: %+v", w.Bots)
	}
	for _, at := range f.atTimes {
		if !at.Equal(start.Add(time.Hour)) {
			t.Fatalf("query evaluated at %v, want the window end", at)
		}
	}
}

func TestCollectIncomplete(t *testing.T) {
	f := newFake(testCfg)
	half := full("a")
	half.Values = half.Values[:5]
	f.cover = []loki.Series{full("b"), half}
	start := time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
	w, err := Collect(context.Background(), f, testCfg, start, start.Add(time.Hour))
	if err != nil || w.Complete || w.Coverage > 0.42 || w.Coverage < 0.41 {
		t.Fatalf("half a host's logs must make the window incomplete: %v %+v", err, w)
	}
	f.cover = []loki.Series{full("a")}
	c := testCfg
	c.ExpectedHosts = 2
	if w, _ := Collect(context.Background(), f, c, start, start.Add(time.Hour)); w.Complete {
		t.Fatal("a missing WAF host must make the window incomplete")
	}
	f.cover = nil
	if w, _ := Collect(context.Background(), f, testCfg, start, start.Add(time.Hour)); w.Complete || w.Coverage != 0 {
		t.Fatal("no logs at all is not complete")
	}
}

func TestCollectError(t *testing.T) {
	f := newFake(testCfg)
	f.failOn = "modsecurity"
	if _, err := Collect(context.Background(), f, testCfg, hourStart, hourStart.Add(time.Hour)); err == nil || !strings.Contains(err.Error(), "modsecurity") {
		t.Fatalf("a failed query must fail the window: %v", err)
	}
}

// The queries only ever filter on configured sites and keep no address in their output.
func TestQueries(t *testing.T) {
	q := testCfg.Queries("1h")
	for name, text := range q {
		if !strings.HasPrefix(text, "sum") && !strings.HasPrefix(text, "count(") {
			t.Errorf("%s is not an aggregate: %s", name, text)
		}
		if strings.Contains(text, "by (ip)") && !strings.HasPrefix(text, "count(sum by (ip)") {
			t.Errorf("%s returns addresses: %s", name, text)
		}
		if !strings.Contains(text, `example\.org`) {
			t.Errorf("%s does not filter on the sites: %s", name, text)
		}
		if !strings.Contains(text, "[1h]") {
			t.Errorf("%s is not over 1h: %s", name, text)
		}
	}
	for _, name := range []string{"requests", "denied", "banned", "modsecurity", "addresses", "category:secrets", "category:wordpress", "category:admin", "category:api", "bot:0:requests", "bot:0:addresses"} {
		if q[name] == "" {
			t.Errorf("no query %s", name)
		}
	}
	// categories are exclusive: each one excludes the ones before it
	if !strings.Contains(q["category:api"], "!~") || strings.Contains(q["category:secrets"], "!~") {
		t.Error("categories are not chained")
	}
	if !strings.Contains(q["bot:0:requests"], `crawly\.example`) {
		t.Error("bot match is not quoted")
	}
}

// The category regexes, as LogQL would run them on real line shapes (made-up addresses).
func TestCategoryRegexes(t *testing.T) {
	lines := map[string]string{
		`2026/12/04 21:04:08 [warn] 1#1: *1 [ACCESS] denied access from crowdsec : CrowdSec bouncer denied request, client: 192.0.2.10, server: example.org, request: "GET /.env HTTP/1.1", host: "example.org"`:            "secrets",
		`2026/12/04 21:04:08 [warn] 1#1: *1 [ACCESS] IP 192.0.2.11 is banned with reason bad behavior (100s remaining), client: 192.0.2.11, server: example.org, request: "POST /xmlrpc.php HTTP/1.1", host: "example.org"`: "wordpress",
		`2026/12/04 21:04:08 [warn] 1#1: *1 [ACCESS] denied access from blacklist : x, client: 192.0.2.12, server: example.org, request: "GET /phpmyadmin/ HTTP/1.1", host: "example.org"`:                                  "admin",
		`2026/12/04 21:04:08 [warn] 1#1: *1 [ACCESS] denied access from limit : x, client: 192.0.2.13, server: example.org, request: "GET /admin HTTP/1.1", host: "example.org"`:                                            "admin",
		`2026/12/04 21:04:08 [warn] 1#1: *1 [ACCESS] denied access from crowdsec : x, client: 2001:db8::1, server: example.org, request: "GET /api/v1/statuses/1/context HTTP/1.1", host: "example.org"`:                    "api",
		`2026/12/04 20:58:10 [error] 1#1: *1 [client 192.0.2.14] ModSecurity: Access denied with code 403 (phase 2). [id "949110"] [hostname "example.org"] [uri "/cgi-bin/luci"] [unique_id "x"]`:                          "admin",
		`2026/12/04 21:04:08 [warn] 1#1: *1 [ACCESS] denied access from crowdsec : x, client: 192.0.2.15, server: example.org, request: "GET / HTTP/1.1", host: "example.org"`:                                              "other",
	}
	for line, want := range lines {
		got := "other"
		for _, cat := range Categories {
			if re, ok := categoryRegex[cat]; ok && regexp.MustCompile(re).MatchString(line) {
				got = cat
				break
			}
		}
		if got != want {
			t.Errorf("%s: got %s, want %s", line[60:110], got, want)
		}
		if !regexp.MustCompile(serverRe).MatchString(line) {
			t.Errorf("server not found in %s", line)
		}
	}
}

func TestParse(t *testing.T) {
	if s, err := ParseSites(" Example.org, example.net ,"); err != nil || len(s) != 2 || s[0] != "example.org" {
		t.Fatalf("ParseSites: %v %v", s, err)
	}
	for _, bad := range []string{"", "example", "exa mple.org", "a.org,`x`.org", "*.example.org"} {
		if _, err := ParseSites(bad); err == nil {
			t.Errorf("ParseSites(%q) accepted", bad)
		}
	}
	if b, err := ParseBots("Crawly=crawly.example; Other Bot = OtherBot/1.0"); err != nil || len(b) != 2 || b[1].Name != "Other Bot" || b[1].Match != "OtherBot/1.0" {
		t.Fatalf("ParseBots: %+v %v", b, err)
	}
	for _, bad := range []string{"x", "Name=", "Name=a`b`c", "=abc", "Name=ab"} {
		if _, err := ParseBots(bad); err == nil {
			t.Errorf("ParseBots(%q) accepted", bad)
		}
	}
	if !ValidSelector(`{job="bunkerweb",container="bunkerweb-bunkerweb-1"}`) || ValidSelector("{job=~\".+\"}") || ValidSelector(`{job="a"} |= "x"`) {
		t.Error("ValidSelector")
	}
}

// A failed distinct-address count leaves the number unknown and keeps the window.
func TestAddressesBestEffort(t *testing.T) {
	f := newFake(testCfg)
	f.failOn = "addresses"
	f.cover = []loki.Series{full("a")}
	w, err := Collect(context.Background(), f, testCfg, hourStart, hourStart.Add(time.Hour))
	if err != nil || w.Addresses != -1 {
		t.Fatalf("addresses failure: %v %d", err, w.Addresses)
	}
}

var hourStart = time.Date(2026, 12, 4, 15, 0, 0, 0, time.UTC)

// The trailing distinct counts run over the span asked for and stay best-effort.
func TestTrailing(t *testing.T) {
	f := &fake{byName: map[string][]loki.Sample{}, names: map[string]string{}}
	for name, q := range testCfg.distinctQueries("24h") {
		f.names[q] = name
		if !strings.Contains(q, "[24h]") {
			t.Errorf("%s not over 24h: %s", name, q)
		}
	}
	f.byName["addresses"] = []loki.Sample{s(500)}
	f.failOn = "bot:0:addresses"
	d := Trailing(context.Background(), f, testCfg, hourStart, 24*time.Hour)
	if d.Addresses != 500 || d.Bots["Crawly"] != -1 {
		t.Fatalf("trailing: %+v", d)
	}
}
