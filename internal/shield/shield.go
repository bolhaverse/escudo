// Package shield turns the WAF's logs in Loki into the numbers of one 12-hour window: requests
// and blocks per site, who blocked, what was tried and which known bots were refused. Only
// aggregates leave this package: no address, path or user agent is kept.
package shield

import (
	"context"
	"fmt"
	"log"
	"regexp"
	"sort"
	"strings"
	"time"

	"gitlab.gutocarvalho.net/open/bolha/escudo/internal/loki"
)

// Querier is the part of the Loki client the collector uses (a fake in tests).
type Querier interface {
	Instant(ctx context.Context, query string, t time.Time) ([]loki.Sample, error)
	Range(ctx context.Context, query string, start, end time.Time, step time.Duration) ([]loki.Series, error)
}

// Bot is a crawler shown by name: Match is a piece of its user agent (case ignored).
type Bot struct {
	Name  string `json:"name"`
	Match string `json:"-"`
}

// Config says what to count. Sites are domains: a host counts for the longest site it equals
// or ends with (elk.example.org counts for example.org). Nothing outside Sites is counted.
type Config struct {
	Selector       string // Loki stream selector of the WAF's own container
	Sites          []string
	Bots           []Bot
	ExpectedHosts  int    // WAF hosts that must have logs for a window to be complete; 0 = any
	AnubisSelector string // Loki stream selector of the Anubis containers; "" = no Anubis numbers
}

var (
	domainRe   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)
	botNameRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,39}$`)
	botMatchRe = regexp.MustCompile(`^[A-Za-z0-9._/+ -]{3,60}$`)
	selectorRe = regexp.MustCompile(`^\{[a-z_]+="[A-Za-z0-9_.-]+"(,[a-z_]+="[A-Za-z0-9_.-]+")*\}$`)
)

// ParseSites reads "a.org, b.net".
func ParseSites(s string) ([]string, error) {
	var out []string
	for _, p := range strings.Split(s, ",") {
		p = strings.ToLower(strings.TrimSpace(p))
		if p == "" {
			continue
		}
		if !domainRe.MatchString(p) {
			return nil, fmt.Errorf("%q is not a domain", p)
		}
		out = append(out, p)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no site given")
	}
	return out, nil
}

// ParseBots reads "Name=user agent piece; Other=piece".
func ParseBots(s string) ([]Bot, error) {
	var out []Bot
	for _, p := range strings.Split(s, ";") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		name, match, ok := strings.Cut(p, "=")
		name, match = strings.TrimSpace(name), strings.TrimSpace(match)
		if !ok || !botNameRe.MatchString(name) || !botMatchRe.MatchString(match) {
			return nil, fmt.Errorf("%q must be Name=piece of the user agent (letters, digits, . _ / + - and spaces)", p)
		}
		out = append(out, Bot{Name: name, Match: match})
	}
	return out, nil
}

// ValidSelector checks a stream selector like {job="bunkerweb",container="x"}.
func ValidSelector(s string) bool { return selectorRe.MatchString(s) }

// SiteOf returns the configured site a host belongs to, or "".
func (c Config) SiteOf(host string) string {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	best := ""
	for _, s := range c.Sites {
		if (host == s || strings.HasSuffix(host, "."+s)) && len(s) > len(best) {
			best = s
		}
	}
	return best
}

// sitesRegex matches a configured site or any of its subdomains (LogQL label filters are
// anchored at both ends).
func (c Config) sitesRegex() string {
	q := make([]string, len(c.Sites))
	for i, s := range c.Sites {
		q[i] = regexp.QuoteMeta(s)
	}
	return `(?i)(?:[a-z0-9-]+\.)*(?:` + strings.Join(q, "|") + `)`
}

// Site is one site's numbers in a window.
type Site struct {
	Site     string `json:"site"`
	Requests int64  `json:"requests"`
	Blocked  int64  `json:"blocked"`
}

// BotCount is one named bot's refused requests and how many addresses it came from.
type BotCount struct {
	Name      string `json:"name"`
	Requests  int64  `json:"requests"`
	Addresses int64  `json:"addresses"` // -1 when unknown
}

// Window is everything the page shows about one 12-hour window.
type Window struct {
	Start       time.Time        `json:"start"`
	End         time.Time        `json:"end"`
	CollectedAt time.Time        `json:"collected_at"`
	Coverage    float64          `json:"coverage"` // share of 5-minute slots with logs, worst WAF host
	Hosts       int              `json:"-"`        // WAF hosts seen (not published)
	Complete    bool             `json:"complete"`
	Requests    int64            `json:"requests"`
	Blocked     int64            `json:"blocked"`
	Addresses   int64            `json:"blocked_addresses"` // -1 when unknown
	Sites       []Site           `json:"sites"`
	Reasons     map[string]int64 `json:"reasons"`
	Categories  map[string]int64 `json:"categories"`
	Bots        []BotCount       `json:"bots"`
	Anubis      *Anubis          `json:"anubis,omitempty"` // nil when not collected (not configured, or the query failed)
}

// Reasons, in the order the page lists them. A ban for bad behavior and the CRS
// (ModSecurity) come from their own log lines; the rest from "denied access from <plugin>".
var Reasons = []string{"crowdsec", "blacklist", "dnsbl", "badbehavior", "modsecurity", "limit", "other"}

var knownReason = map[string]bool{"crowdsec": true, "blacklist": true, "dnsbl": true, "badbehavior": true, "modsecurity": true, "limit": true}

// Categories of what a blocked request asked for, first match wins, "other" for the rest.
var Categories = []string{"secrets", "wordpress", "admin", "api", "other"}

// The request path sits after `request: "GET ` in an access denial and in `[uri "` in a
// ModSecurity denial.
const pathPrefix = `(?i)(?:request: "[a-z]+ |\[uri ")`

var categoryRegex = map[string]string{
	"secrets":   pathPrefix + `[^ "]*(?:\.(?:env|git|aws|ssh|sql|bak|htpasswd|ds_store)\b|credentials|id_rsa)`,
	"wordpress": pathPrefix + `[^ "]*(?:wp-|xmlrpc|\.php\b)`,
	"admin":     pathPrefix + `/(?:admin|administrator|phpmyadmin|pma|manager|cgi-bin|actuator|console|solr|boaform|hnap1)\b`,
	"api":       pathPrefix + `/(?:api/|nodeinfo|\.well-known/|users/|tags/|explore)`,
}

// The three kinds of line that are a WAF verdict, and where each keeps the site.
const (
	deniedLine = `\[ACCESS\] denied access from `
	bannedLine = `\[ACCESS\] IP \S+ is banned with reason `
	modsecLine = `ModSecurity: Access denied`
	serverRe   = `(?:, server: |\[hostname ")(?P<server>[^,"]+)`
	accessLine = `" [0-9]{3} [0-9-]+ "`
	refusedRe  = `" (?:403|444) [0-9-]+ "` // what BunkerWeb answers a denied request
)

// blocked is every verdict line of the configured sites.
func (c Config) blocked() string {
	return fmt.Sprintf("%s |~ `%s|%s|%s` | regexp `%s` | server=~`%s`",
		c.Selector, deniedLine, bannedLine, modsecLine, serverRe, c.sitesRegex())
}

func over(expr string) string { return "count_over_time(" + expr + " [12h])" }

// Queries returns every query of a window, by name (exported for the tests and -dry-run).
func (c Config) Queries() map[string]string {
	sites := c.sitesRegex()
	q := map[string]string{
		"requests": fmt.Sprintf("sum by (vhost) (%s)", over(fmt.Sprintf("%s |~ `%s` | vhost=~`%s`", c.Selector, accessLine, sites))),
		"denied": fmt.Sprintf("sum by (reason, server) (%s)", over(fmt.Sprintf("%s |~ `%s` | regexp `%s` | server=~`%s` | regexp `denied access from (?P<reason>[a-z]+)`",
			c.Selector, deniedLine, serverRe, sites))),
		"banned": fmt.Sprintf("sum by (reason, server) (%s)", over(fmt.Sprintf("%s |~ `%s` | regexp `%s` | server=~`%s` | regexp `is banned with reason (?P<reason>[a-z ]+?) \\(`",
			c.Selector, bannedLine, serverRe, sites))),
		"modsecurity": fmt.Sprintf("sum by (server) (%s)", over(fmt.Sprintf("%s |~ `%s` | regexp `%s` | server=~`%s`",
			c.Selector, modsecLine, serverRe, sites))),
		"addresses": fmt.Sprintf("count(sum by (ip) (%s))", over(c.blocked()+" | regexp `(?:client: |\\[client )(?P<ip>[0-9A-Fa-f:.]+)`")),
	}
	var not []string
	for _, cat := range Categories {
		re, ok := categoryRegex[cat]
		if !ok {
			continue
		}
		expr := c.blocked() + " |~ `" + re + "`"
		for _, n := range not {
			expr += " !~ `" + n + "`"
		}
		q["category:"+cat] = fmt.Sprintf("sum(%s)", over(expr))
		not = append(not, re)
	}
	for i, b := range c.Bots {
		refused := fmt.Sprintf("%s |~ `%s` |~ `(?i)%s` | vhost=~`%s`", c.Selector, refusedRe, regexp.QuoteMeta(b.Match), sites)
		q[fmt.Sprintf("bot:%d:requests", i)] = fmt.Sprintf("sum(%s)", over(refused))
		q[fmt.Sprintf("bot:%d:addresses", i)] = fmt.Sprintf("count(sum by (ip) (%s))", over(refused+" | regexp `^\\S+ (?P<ip>\\S+) `"))
	}
	if c.AnubisSelector != "" {
		q["anubis"] = c.anubisQuery()
	}
	return q
}

// coverageQuery counts log lines per WAF host in 5-minute slots.
func (c Config) coverageQuery() string {
	return fmt.Sprintf("sum by (host) (count_over_time(%s [5m]))", c.Selector)
}

// Collect reads one window [start, end) from Loki.
func Collect(ctx context.Context, lk Querier, c Config, start, end time.Time) (Window, error) {
	w := Window{Start: start, End: end, Reasons: map[string]int64{}, Categories: map[string]int64{}}
	q := c.Queries()
	run := func(name string) ([]loki.Sample, error) {
		s, err := lk.Instant(ctx, q[name], end)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		return s, nil
	}
	sites := map[string]*Site{}
	site := func(host string) *Site {
		name := c.SiteOf(host)
		if name == "" {
			return nil
		}
		if sites[name] == nil {
			sites[name] = &Site{Site: name}
		}
		return sites[name]
	}

	res, err := run("requests")
	if err != nil {
		return w, err
	}
	for _, s := range res {
		if st := site(s.Labels["vhost"]); st != nil {
			st.Requests += int64(s.Value)
		}
	}
	for _, name := range []string{"denied", "banned", "modsecurity"} {
		res, err := run(name)
		if err != nil {
			return w, err
		}
		for _, s := range res {
			st := site(s.Labels["server"])
			if st == nil {
				continue
			}
			reason := name
			if name != "modsecurity" {
				reason = strings.ReplaceAll(s.Labels["reason"], " ", "")
			}
			if !knownReason[reason] {
				reason = "other"
			}
			n := int64(s.Value)
			st.Blocked += n
			w.Reasons[reason] += n
		}
	}
	for _, st := range sites {
		w.Sites = append(w.Sites, *st)
		w.Requests += st.Requests
		w.Blocked += st.Blocked
	}
	sort.Slice(w.Sites, func(i, j int) bool {
		if w.Sites[i].Requests != w.Sites[j].Requests {
			return w.Sites[i].Requests > w.Sites[j].Requests
		}
		return w.Sites[i].Site < w.Sites[j].Site
	})

	// distinct addresses can hit Loki's series limit on a heavy day: then the window keeps
	// its other numbers and this one is unknown (-1), instead of stalling every later window
	if w.Addresses, err = scalar(run("addresses")); err != nil {
		log.Printf("shield: %v (addresses left unknown)", err)
		w.Addresses = -1
	}
	var named int64
	for _, cat := range Categories {
		if cat == "other" {
			continue
		}
		n, err := scalar(run("category:" + cat))
		if err != nil {
			return w, err
		}
		w.Categories[cat] = n
		named += n
	}
	w.Categories["other"] = max(w.Blocked-named, 0)

	for i, b := range c.Bots {
		req, err := scalar(run(fmt.Sprintf("bot:%d:requests", i)))
		if err != nil {
			return w, err
		}
		addr, err := scalar(run(fmt.Sprintf("bot:%d:addresses", i)))
		if err != nil {
			log.Printf("shield: %v (addresses left unknown)", err)
			addr = -1
		}
		if req > 0 {
			w.Bots = append(w.Bots, BotCount{Name: b.Name, Requests: req, Addresses: addr})
		}
	}
	sort.SliceStable(w.Bots, func(i, j int) bool { return w.Bots[i].Requests > w.Bots[j].Requests })

	if w.Coverage, w.Hosts, err = coverage(ctx, lk, c, start, end); err != nil {
		return w, err
	}
	// best-effort like the addresses: a failed Anubis query leaves the field nil, and the
	// worker fills it in on a later tick
	if c.AnubisSelector != "" {
		if w.Anubis, err = CollectAnubis(ctx, lk, c, end); err != nil {
			log.Printf("shield: %v (left for a later tick)", err)
		}
	}
	w.Complete = w.Coverage >= 0.95 && w.Hosts >= c.ExpectedHosts && w.Hosts > 0
	w.CollectedAt = time.Now().UTC()
	return w, nil
}

// coverage is the share of 5-minute slots with logs, for the worst WAF host.
func coverage(ctx context.Context, lk Querier, c Config, start, end time.Time) (float64, int, error) {
	const step = 5 * time.Minute
	series, err := lk.Range(ctx, c.coverageQuery(), start.Add(step), end, step)
	if err != nil {
		return 0, 0, fmt.Errorf("coverage: %w", err)
	}
	slots := float64(end.Sub(start) / step)
	worst := 1.0
	for _, s := range series {
		n := 0
		for _, v := range s.Values {
			if v > 0 {
				n++
			}
		}
		worst = min(worst, float64(n)/slots)
	}
	if len(series) == 0 {
		worst = 0
	}
	return worst, len(series), nil
}

func scalar(s []loki.Sample, err error) (int64, error) {
	if err != nil {
		return 0, err
	}
	var n float64
	for _, x := range s {
		n += x.Value
	}
	return int64(n), nil
}
