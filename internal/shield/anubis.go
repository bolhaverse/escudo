package shield

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Anubis is what the proof-of-work gate in front of the web pages did in a window. Anubis
// sits behind the WAF, so these requests are already in Window.Requests and are not WAF
// verdicts: they are never added to Window.Blocked.
type Anubis struct {
	Challenges int64            `json:"challenges"` // challenge pages shown (one per request without a pass)
	Passed     int64            `json:"passed"`     // challenges solved by a browser
	Denied     int64            `json:"denied"`     // refused outright by a policy rule
	Rules      map[string]int64 `json:"rules"`      // denials by kind, see AnubisRules
	Sites      []AnubisSite     `json:"sites"`
}

// AnubisSite is one site's Anubis numbers.
type AnubisSite struct {
	Site       string `json:"site"`
	Challenges int64  `json:"challenges"`
	Passed     int64  `json:"passed"`
	Denied     int64  `json:"denied"`
}

// AnubisRules are the kinds of denial, in the order the page lists them. Rule names come
// from the policy file; they are folded into these kinds so a new or custom rule name is
// never published as is.
var AnubisRules = []string{"ai", "cloud", "nouseragent", "headless", "other"}

func anubisRule(name string) string {
	n := strings.ToLower(name)
	switch {
	case strings.Contains(n, "ai-") || strings.HasSuffix(n, "/ai"):
		return "ai"
	case strings.Contains(n, "cloud"):
		return "cloud"
	case strings.Contains(n, "no-user-agent"):
		return "nouseragent"
	case strings.Contains(n, "headless") || strings.Contains(n, "lightpanda"):
		return "headless"
	}
	return "other"
}

// The Anubis log lines (JSON, one per event) that count.
const (
	anubisChallenge = "new challenge issued"
	anubisPassed    = "challenge accepted"
	anubisDenied    = "explicit deny"
)

// anubisQuery counts the three events per message, site and rule. The site sits in the
// line's "host" field, renamed vhost because host is already the node label of the stream.
func (c Config) anubisQuery(rng string) string {
	return fmt.Sprintf("sum by (msg, vhost, rule) (%s)", over(fmt.Sprintf(
		"%s |~ `\"msg\":\"(?:%s|%s|%s)\"` | json msg=\"msg\", vhost=\"host\", rule=\"check_result.name\" | __error__=`` | vhost=~`%s`",
		c.AnubisSelector, anubisChallenge, anubisPassed, anubisDenied, c.sitesRegex()), rng))
}

// CollectAnubis reads the Anubis numbers of the window [start, end). It is separate from
// Collect so windows stored before Anubis was configured can get them later.
func CollectAnubis(ctx context.Context, lk Querier, c Config, start, end time.Time) (*Anubis, error) {
	res, err := lk.Instant(ctx, c.anubisQuery(rangeOf(end.Sub(start))), end)
	if err != nil {
		return nil, fmt.Errorf("anubis: %w", err)
	}
	a := &Anubis{Rules: map[string]int64{}}
	sites := map[string]*AnubisSite{}
	for _, s := range res {
		name := c.SiteOf(s.Labels["vhost"])
		if name == "" {
			continue
		}
		st := sites[name]
		if st == nil {
			st = &AnubisSite{Site: name}
			sites[name] = st
		}
		n := int64(s.Value)
		switch s.Labels["msg"] {
		case anubisChallenge:
			st.Challenges += n
			a.Challenges += n
		case anubisPassed:
			st.Passed += n
			a.Passed += n
		case anubisDenied:
			st.Denied += n
			a.Denied += n
			a.Rules[anubisRule(s.Labels["rule"])] += n
		}
	}
	for _, st := range sites {
		a.Sites = append(a.Sites, *st)
	}
	sortAnubisSites(a.Sites)
	return a, nil
}

func sortAnubisSites(s []AnubisSite) {
	sort.Slice(s, func(i, j int) bool {
		x, y := s[i], s[j]
		if x.Challenges+x.Denied != y.Challenges+y.Denied {
			return x.Challenges+x.Denied > y.Challenges+y.Denied
		}
		return x.Site < y.Site
	})
}
