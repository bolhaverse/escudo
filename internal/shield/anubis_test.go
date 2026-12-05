package shield

import (
	"context"
	"strings"
	"testing"
	"time"

	"gitlab.gutocarvalho.net/open/bolha/escudo/internal/loki"
)

var anubisCfg = func() Config {
	c := testCfg
	c.AnubisSelector = `{container="anubis"}`
	return c
}()

func TestAnubisQuery(t *testing.T) {
	q := anubisCfg.Queries()["anubis"]
	for _, want := range []string{`{container="anubis"}`, `vhost="host"`, `rule="check_result.name"`, "explicit deny", "new challenge issued", "challenge accepted", `example\.org`, "[12h]"} {
		if !strings.Contains(q, want) {
			t.Errorf("anubis query lacks %q: %s", want, q)
		}
	}
	// "host" is the node label of the stream: extracting the field under that name would
	// overwrite nothing useful and count per node
	if strings.Contains(q, `host="host"`) && !strings.Contains(q, `vhost="host"`) {
		t.Error("the site must be extracted as vhost")
	}
	if _, ok := testCfg.Queries()["anubis"]; ok {
		t.Error("no Anubis query without a selector")
	}
}

func TestCollectAnubis(t *testing.T) {
	f := newFake(anubisCfg)
	f.byName["anubis"] = []loki.Sample{
		s(100, "msg", anubisChallenge, "vhost", "example.org"),
		s(40, "msg", anubisChallenge, "vhost", "elk.example.org"),
		s(30, "msg", anubisPassed, "vhost", "example.org", "rule", "threshold/x"),
		s(20, "msg", anubisDenied, "vhost", "example.org", "rule", "bot/ai-catchall"),
		s(5, "msg", anubisDenied, "vhost", "example.net", "rule", "bot/huawei-cloud"),
		s(3, "msg", anubisDenied, "vhost", "example.net", "rule", "bot/no-user-agent"),
		s(2, "msg", anubisDenied, "vhost", "example.net", "rule", "my-secret-rule"),
		s(1, "msg", anubisDenied, "vhost", "example.net", "rule", "bot/headless-chrome"),
		s(999, "msg", anubisChallenge, "vhost", "other.test"),
	}
	f.cover = []loki.Series{full("a")}
	start := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	w, err := Collect(context.Background(), f, anubisCfg, start, start.Add(12*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	a := w.Anubis
	if a == nil || a.Challenges != 140 || a.Passed != 30 || a.Denied != 31 {
		t.Fatalf("totals: %+v", a)
	}
	if a.Rules["ai"] != 20 || a.Rules["cloud"] != 5 || a.Rules["nouseragent"] != 3 || a.Rules["headless"] != 1 || a.Rules["other"] != 2 || len(a.Rules) != 5 {
		t.Fatalf("rules must fold into the closed set: %v", a.Rules)
	}
	if len(a.Sites) != 2 || a.Sites[0] != (AnubisSite{"example.org", 140, 30, 20}) || a.Sites[1] != (AnubisSite{"example.net", 0, 0, 11}) {
		t.Fatalf("sites: %+v", a.Sites)
	}
	if w.Blocked != 0 || w.Requests != 0 {
		t.Fatalf("Anubis must not change the WAF numbers: %+v", w)
	}
}

func TestAnubisBestEffort(t *testing.T) {
	f := newFake(anubisCfg)
	f.failOn = "anubis"
	f.cover = []loki.Series{full("a")}
	start := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	w, err := Collect(context.Background(), f, anubisCfg, start, start.Add(12*time.Hour))
	if err != nil || w.Anubis != nil || !w.Complete {
		t.Fatalf("a failed Anubis query must keep the window, without Anubis: %v %+v", err, w)
	}
	w, _ = Collect(context.Background(), newFake(testCfg), testCfg, start, start.Add(12*time.Hour))
	if w.Anubis != nil {
		t.Fatal("no Anubis numbers without a selector")
	}
}
