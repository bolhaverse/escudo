// Package loki is a small read-only client for the Loki query API: instant metric queries
// and range queries. It never sends anything but GET requests with a query.
package loki

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// maxBody caps what we read from Loki. Our queries return a few hundred series at most.
const maxBody = 8 << 20

// Client queries one Loki base URL (http://loki.loki:3100).
type Client struct {
	Base   string
	Tenant string // X-Scope-OrgID, empty when Loki runs without multi-tenancy
	HTTP   *http.Client
}

// New returns a client with a timeout on every request.
func New(base, tenant string) *Client {
	return &Client{Base: strings.TrimRight(base, "/"), Tenant: tenant, HTTP: &http.Client{Timeout: 90 * time.Second}}
}

// Sample is one series of an instant vector: its labels and value.
type Sample struct {
	Labels map[string]string
	Value  float64
}

// Series is one series of a range query: its labels and the values at each step.
type Series struct {
	Labels map[string]string
	Values []float64
}

type response struct {
	Status string `json:"status"`
	Error  string `json:"error"`
	Data   struct {
		ResultType string `json:"resultType"`
		Result     []struct {
			Metric map[string]string `json:"metric"`
			Value  []any             `json:"value"`
			Values [][]any           `json:"values"`
		} `json:"result"`
	} `json:"data"`
}

// Instant runs a metric query evaluated at t.
func (c *Client) Instant(ctx context.Context, query string, t time.Time) ([]Sample, error) {
	v := url.Values{"query": {query}, "time": {strconv.FormatInt(t.Unix(), 10)}}
	r, err := c.get(ctx, "/loki/api/v1/query", v)
	if err != nil {
		return nil, err
	}
	if r.Data.ResultType != "vector" {
		return nil, fmt.Errorf("loki: want a vector, got %q", r.Data.ResultType)
	}
	out := make([]Sample, 0, len(r.Data.Result))
	for _, s := range r.Data.Result {
		if len(s.Value) != 2 {
			return nil, fmt.Errorf("loki: bad sample")
		}
		f, err := number(s.Value[1])
		if err != nil {
			return nil, err
		}
		out = append(out, Sample{Labels: s.Metric, Value: f})
	}
	return out, nil
}

// Range runs a metric query from start to end, one point per step.
func (c *Client) Range(ctx context.Context, query string, start, end time.Time, step time.Duration) ([]Series, error) {
	v := url.Values{"query": {query},
		"start": {strconv.FormatInt(start.Unix(), 10)}, "end": {strconv.FormatInt(end.Unix(), 10)},
		"step": {strconv.Itoa(int(step.Seconds()))}}
	r, err := c.get(ctx, "/loki/api/v1/query_range", v)
	if err != nil {
		return nil, err
	}
	if r.Data.ResultType != "matrix" {
		return nil, fmt.Errorf("loki: want a matrix, got %q", r.Data.ResultType)
	}
	out := make([]Series, 0, len(r.Data.Result))
	for _, s := range r.Data.Result {
		se := Series{Labels: s.Metric}
		for _, p := range s.Values {
			if len(p) != 2 {
				return nil, fmt.Errorf("loki: bad point")
			}
			f, err := number(p[1])
			if err != nil {
				return nil, err
			}
			se.Values = append(se.Values, f)
		}
		out = append(out, se)
	}
	return out, nil
}

func (c *Client) get(ctx context.Context, path string, v url.Values) (*response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.Base+path+"?"+v.Encode(), nil)
	if err != nil {
		return nil, err
	}
	if c.Tenant != "" {
		req.Header.Set("X-Scope-OrgID", c.Tenant)
	}
	res, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, maxBody))
	if err != nil {
		return nil, err
	}
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("loki: %s: %s", res.Status, short(body))
	}
	var r response
	if err := json.Unmarshal(body, &r); err != nil {
		return nil, fmt.Errorf("loki: %v", err)
	}
	if r.Status != "success" {
		return nil, fmt.Errorf("loki: %s", r.Error)
	}
	return &r, nil
}

func number(v any) (float64, error) {
	s, ok := v.(string)
	if !ok {
		return 0, fmt.Errorf("loki: value is not a string")
	}
	return strconv.ParseFloat(s, 64)
}

func short(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}
