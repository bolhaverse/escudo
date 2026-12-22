# escudo

A public page that shows, updated every hour, what the web application firewall in front of a
community's services blocked: requests and blocks per service, who blocked, what was tried and
which known bots were refused. It reads the WAF's ([BunkerWeb](https://www.bunkerweb.io/)) logs
from Loki and keeps only totals. It runs at escudo.bolha.io for the bolha.us community.

## Contents

- [Using it](#using-it)
- [Testing and security](#testing-and-security)
- [Architecture](#architecture)
- [Install](#install)
- [Development](#development)
- [License](#license)

## Using it

Open the site: the home page shows the last 24 closed hours, with tabs for 1, 6, 12, 24 and 48
hours and 7 days (`?p=1h` … `?p=7d`; times in `ESCUDO_TZ`). A period whose logs have gaps, or
that has fewer stored hours than it spans, is marked as incomplete. The same data, raw, is public
JSON:

- `GET /api/v1/periods/{1h,6h,12h,24h,48h,7d}`: one period, summed from its hours, with
  `previous_blocked` when the period before it is complete too;
- `GET /api/v1/hours?limit=N`: the newest N hours as stored (1–168, default 24);
- `GET /api/v1/windows/latest`: kept for 0.1/0.2 clients, now the rolling 12 hours;
- `GET /status`: `fresh: …` or `stale: …`, always 200, for an uptime monitor (`/healthz` is the
  container's liveness check and only says the process answers).

Pages are in Portuguese and English: the browser's language is used, and the
PT/EN links switch it (remembered in a cookie). Release notes are at `/release-notes`, and
the same data as JSON at `/release-notes.json`.

## Testing and security

**Every pipeline.** GitLab CI ([`.gitlab-ci.yml`](.gitlab-ci.yml), plus the shared security
stage from `open/base/ci-templates`, file `security.yml`) runs on every push to `main` and on
merge requests. The image is built and published only from `main`.

- Blocking (the pipeline fails and no image is published):
  - `go vet`, a `gofmt` check and the test suite;
  - `govulncheck`: known vulnerabilities in Go code paths this app actually reaches;
  - `betterleaks`: secrets committed to the repository (maintained Gitleaks successor, v1);
  - `trivy`: critical vulnerabilities that have a fix, secrets and misconfigurations.
- Informative (reported, not blocking): `gosec`, `semgrep`, `hadolint` (Dockerfile), `yamllint`,
  and `poutine` (security of the CI pipeline itself).

**The test suite** runs the real routes and templates:

- security headers on every response (CSP without inline code, `nosniff`, referrer and frame
  policies), and no inline script or style in any page, so the CSP really holds;
- the collector against a fake Loki: totals per site (subdomains roll up, other hosts are
  ignored), reasons, exclusive categories, named bots, coverage and incomplete hours, a failed
  query failing the hour; every query is an aggregate filtered on the configured sites;
- periods summed from hours: gaps, fewer hours than the period spans, a short gap that does not
  spoil a day, distinct counts only from the newest hour and unknown past 24 hours, Anubis only
  when every hour has it;
- the category regexes against real line shapes (made-up addresses);
- hour boundaries, what is due and when, catching up after a gap, `ESCUDO_SINCE`;
- the home page, empty and incomplete states, the API and `/status`;
- pages, 404, health check, robots.txt, release notes page and JSON, and that every `VERSION`
  has its changelog entry;
- language choice (query, cookie, browser, default) and every text present in both languages;
- a panic costs one request a 500 without showing its text;
- the container healthcheck finds the server whatever form `ESCUDO_LISTEN` takes; bad settings
  are refused at start.

**Reviews.** None yet beyond the automated checks above. List here what is actually done
(manual review, Strix runs) with dates; don't claim more.

**Reporting a vulnerability.** Write to contato@gutocarvalho.net. Please don't open a public
issue for it.

## Architecture

**Why it exists.** People using the community's services asked whether the shield in front of
them works. A one-off report answered once; this answers twice a day, from the logs themselves,
without exposing anything about the people being protected or the ones being blocked.

**How it works.**

1. Every 5 minutes a worker inside the process checks which closed hours are missing from the
   database (an hour is read 10 minutes after it closes, so late log lines are in).
2. For each one it runs about a dozen LogQL metric queries over the hour (`count_over_time
   [1h]` evaluated at the hour's end): requests per vhost from the access lines, and the
   WAF's verdicts (`denied access from <plugin>`, `is banned with reason`, ModSecurity
   `Access denied`) per site. "Blocked" means a WAF verdict, not any 403: the apps' own
   refusals are not the shield's work.
3. When `ESCUDO_ANUBIS=on` (or `ESCUDO_ANUBIS_SELECTOR`) is set, one more query counts the Anubis events of the window
   (`new challenge issued`, `challenge accepted`, `explicit deny`) per site, and the denials by
   kind of rule (AI bots, cloud networks, no user agent, headless browsers, other: rule names
   are folded into these, never published as is). Anubis sits behind the WAF, so these numbers
   are shown apart and never added to "blocked". The query is best-effort: if it fails, the
   hour is stored without them and the worker fills them in on a later tick, as it does for
   hours stored before the selector was set (as long as Loki still has their logs).
4. A range query counts, per WAF host, the 5-minute slots that have logs. Below 95% for any
   host over a period, or fewer hosts than `ESCUDO_EXPECTED_HOSTS` in an hour, the period is
   incomplete. This covers the WAF's logs only: a gap in the Anubis logs shows as low Anubis
   numbers.
5. Only the totals are stored, one row per hour. Pages and the API show periods summed from
   them, built once per stored hour and kept in memory.
6. Distinct counts (addresses blocked, machines of a named bot) cannot be summed: the same
   address shows up in many hours. The newest hour also gets them over the last 6, 12 and 24
   hours (three more best-effort queries, never while catching up); 48 hours and 7 days show
   them as unknown.

**Components.**

```
browser ──HTTPS──▶ reverse proxy ──HTTP──▶ escudo (one static binary)
                                            ├─ web: pages, API, /status
                                            ├─ worker goroutine ──GET──▶ Loki query API
                                            └─ SQLite (ESCUDO_DATA/escudo.db)
```

**Where data lives.** `ESCUDO_DATA/escudo.db`, one row per hour with its totals, kept
forever (a few KB an hour). The `windows` table of 0.1/0.2 is left in place, unread. No address, path or user agent is ever stored: the queries return
counts, and the distinct-address counts are counted inside Loki (`count(sum by (ip) …)`). The
only thing set in the browser is the language cookie.

## Install

```sh
cp .env.example .env     # adjust if needed
docker compose up -d --build
```

It listens on 127.0.0.1:8080; put it behind your reverse proxy with HTTPS. Run one instance only:
the worker is the only writer of the SQLite file. Settings:

| Variable | Default | Meaning |
|---|---|---|
| `ESCUDO_LISTEN` | `:8080` | address to listen on (`host:port` or `:port`); the healthcheck follows it |
| `ESCUDO_METRICS_LISTEN` | off | where `/metrics` (Prometheus) listens, like `:9090`; a port of its own, with no sign-in: never publish it |
| `ESCUDO_LANG` | `en` | language when the browser asks for neither pt nor en |
| `ESCUDO_DATA` | `/data` | directory of `escudo.db` (writable by uid 65532) |
| `ESCUDO_LOKI_URL` | (required) | Loki base URL; only read queries are sent |
| `ESCUDO_LOKI_TENANT` | | `X-Scope-OrgID`, for a multi-tenant Loki |
| `ESCUDO_LOKI_SELECTOR` | `{job="bunkerweb",container="bunkerweb-bunkerweb-1"}` | stream of the BunkerWeb container |
| `ESCUDO_SITES` | (required) | domains to count, comma separated; each includes its subdomains |
| `ESCUDO_ANUBIS` | `off` | `on` shows the Anubis block, reading `{container="anubis"}` |
| `ESCUDO_ANUBIS_SELECTOR` | | another stream for the Anubis containers (sets `ESCUDO_ANUBIS` on) |
| `ESCUDO_BOTS` | | bots shown by name: `Name=piece of the user agent;…` |
| `ESCUDO_EXPECTED_HOSTS` | `0` | WAF hosts that must have logs for an hour to count |
| `ESCUDO_TZ` | `America/Sao_Paulo` | time zone of the hours and of the page |
| `ESCUDO_SINCE` | | with an empty database, collect from this hour (`2006-01-02T15`); else the last day |

Check the queries against your Loki without saving anything: `escudo -hour 2026-12-04T15`
prints that hour as JSON.

The logs must reach Loki with the BunkerWeb access lines carrying the site as `vhost`
(structured metadata or label) and a `host` label per WAF host. Grafana Alloy does it with
`loki.source.docker` and a `stage.regex` + `stage.structured_metadata` on the first field of the
access line.

The published image is `registry.gutocarvalho.net/images/escudo:<X.Y.Z-BUILD>`.

## Development

See [AGENTS.md](AGENTS.md) for the commands, the map of the code and the rules a change must keep,
and [docs/decisions/](docs/decisions/) for why the expensive choices were made.

## License

MIT. See [LICENSE](LICENSE).
