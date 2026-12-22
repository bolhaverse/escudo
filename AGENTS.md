# AGENTS.md — escudo


## Commands

```sh
gofmt -l .                  # must print nothing
go vet ./...
go test -p 1 ./...          # what CI runs (no -race: CI builds with CGO_ENABLED=0)
go install golang.org/x/vuln/cmd/govulncheck@v1.9.0 && "$(go env GOPATH)/bin/govulncheck" ./...
~/storage/bin/sec-check .   # the CI security gates, locally
docker build --build-arg BUILD=local -t escudo:local .
```

Run it: set ESCUDO_LOKI_URL, ESCUDO_SITES and ESCUDO_DATA, `go run .` and open
http://127.0.0.1:8080. Settings are ESCUDO_* variables (`.env.example`). `go run . -hour
2026-12-04T15` reads one hour from Loki and prints it, saving nothing.

## Map

| File | What it holds |
|---|---|
| `main.go` | config from env (ESCUDO_LISTEN, ESCUDO_LANG, ESCUDO_FAMILY), `-healthcheck`, the HTTP server with its timeouts, JSON logs (goweb `logkit`), the stop (goweb `probe`) |
| `server.go` | routes (home with `?p=` tabs, `/status`, `/api/v1/periods/{p}`, `/api/v1/hours`, `/api/v1/windows/latest`), security headers, panic recovery, rendering, error pages |
| `i18n.go` | every text in pt and en; language from `?lang=`, cookie, Accept-Language, ESCUDO_LANG |
| `version.go` | version `X.Y.Z-BUILD` from `VERSION` + CI build number; releases from `CHANGELOG.md` |
| `internal/relnotes/` | copy of open/gcn/relnotes (update with its `sync.sh`, never by hand) |
| `templates/` | `base.html` (head/foot), one file per page, `error.html` |
| `assets/` | `style.css` (copy from open/base/ui, never edited here); app CSS/JS beside it; nothing inline |
| `VISUAL.md` | the visual standard (copy from open/base/ui) |
| `ops_test.go` | `/livez`, `/readyz` and `/metrics` (goweb decisions 0018 and 0020): `/metrics` only on ESCUDO_METRICS_LISTEN, never on the app's port; labels are route patterns and check names |
| `server_test.go`, `app_test.go` | tests for the web side, the worker and the config; `internal/shield/*_test.go` for the queries |
| `.gitlab-ci.yml` | shared security stage + test job + image build on `main` |
| `Dockerfile`, `docker-compose.yml`, `.env.example` | how it runs |
| `docs/decisions/` | one short file per decision that is expensive to change (data model, sign-in, grants, storage) |

## Rules a change must keep

1. **Security headers on every response**, errors and assets included: strict CSP with no
   `unsafe-inline`, `nosniff`, `Referrer-Policy`, frame denial (`TestSecurityHeadersEverywhere`).
   Pages have no inline script, style or event handler (`TestPagesHaveNothingInline`). If a page
   needs more, loosen one directive and write why next to it.
2. **No internal detail on a page.** Database, upstream or file errors are logged; the visitor
   gets the translated error page with the status (`renderError`). Panics cost one request a 500
   (`TestPanicIsContained`).
3. **The healthcheck follows ESCUDO_LISTEN** in every form (`:8080`, `0.0.0.0:9000`, `[::1]:7000`)
   (`TestHealthURL`). Never hardcode the port anywhere else.
4. **Timeouts and limits.** The server has read/write/idle timeouts and a header limit. Every
   handler's own work (outbound calls included) must finish well inside `WriteTimeout`. Every
   read from the network or a client has a size limit (`http.MaxBytesReader`, `io.LimitReader`).
   Outbound HTTP clients have a timeout.
5. **Both languages.** Every text exists in pt and en (`TestTextsInBothLanguages`); e-mails and
   messages the app sends too.
6. **Tests run in CI for real.** If a test needs PostgreSQL or Redis, add the service to the CI
   test job (template in `.gitlab-ci.yml`) and make the test refuse a database whose name does
   not end in `_test`. A test skipped in CI is a gap.
7. **Config only from env**, validated at start with a message that says what is expected.
   Secrets never in the repository, the image or the logs.
8. **Container**: static binary, distroless nonroot (65532), read-only root, no capabilities.
9. **The look is [VISUAL.md](VISUAL.md)**, from `open/base/ui`: `assets/style.css` and
   `VISUAL.md` are copies made by its `sync.sh` (never edit them here; app rules go in a second
   stylesheet) and its `check.sh` must pass. Light and dark, Ubuntu (from `assets/fonts/`, CSP `font-src 'self'`), header with the
   bubble, hero, cards, pills, the fixed footer, badges explained on the page. `ESCUDO_FAMILY` (`bolha` yellow, `gcn` red) sets the accent;
   `new.sh` picks it from the path (`TestFamily`).
10. **Expensive decisions are written down** in `docs/decisions/` (see its README), in the same
    commit as the change. Read them before undoing something that looks odd.

## Rules of this app

- **Only totals leave Loki.** Every query is an aggregate; distinct addresses are counted with
  `count(sum by (ip) …)`, never returned (`TestQueries`). Nothing about an address, path or user
  agent is stored or shown. Tests and testdata use documentation addresses (192.0.2.0/24,
  2001:db8::/32) and example domains, never real log lines.
- **Only the configured sites count.** Every query filters on ESCUDO_SITES; hosts outside it are
  dropped. The repository holds no list of our sites or of sites we leave out.
- **"Blocked" is a WAF verdict**, not a status code: the apps' own 403s are not the shield's.
  Anubis sits behind the WAF: its numbers are a block of their own, never added to "blocked".
- **Anubis rule names are folded** into a closed set of kinds (`AnubisRules`): a rule name from
  the policy file is never published as is.
- **One writer**: the worker in the web process (docs/decisions/0003-one-process.md).

## Releasing

- `VERSION` holds `X.Y.Z`; CI adds the build number (`X.Y.Z-BUILD`, shown in the footer and in
  `/release-notes.json`). A fix is a patch, a new feature or option a minor, a breaking change a
  major; docs, tests or CI alone need no bump.
- Every version needs its `CHANGELOG.md` entry (`TestChangelogHasVersion`). It is also the public
  `/release-notes` page, so write it for the people who use the app. Unreleased work can sit
  under `## Unreleased`.
- Images go to `registry.gutocarvalho.net/images/<app>` (never the project's own registry). Pin
  the immutable `X.Y.Z-BUILD` tag in deployments.
- Code, comments, commits and the README in English; the app's pages in pt and en. Keep commits
  small with a message that says why.

## Security checks

CI runs `go vet`, the `gofmt` check, the tests and govulncheck in the test job, and the shared
security stage from open/base/ci-templates: betterleaks, govulncheck and trivy block; gosec,
semgrep, hadolint, yamllint, shellcheck and poutine inform. Fix findings at the root; for a
false positive use a narrow `#nosec G### -- reason`, never a broader exception. Before a
release that touches sign-in, permissions, outbound requests or user content, also review it
by hand (`bolha-sec` modes 1+2): scanners don't see authorization.
