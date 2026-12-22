# Changelog

All notable changes to escudo. Versions follow [SemVer](https://semver.org/); images are
published as `registry.gutocarvalho.net/images/escudo:<version>-<build>`.

## 0.4.0 — 2026-12-22

- `/livez` and `/readyz`, for Kubernetes: the first says the process answers, the second that it can take requests (the database answers and it is not stopping). `/healthz` stays, the same as `/livez`.
- A stop or an update no longer cuts the requests in progress.
- `/metrics` for Prometheus, on a port of its own: `ESCUDO_METRICS_LISTEN` (e.g. `:9090`), off by default. Requests by route, and whether the database and the hourly numbers are well.
- The log is one JSON object per line, plain text on a terminal.

## 0.3.1 — 2026-12-22

- The shared module and the database library are current (goweb 0.35.0, SQLite). Go 1.27. Nothing changes on the page.

## 0.3.0 — 2026-12-05

- Updated every hour instead of twice a day. Tabs pick the period: 1, 6, 12, 24 and 48 hours and 7 days; the page opens on the last 24 hours.
- Every tab compares blocked with the period before it, once both are complete.
- Distinct addresses and machines are shown up to 24 hours. Over longer periods they show as "–": the same address appears in many hours, so they cannot be added up.
- A period that is still filling up (the 7-day tab in its first week) says how many of its hours are in.
- API: `/api/v1/periods/{1h,6h,12h,24h,48h,7d}` and `/api/v1/hours`. `/api/v1/windows/latest` stays, now the rolling 12 hours; the 12-hour list `/api/v1/windows` is gone.

## 0.2.0 — 2026-12-05

- New block: the page challenge (Anubis). On the services' web pages, whoever gets past the WAF still has to solve a quick proof of work in the browser, and known AI bots, cloud scraping networks and requests without identification are refused outright. The page now shows, per window and per service, how many challenges were shown, how many were solved and how many requests Anubis refused, and why.
- These requests already got past the WAF, so they are not added to "blocked".
- Windows stored before this version get their Anubis numbers filled in automatically.

## 0.1.1 — 2026-12-04

- The bolha bar (the menu of the community's services) now shows on the page: the security policy lets it load its list from this same site.

## 0.1.0 — 2026-12-04

- First version. Every 12 hours (at 00:00 and 12:00, Brasília time) escudo reads from the WAF's logs what happened in the window that just closed and shows it: requests and blocks per service, who blocked (CrowdSec, block list, DNSBL, bad behavior, OWASP rules, pace limits), what was tried (secret files, WordPress and PHP, admin panels, API scraping) and the known bots that were refused.
- Only totals are kept: no address, requested page or browser.
- A window with missing logs is marked as incomplete instead of showing low numbers as if they were real.
- Public JSON at `/api/v1/windows` and `/api/v1/windows/latest`; `/status` says whether the newest window is up to date.
