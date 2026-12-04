# Changelog

All notable changes to escudo. Versions follow [SemVer](https://semver.org/); images are
published as `registry.gutocarvalho.net/images/escudo:<version>-<build>`.

## 0.1.1 — 2026-12-04

- The bolha bar (the menu of the community's services) now shows on the page: the security policy lets it load its list from this same site.

## 0.1.0 — 2026-12-04

- First version. Every 12 hours (at 00:00 and 12:00, Brasília time) escudo reads from the WAF's logs what happened in the window that just closed and shows it: requests and blocks per service, who blocked (CrowdSec, block list, DNSBL, bad behavior, OWASP rules, pace limits), what was tried (secret files, WordPress and PHP, admin panels, API scraping) and the known bots that were refused.
- Only totals are kept: no address, requested page or browser.
- A window with missing logs is marked as incomplete instead of showing low numbers as if they were real.
- Public JSON at `/api/v1/windows` and `/api/v1/windows/latest`; `/status` says whether the newest window is up to date.
