# Changelog

All notable changes to escudo. Versions follow [SemVer](https://semver.org/); images are
published as `registry.gutocarvalho.net/images/escudo:<version>-<build>`.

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
