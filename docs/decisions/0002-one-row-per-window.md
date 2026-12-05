# 0002. One row per window, totals only

- Status: Accepted
- Date: 2026-12-04

## Context

The page shows one 12-hour window at a time and, later, a history. The source (the WAF's logs in
Loki) holds addresses, paths and user agents, and Loki keeps them for 14 days only. The page is
public and must never expose who was blocked or who was protected.

## Decision

Every window is read once, after it closes, into totals (per site, per reason, per category, per
named bot, distinct-address counts) and stored as one SQLite row: the start as the key and the
totals as JSON. Distinct addresses are counted inside Loki (`count(sum by (ip) …)`), so no
address ever reaches the app. A window with gaps in the logs is stored as incomplete, not retried:
the logs will not come back.

## Consequences

The history outlives Loki's retention and the database stays tiny. A new number on the page only
exists from the version that collects it on: old windows can't be re-read once Loki dropped them.
Queries across windows (history, per-site series) decode JSON; fine at two rows a day. A change
in the shape of the totals must keep reading old rows (missing fields are zero).

## Update 2026-12-05 (0.3.0): one row per hour

The stored unit is now the hour (table `hours`), so the page can offer tabs from 1 hour to 7
days, each summed from hours. Coverage is judged over the whole period (5-minute slots with
logs on the worst WAF host), not hour by hour, so a short gap in the log shipping does not mark
a whole day incomplete. Distinct counts are the exception to "sum the rows": the newest hour
also stores them over 6, 12 and 24 hours, and longer periods show them as unknown. Loki reads the
same lines a day as before, in shorter queries; the trailing counts are the only extra load.
