# 0003. Worker inside the web process

- Status: Accepted
- Date: 2026-12-04

## Context

cve-watch runs its worker as a second container on the same SQLite file. escudo's volume in the
cluster is NFS, where SQLite's WAL across two processes is not safe, and the work is a dozen
queries twice a day.

## Decision

One process: the HTTP server and a worker goroutine that checks every 10 minutes for windows due.
The worker is the only writer. Run one replica.

## Consequences

No job queue and no coordination. Scaling out needs a split (a writer and read-only readers) and a
new decision; nothing here needs that today. A restart during a collection just collects that
window again on the next tick (writes are by window start, idempotent).
