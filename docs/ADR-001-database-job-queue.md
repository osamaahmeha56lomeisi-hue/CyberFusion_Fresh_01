# ADR-001 — PostgreSQL-Backed Job Queue

- **Status:** Accepted for MVP
- **Date:** 2026-11-05

## Context
Gate 3 introduced persistent jobs and an Outbox pattern in PostgreSQL. Gate 4 mentioned Redis-based queuing. Two independent stores of job state would create avoidable coordination and recovery complexity for the graduation MVP.

## Decision
PostgreSQL is the sole source of truth for jobs. Workers claim rows using short transactions and `FOR UPDATE SKIP LOCKED`, persist a lease (`locked_by`, `locked_until`), then execute outside the database transaction. Heartbeat extends the lease. Idempotency keys prevent duplicate job creation. The Outbox records domain events to be published; it is not a second execution queue. Redis is not required in the MVP.

## Consequences
- Fewer infrastructure components.
- Job state and domain state share transactional storage.
- Polling load must be measured; a dedicated broker may be reconsidered only if experiments demonstrate a need.
- Tool processes must never run while holding a database transaction open.
