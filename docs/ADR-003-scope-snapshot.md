# ADR-003 — Immutable Scope Snapshot

- **Status:** Accepted for MVP
- **Date:** 2026-11-05

## Decision
Activating a scope creates an immutable snapshot containing its target definitions, scope version, policy version, validity window, and a canonical SHA-256 hash. Future assessment jobs must reference a snapshot, not mutable current scope data.

## Limitation in Gate 5.1
The current Scope Engine performs syntactic canonicalization and logical membership checks only. It does not resolve DNS, pin resolved IPs, handle redirects at runtime, or enforce network egress. Therefore its `allowed_by_logical_scope` result is not execution authorization.
