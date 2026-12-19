# ADR-002 — Browser Authentication

- **Status:** Accepted for MVP
- **Date:** 2026-11-05

## Decision
Use an opaque, high-entropy server-side session. The browser receives only an HttpOnly cookie. The database stores the SHA-256 hash of the random session token, not the raw token. Login returns a separate CSRF token in the response body; state-changing authenticated requests must send it in the configured header. Cookie Secure must be enabled behind HTTPS in production.

## Consequences
- No browser JWT bearer token in Gate 5.1.
- Sessions can be revoked centrally.
- CSRF protection is required for unsafe methods.
- The local development profile may use a non-Secure cookie only on loopback HTTP; production startup rejects that configuration.
