# Gate 5.2.1 — User Runtime Verification Record

**Evidence source:** User-provided PowerShell results and screenshots from the isolated `CyberFusion_Fresh_01` Docker environment.

Confirmed by the user:
- PostgreSQL container was `Up (healthy)`.
- Migration container exited with code `0`.
- API container was `Up`; `/health/ready` returned ready and Swagger UI loaded.
- Administrator account creation and cookie-session login succeeded; `/auth/me` identified the logged-in administrator.
- Scope creation returned a DRAFT scope; logical validation returned `valid: true`.
- Self-approval attempt was denied with HTTP 403 and `SEPARATION_OF_DUTIES_VIOLATION`.
- Independent administrator activated the scope; response included `snapshot_id`, 64-character SHA-256-shaped `snapshot_hash`, and `policy-v1`.
- Audit API returned a top-level JSON array. The user later verified 13 events including `SCOPE_ACTIVATED/SUCCESS` and `SCOPE_ACTIVATION_DENIED/DENIED`.
- Activation event metadata contained `snapshot_id` and a 64-character hexadecimal hash; actor ID matched `yahya_ahmed`.
- Denial event metadata contained the denial reason; actor ID matched `osama_alomaisi`.

**Boundary:** These are user-reported runtime observations. They do not independently establish PostgreSQL concurrency behavior, worker execution, or network-egress enforcement. Gate 5.2.2 will add source-level automated tests for assessment lifecycle and persistent internal queue records.
