# Gate 5.4 — Worker Network Isolation and Container Hardening

## Objective

Constrain the preparation-only worker so it can reach only the PostgreSQL service required for queue processing. The worker must not have a default route to external networks, must not forward public DNS queries, and must run with a reduced container privilege and resource profile.

This gate does not enable Nmap, Nuclei, OWASP ZAP, arbitrary handlers, or target connectivity.

## Network topology

- `api` and `migrate` remain on the Compose default network.
- `db` is attached to the default network and the dedicated `worker_isolated` network.
- `worker` is attached only to `worker_isolated`.
- `worker_isolated` is configured with `internal: true`.
- The worker uses Docker's service discovery to reach `db:5432`.
- Worker public DNS forwarding is directed to its own loopback address (`127.0.0.1`), where no resolver is provided. Internal service discovery for `db` must continue to work.

A service attached to both an internal and a normal network can still use the normal network for egress. Therefore, the worker is deliberately attached to exactly one network. The database is dual-homed only to preserve the existing API/migration connectivity while providing the worker's private database path.

## Worker runtime restrictions

The Compose worker service enforces:

- Read-only container root filesystem.
- Writable `/tmp` only, mounted as tmpfs with `noexec,nosuid,nodev` and a 16 MiB limit.
- All Linux capabilities dropped.
- `no-new-privileges:true`.
- PID limit: 128.
- Memory limit: 512 MiB.
- CPU limit: 1.0 CPU.
- Docker's default seccomp profile remains enabled; no custom profile is introduced in this change.

## Verification requirements

The Compose qualification script verifies the effective runtime container configuration, not just the YAML:

1. Worker is attached only to `<project>_worker_isolated`.
2. The network reports `Internal=true`.
3. Worker root filesystem is read-only and capability/security/resource restrictions are active.
4. Worker can establish a TCP connection to `db:5432`.
5. Direct TCP connections to public IPs `1.1.1.1:443` and `9.9.9.9:443` fail.
6. Public DNS lookup for `example.com` fails.
7. The real CI-only `INTERNAL_NOOP` job still reaches `NEEDS_REVIEW` and persists a valid preparation-only manifest, audit event, and outbox event.

The Windows deployment script repeats the network and runtime checks after applying the Compose changes.

## Deployment on the existing Windows workspace

From PowerShell in the project directory:

```powershell
.\scripts\Install-Gate54.ps1
```

The script:
- Reuses the existing `.env`.
- Stops the previous worker.
- Recreates only the PostgreSQL container so it joins the new network.
- Preserves the named PostgreSQL volume; it never runs `docker compose down -v`.
- Recreates the worker with the new restrictions.
- Runs positive and negative connectivity checks.
- Does not recreate the API or migration service and does not run security tools.

The database container restarts briefly. Existing database data remains in the named volume, but active database connections are interrupted and should reconnect normally.

## Security boundaries and residual limitations

This is a Docker Compose isolation layer for the local development environment, not a claim of a production-grade hostile-code sandbox. It does not protect against compromise of the Docker daemon, the host OS, or the container runtime/kernel. The host can still administer containers and networks. The worker must remain preparation-only.

The tests cover direct public TCP egress and public DNS resolution from the worker container. They do not establish that every possible protocol, host-gateway path, Docker Desktop control-plane path, or kernel/runtime escape is impossible. Those require separate host-level policy and adversarial testing before any real security tool is permitted.

**Gate 5.4 must not be declared fully closed solely because these Compose checks pass.** Host-level egress policy and additional negative tests remain required before enabling scanners.
