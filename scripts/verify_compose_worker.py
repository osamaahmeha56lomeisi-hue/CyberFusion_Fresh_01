from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
from uuid import UUID, uuid4

import httpx
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from app.core.crypto import hash_password
from app.models import (
    AuditEvent,
    ExecutionManifest,
    Job,
    OutboxEvent,
    Role,
    User,
)
from app.worker.supervisor import verify_manifest_hash


def _run_compose(*args: str) -> str:
    docker_cli = shutil.which("docker")
    if docker_cli is None:
        raise RuntimeError("Docker CLI was not found on PATH")
    # All arguments are fixed by this qualification script; no user input is executed.
    completed = subprocess.run(  # noqa: S603
        [docker_cli, "compose", *args],
        check=True,
        capture_output=True,
        text=True,
        timeout=90,
    )
    return completed.stdout.strip()


def _run_docker(*args: str) -> str:
    docker_cli = shutil.which("docker")
    if docker_cli is None:
        raise RuntimeError("Docker CLI was not found on PATH")
    completed = subprocess.run(  # noqa: S603
        [docker_cli, *args],
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    )
    return completed.stdout.strip()


def _expect(response: httpx.Response, status_code: int, operation: str) -> dict:
    if response.status_code != status_code:
        raise RuntimeError(
            f"{operation} failed with HTTP {response.status_code}: {response.text}"
        )
    if not response.content:
        return {}
    return response.json()


def _login(client: httpx.Client, username: str, password: str) -> str:
    response = client.post(
        "/api/v1/auth/login",
        json={"username": username, "password": password},
    )
    body = _expect(response, 200, f"login for {username}")
    token = body.get("csrf_token")
    if not token:
        raise RuntimeError(f"Login for {username} returned no CSRF token")
    return token


def main() -> None:
    base_url = os.environ.get("CYBERFUSION_TEST_API_URL", "http://127.0.0.1:18080")
    migration_url = os.environ.get("MIGRATION_DATABASE_URL")
    if not migration_url:
        raise SystemExit("MIGRATION_DATABASE_URL is required")

    suffix = uuid4().hex[:12]
    analyst_name = f"ci_analyst_{suffix}"
    admin_name = f"ci_admin_{suffix}"
    password = uuid4().hex + uuid4().hex
    engine = create_engine(migration_url, pool_pre_ping=True)

    try:
        with Session(engine) as db:
            analyst_role = db.scalar(select(Role).where(Role.name == "ANALYST"))
            admin_role = db.scalar(select(Role).where(Role.name == "ADMIN"))
            if analyst_role is None or admin_role is None:
                raise RuntimeError("Expected ANALYST and ADMIN roles after RBAC seeding")
            db.add_all(
                [
                    User(
                        username=analyst_name,
                        email=f"{analyst_name}@example.test",
                        password_hash=hash_password(password),
                        role_id=analyst_role.id,
                        status="ACTIVE",
                    ),
                    User(
                        username=admin_name,
                        email=f"{admin_name}@example.test",
                        password_hash=hash_password(password),
                        role_id=admin_role.id,
                        status="ACTIVE",
                    ),
                ]
            )
            db.commit()

        with (
            httpx.Client(base_url=base_url, timeout=15) as analyst,
            httpx.Client(base_url=base_url, timeout=15) as approver,
        ):
            analyst_csrf = _login(analyst, analyst_name, password)
            admin_csrf = _login(approver, admin_name, password)

            scope_response = analyst.post(
                "/api/v1/scopes",
                headers={"X-CSRF-Token": analyst_csrf},
                json={
                    "name": f"Gate 5.3 Compose Worker {suffix}",
                    "description": "CI-only documentation-range target; no network scan is run.",
                    "targets": [
                        {"target": "192.0.2.53", "target_type": "IP"}
                    ],
                },
            )
            scope = _expect(scope_response, 201, "create CI scope")

            activation = approver.post(
                f"/api/v1/scopes/{scope['id']}/activate",
                headers={"X-CSRF-Token": admin_csrf},
            )
            _expect(activation, 200, "approve CI scope")

            assessment_response = analyst.post(
                "/api/v1/assessments",
                headers={"X-CSRF-Token": analyst_csrf},
                json={
                    "scope_id": scope["id"],
                    "objective": "Qualify the preparation-only worker container in CI.",
                },
            )
            assessment = _expect(assessment_response, 201, "create CI assessment")

            validation = analyst.post(
                f"/api/v1/assessments/{assessment['id']}/validate",
                headers={"X-CSRF-Token": analyst_csrf},
            )
            validation_body = _expect(validation, 200, "validate CI assessment")
            if validation_body.get("valid") is not True:
                raise RuntimeError(f"CI assessment validation failed: {validation_body}")

            approval = approver.post(
                f"/api/v1/assessments/{assessment['id']}/approve",
                headers={"X-CSRF-Token": admin_csrf},
            )
            _expect(approval, 200, "approve CI assessment")

            enqueue = analyst.post(
                f"/api/v1/assessments/{assessment['id']}/enqueue",
                headers={"X-CSRF-Token": analyst_csrf},
                json={"idempotency_key": f"compose-worker-{suffix}"},
            )
            queued = _expect(enqueue, 200, "enqueue CI INTERNAL_NOOP job")
            job_id = UUID(queued["job"]["id"])
            if queued["job"]["job_type"] != "INTERNAL_NOOP":
                raise RuntimeError("Compose qualification attempted to enqueue a non-internal job")

            _run_compose("--profile", "worker", "up", "-d", "worker")
            worker_user = _run_compose(
                "--profile",
                "worker",
                "exec",
                "-T",
                "worker",
                "python",
                "-c",
                (
                    "from sqlalchemy import create_engine, text; "
                    "from app.core.config import get_settings; "
                    "engine=create_engine(get_settings().worker_database_url); "
                    "connection=engine.connect(); "
                    "print(connection.scalar(text('SELECT current_user'))); "
                    "connection.close(); " 
                    "engine.dispose()"
                ),
            )
            if worker_user.splitlines()[-1].strip() != "cf_worker":
                raise RuntimeError(
                    f"Worker container did not connect as cf_worker: {worker_user!r}"
                )

            # Verify the effective Docker network attachment, not just the Compose YAML.
            project_name = os.environ.get("COMPOSE_PROJECT_NAME", "cyberfusion_fresh01")
            isolated_network = f"{project_name}_worker_isolated"
            worker_container_id = _run_compose("ps", "-q", "worker").splitlines()[-1].strip()
            worker_inspect = json.loads(_run_docker("inspect", worker_container_id))[0]
            host_config = worker_inspect["HostConfig"]
            if host_config.get("ReadonlyRootfs") is not True:
                raise RuntimeError("Worker root filesystem is not read-only")
            if "ALL" not in (host_config.get("CapDrop") or []):
                raise RuntimeError("Worker Linux capabilities were not all dropped")
            if "no-new-privileges:true" not in (host_config.get("SecurityOpt") or []):
                raise RuntimeError("Worker no-new-privileges security option is missing")
            if host_config.get("PidsLimit") != 128:
                raise RuntimeError("Worker PID limit is not 128")
            if host_config.get("Memory") != 512 * 1024 * 1024:
                raise RuntimeError("Worker memory limit is not 512 MiB")
            if host_config.get("NanoCpus") != 1_000_000_000:
                raise RuntimeError("Worker CPU limit is not 1.0 CPU")
            attached_networks = set(worker_inspect["NetworkSettings"]["Networks"])
            if attached_networks != {isolated_network}:
                raise RuntimeError(
                    "Worker must be attached only to the dedicated isolated network; "
                    f"found {sorted(attached_networks)!r}"
                )
            network_inspect = json.loads(_run_docker("network", "inspect", isolated_network))[0]
            if network_inspect.get("Internal") is not True:
                raise RuntimeError("Worker Docker network is not marked Internal")

            # Positive control: the worker must reach PostgreSQL. Negative controls:
            # direct outbound TCP connections to public IPs must fail from this namespace.
            network_probe = """
import socket
socket.create_connection(("db", 5432), timeout=3).close()
print("PASS_DB_CONNECTIVITY")
forbidden = []
for host in ("1.1.1.1", "9.9.9.9"):
    try:
        socket.create_connection((host, 443), timeout=3).close()
        forbidden.append(host)
    except OSError:
        pass
if forbidden:
    raise SystemExit("External TCP egress unexpectedly succeeded: " + ",".join(forbidden))
print("PASS_EXTERNAL_EGRESS_BLOCKED")
try:
    socket.getaddrinfo("example.com", 443)
except socket.gaierror:
    print("PASS_PUBLIC_DNS_BLOCKED")
else:
    raise SystemExit("Public DNS resolution unexpectedly succeeded")
"""
            network_result = _run_compose(
                "--profile", "worker", "exec", "-T", "worker", "python", "-c", network_probe
            )
            if "PASS_DB_CONNECTIVITY" not in network_result:
                raise RuntimeError(f"Worker could not reach PostgreSQL: {network_result!r}")
            if "PASS_EXTERNAL_EGRESS_BLOCKED" not in network_result:
                raise RuntimeError(f"Worker external egress test did not pass: {network_result!r}")
            if "PASS_PUBLIC_DNS_BLOCKED" not in network_result:
                raise RuntimeError(f"Worker public DNS test did not pass: {network_result!r}")

            deadline = time.monotonic() + 90
            manifests: list[dict] = []
            jobs: list[dict] = []
            while time.monotonic() < deadline:
                jobs_response = analyst.get(
                    f"/api/v1/assessments/{assessment['id']}/jobs"
                )
                jobs = _expect(jobs_response, 200, "read CI worker job")
                manifest_response = analyst.get(
                    f"/api/v1/assessments/{assessment['id']}/manifests"
                )
                manifests = _expect(
                    manifest_response, 200, "read CI execution manifest"
                )
                if manifests and jobs and jobs[0]["status"] == "NEEDS_REVIEW":
                    break
                time.sleep(2)
            else:
                logs = _run_compose(
                    "--profile", "worker", "logs", "--no-color", "--tail=150", "worker"
                )
                raise RuntimeError(
                    "Worker container did not prepare a manifest within 90 seconds. "
                    f"Worker logs:\\n{logs}"
                )

            if len(manifests) != 1 or manifests[0]["job_id"] != str(job_id):
                raise RuntimeError(f"Unexpected manifest set: {manifests!r}")
            manifest = manifests[0]
            if (
                manifest["manifest_hash_valid"] is not True
                or manifest["tool_execution_enabled"] is not False
                or manifest["external_network_access"] is not False
            ):
                raise RuntimeError(
                    f"Worker manifest violated preparation-only invariants: {manifest!r}"
                )

            running_services = _run_compose(
                "--profile",
                "worker",
                "ps", "--status", "running", "--services", "worker"
            ).splitlines()
            if "worker" not in running_services:
                raise RuntimeError("Long-running worker container exited after processing its job")

            worker_logs = _run_compose(
                "--profile",
                "worker",
                "logs", "--no-color", "--tail=150", "worker"
            )
            if "Worker supervisor started; preparation-only mode" not in worker_logs:
                raise RuntimeError("Worker startup banner was not present in container logs")

            _run_compose("--profile", "worker", "stop", "worker")

        with Session(engine) as db:
            stored_job = db.get(Job, job_id)
            stored_manifest = db.scalar(
                select(ExecutionManifest).where(ExecutionManifest.job_id == job_id)
            )
            if stored_job is None or stored_job.status != "NEEDS_REVIEW":
                raise RuntimeError("Persisted job did not reach NEEDS_REVIEW")
            if stored_manifest is None:
                raise RuntimeError("Worker container did not persist an execution manifest")
            if not verify_manifest_hash(
                stored_manifest.manifest_json, stored_manifest.manifest_hash
            ):
                raise RuntimeError("Persisted manifest SHA-256 verification failed")
            execution = stored_manifest.manifest_json["execution"]
            if (
                execution["mode"] != "PREPARE_ONLY"
                or execution["tool_execution_enabled"] is not False
                or execution["external_network_access"] is not False
                or execution["allowed_tools"] != []
                or execution["allowed_destinations"] != []
            ):
                raise RuntimeError("Persisted manifest is not strictly preparation-only")
            audit = db.scalar(
                select(AuditEvent).where(
                    AuditEvent.action == "JOB_MANIFEST_PREPARED",
                    AuditEvent.resource_id == job_id,
                )
            )
            outbox = db.scalar(
                select(OutboxEvent).where(
                    OutboxEvent.event_type == "JOB_MANIFEST_PREPARED",
                    OutboxEvent.aggregate_id == job_id,
                )
            )
            if audit is None or outbox is None:
                raise RuntimeError("Manifest audit or transactional outbox record is missing")

        print("PASS: Docker Compose worker service started and stayed alive.")
        print("PASS: Worker container connected using the least-privilege cf_worker role.")
        print("PASS: Real API-approved INTERNAL_NOOP job reached NEEDS_REVIEW.")
        print("PASS: Execution manifest hash, audit, and outbox records verified.")
        print("PASS: Manifest disables tool execution and records network access as disabled.")
        print(f"Assessment ID: {assessment['id']}")
        print(f"Job ID: {job_id}")
        print(f"Manifest ID: {manifest['id']}")
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
