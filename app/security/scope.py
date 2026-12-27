from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote, urlsplit


class TargetValidationError(ValueError):
    """Raised when a target cannot be represented unambiguously."""


@dataclass(frozen=True, slots=True)
class CanonicalTarget:
    target_type: str
    canonical: str
    host: str | None = None
    scheme: str | None = None
    port: int | None = None
    path: str | None = None


def _canonical_hostname(value: str) -> str:
    candidate = value.strip().lower()
    if candidate.endswith(".."):
        raise TargetValidationError("Hostname has multiple trailing dots")
    if candidate.endswith("."):
        candidate = candidate[:-1]
    if not candidate or len(candidate) > 253:
        raise TargetValidationError("Hostname is empty or too long")
    try:
        ipaddress.ip_address(candidate)
    except ValueError:
        pass
    else:
        raise TargetValidationError("IP literals must use IP or CIDR target types")

    try:
        ascii_name = candidate.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise TargetValidationError("Hostname is not valid IDNA") from exc

    labels = ascii_name.split(".")
    if any(
        not label
        or len(label) > 63
        or label.startswith("-")
        or label.endswith("-")
        or not re.fullmatch(r"[a-z0-9-]+", label)
        for label in labels
    ):
        raise TargetValidationError("Hostname contains an invalid label")
    return ascii_name


def normalize_constraints(target_type: str, constraints: dict[str, Any]) -> dict[str, Any]:
    allowed_keys = {"allowed_ports", "include_subdomains"}
    unknown = set(constraints) - allowed_keys
    if unknown:
        raise TargetValidationError(f"Unsupported target constraints: {', '.join(sorted(unknown))}")

    normalized: dict[str, Any] = {}
    if target_type == "URL" and constraints:
        raise TargetValidationError("URL targets do not accept additional constraints")
    if "allowed_ports" in constraints:
        ports = constraints["allowed_ports"]
        if not isinstance(ports, list) or not ports:
            raise TargetValidationError("allowed_ports must be a non-empty list")
        normalized_ports: list[int] = []
        for port in ports:
            if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
                raise TargetValidationError("Each allowed port must be an integer from 1 to 65535")
            if port not in normalized_ports:
                normalized_ports.append(port)
        normalized["allowed_ports"] = sorted(normalized_ports)

    if "include_subdomains" in constraints:
        if target_type != "DOMAIN":
            raise TargetValidationError("include_subdomains is valid only for DOMAIN targets")
        if not isinstance(constraints["include_subdomains"], bool):
            raise TargetValidationError("include_subdomains must be a boolean")
        normalized["include_subdomains"] = constraints["include_subdomains"]

    return normalized


def canonicalize_target(
    value: str, target_type: str, constraints: dict[str, Any] | None = None
) -> CanonicalTarget:
    """Canonicalize one declared scope target without performing DNS resolution."""
    constraints = normalize_constraints(target_type, constraints or {})
    raw = value.strip()
    if (
        not raw
        or len(raw) > 2048
        or any(ord(char) < 32 for char in raw)
        or any(char.isspace() for char in raw)
    ):
        raise TargetValidationError(
            "Target is empty, too long, or contains "
            "whitespace/control characters"
        )

    if target_type == "IP":
        try:
            address = ipaddress.ip_address(raw)
        except ValueError as exc:
            raise TargetValidationError("Target is not a valid IP address") from exc
        return CanonicalTarget("IP", str(address), host=str(address))

    if target_type == "CIDR":
        try:
            network = ipaddress.ip_network(raw, strict=False)
        except ValueError as exc:
            raise TargetValidationError("Target is not a valid CIDR network") from exc
        return CanonicalTarget("CIDR", str(network))

    if target_type in {"HOSTNAME", "DOMAIN"}:
        host = _canonical_hostname(raw)
        return CanonicalTarget(target_type, host, host=host)

    if target_type == "URL":
        parsed = urlsplit(raw)
        if parsed.scheme.lower() not in {"http", "https"}:
            raise TargetValidationError("Only http and https URL schemes are supported")
        if not parsed.hostname or parsed.username is not None or parsed.password is not None:
            raise TargetValidationError(
                "URL must contain a host and must not contain user information"
            )
        if parsed.fragment:
            raise TargetValidationError("URL fragments are not permitted in scope targets")
        if parsed.query:
            raise TargetValidationError("URL query strings are not permitted in scope targets")
        try:
            host = str(ipaddress.ip_address(parsed.hostname))
        except ValueError:
            host = _canonical_hostname(parsed.hostname)
        try:
            explicit_port = parsed.port
        except ValueError as exc:
            raise TargetValidationError("URL contains an invalid port") from exc
        scheme = parsed.scheme.lower()
        port = explicit_port or (443 if scheme == "https" else 80)
        if not 1 <= port <= 65535:
            raise TargetValidationError("URL port must be from 1 to 65535")

        path = parsed.path or "/"
        if not path.startswith("/"):
            raise TargetValidationError("URL path must be absolute")
        decoded_path = path
        for _ in range(4):
            if "\\" in decoded_path or re.search(r"%(?:2f|5c)", decoded_path, flags=re.IGNORECASE):
                raise TargetValidationError("Encoded or literal path separators are not permitted")
            if re.search(r"%(?![0-9a-fA-F]{2})", decoded_path):
                raise TargetValidationError("URL path contains malformed percent encoding")
            if any(segment in {".", ".."} for segment in decoded_path.split("/")):
                raise TargetValidationError("URL path traversal segments are not permitted")
            next_path = unquote(decoded_path)
            if next_path == decoded_path:
                break
            decoded_path = next_path
        if unquote(decoded_path) != decoded_path:
            raise TargetValidationError("URL path uses excessive nested percent encoding")
        if path != "/":
            path = path.rstrip("/") or "/"
        authority_host = f"[{host}]" if ":" in host else host
        canonical = f"{scheme}://{authority_host}:{port}{path}"
        return CanonicalTarget("URL", canonical, host=host, scheme=scheme, port=port, path=path)

    raise TargetValidationError(f"Unsupported target type: {target_type}")


def parse_requested_target(value: str) -> CanonicalTarget:
    raw = value.strip()
    if raw.lower().startswith(("http://", "https://")):
        parsed = urlsplit(raw)
        # Query strings do not change the in-scope origin/path; fragments are client-side only.
        candidate_without_query = parsed._replace(query="", fragment="").geturl()
        return canonicalize_target(candidate_without_query, "URL")
    try:
        address = ipaddress.ip_address(raw)
        return CanonicalTarget("IP", str(address), host=str(address))
    except ValueError:
        host = _canonical_hostname(raw)
        return CanonicalTarget("HOSTNAME", host, host=host)


def _host_matches(scope_host: str, requested_host: str, include_subdomains: bool = False) -> bool:
    if requested_host == scope_host:
        return True
    return include_subdomains and requested_host.endswith("." + scope_host)


def target_matches(
    scope_target: CanonicalTarget,
    constraints: dict[str, Any],
    requested_target: CanonicalTarget,
) -> bool:
    """Return logical scope membership. This does not guarantee network egress control."""
    constraints = constraints or {}
    requested_host = requested_target.host
    if requested_host is None:
        return False

    if scope_target.target_type == "IP":
        if requested_host != scope_target.host:
            return False
        return _port_allowed(requested_target, constraints)

    if scope_target.target_type == "CIDR":
        try:
            network = ipaddress.ip_network(scope_target.canonical)
            address = ipaddress.ip_address(requested_host)
        except ValueError:
            return False
        return address in network and _port_allowed(requested_target, constraints)

    if scope_target.target_type == "HOSTNAME":
        if requested_host != scope_target.host:
            return False
        return _port_allowed(requested_target, constraints)

    if scope_target.target_type == "DOMAIN":
        if not _host_matches(
            scope_target.host or "",
            requested_host,
            include_subdomains=constraints.get("include_subdomains", False),
        ):
            return False
        return _port_allowed(requested_target, constraints)

    if scope_target.target_type == "URL":
        if requested_target.target_type != "URL":
            return False
        if (
            requested_target.scheme != scope_target.scheme
            or requested_target.host != scope_target.host
            or requested_target.port != scope_target.port
        ):
            return False
        scope_path = scope_target.path or "/"
        request_path = requested_target.path or "/"
        if scope_path == "/":
            return True
        return request_path == scope_path or request_path.startswith(scope_path + "/")

    return False


def _port_allowed(requested: CanonicalTarget, constraints: dict[str, Any]) -> bool:
    allowed_ports = constraints.get("allowed_ports")
    if requested.target_type == "URL":
        # A hostname/IP/CIDR declaration does not silently authorize every web port.
        return allowed_ports is not None and requested.port in allowed_ports
    return True
