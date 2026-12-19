import pytest

from app.security.scope import (
    TargetValidationError,
    canonicalize_target,
    parse_requested_target,
    target_matches,
)


def _match(scope_value: str, scope_type: str, request_value: str, constraints=None) -> bool:
    declared = canonicalize_target(scope_value, scope_type, constraints or {})
    requested = parse_requested_target(request_value)
    return target_matches(declared, constraints or {}, requested)


def test_ip_exact_match() -> None:
    assert _match("10.10.10.20", "IP", "10.10.10.20")
    assert not _match("10.10.10.20", "IP", "10.10.10.21")


def test_cidr_contains_inside_and_excludes_outside() -> None:
    assert _match("10.10.10.0/24", "CIDR", "10.10.10.99")
    assert not _match("10.10.10.0/24", "CIDR", "10.10.11.1")


def test_cidr_ipv6() -> None:
    assert _match("2001:db8::/32", "CIDR", "2001:db8::10")
    assert not _match("2001:db8::/32", "CIDR", "2001:db9::10")


def test_hostname_exact_only() -> None:
    assert _match("app.lab.local", "HOSTNAME", "app.lab.local")
    assert not _match("app.lab.local", "HOSTNAME", "evilapp.lab.local")
    assert not _match("app.lab.local", "HOSTNAME", "sub.app.lab.local")


def test_domain_subdomains_must_be_explicit() -> None:
    assert not _match("lab.local", "DOMAIN", "api.lab.local")
    assert _match(
        "lab.local",
        "DOMAIN",
        "api.lab.local",
        {"include_subdomains": True},
    )
    assert not _match(
        "lab.local",
        "DOMAIN",
        "evil-lab.local",
        {"include_subdomains": True},
    )


def test_url_scope_uses_origin_and_path_boundary() -> None:
    scope = "https://app.lab.local:443/admin"
    assert _match(scope, "URL", "https://app.lab.local/admin/users")
    assert _match(scope, "URL", "https://app.lab.local/admin")
    assert not _match(scope, "URL", "https://app.lab.local/administrator")
    assert not _match(scope, "URL", "http://app.lab.local/admin")
    assert not _match(scope, "URL", "https://app.lab.local:8443/admin")


def test_url_scope_rejects_userinfo_query_fragment_and_traversal() -> None:
    invalid = [
        "https://user:pass@app.lab.local/admin",
        "https://app.lab.local/admin?token=x",
        "https://app.lab.local/admin#fragment",
        "https://app.lab.local/admin/../secret",
        "https://app.lab.local/admin/%2e%2e/secret",
        "https://app.lab.local/admin%2fsecret",
    ]
    for value in invalid:
        with pytest.raises(TargetValidationError):
            canonicalize_target(value, "URL")


def test_idna_hostname_is_canonicalized() -> None:
    result = canonicalize_target("bücher.example", "HOSTNAME")
    assert result.canonical == "xn--bcher-kva.example"


def test_invalid_constraints_are_rejected() -> None:
    with pytest.raises(TargetValidationError):
        canonicalize_target("app.lab.local", "HOSTNAME", {"allowed_ports": [0]})
    with pytest.raises(TargetValidationError):
        canonicalize_target("lab.local", "DOMAIN", {"include_subdomains": "yes"})
    with pytest.raises(TargetValidationError):
        canonicalize_target("10.0.0.1", "IP", {"unexpected": True})


def test_hostname_to_url_requires_explicit_allowed_port() -> None:
    declared = canonicalize_target("app.lab.local", "HOSTNAME")
    request = parse_requested_target("https://app.lab.local/login")
    assert not target_matches(declared, {}, request)

    declared_with_ports = canonicalize_target(
        "app.lab.local", "HOSTNAME", {"allowed_ports": [443]}
    )
    assert target_matches(declared_with_ports, {"allowed_ports": [443]}, request)


def test_nested_percent_encoded_traversal_is_rejected() -> None:
    with pytest.raises(TargetValidationError):
        canonicalize_target("https://app.lab.local/admin/%25252e%25252e/secret", "URL")


def test_requested_url_query_does_not_expand_scope_path() -> None:
    declared = canonicalize_target("https://app.lab.local/admin", "URL")
    requested = parse_requested_target("https://app.lab.local/admin/users?id=3")
    assert target_matches(declared, {}, requested)
    outside = parse_requested_target("https://app.lab.local/administrator?id=3")
    assert not target_matches(declared, {}, outside)
