from app.core.crypto import hash_password, new_session_token, token_hash, verify_password


def test_argon2_password_hash_round_trip() -> None:
    stored = hash_password("correct horse battery staple 2026!")
    assert stored.startswith("$argon2id$")
    assert verify_password("correct horse battery staple 2026!", stored)
    assert not verify_password("wrong password", stored)


def test_unknown_user_verification_is_rejected() -> None:
    assert not verify_password("attempted-password", None)


def test_session_token_is_random_and_only_hash_is_stored() -> None:
    first = new_session_token()
    second = new_session_token()
    assert first != second
    assert len(token_hash(first)) == 64
    assert token_hash(first) != first
