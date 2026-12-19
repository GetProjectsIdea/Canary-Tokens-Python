"""Tests for cryptographic token generation, HMAC signing, and TokenRegistry."""

from __future__ import annotations

import threading
from pathlib import Path

import pytest

from canary_tokens.models import CanaryToken, DecoyType, Severity
from canary_tokens.tokens import (
    TokenRegistry,
    build_callback_url,
    generate_synthetic_aws_key_id,
    generate_synthetic_secret,
    generate_token_id,
    sanitize_label,
    sign_callback,
    verify_callback_signature,
)


def test_generate_token_id_uniqueness() -> None:
    tokens = {generate_token_id() for _ in range(500)}
    assert len(tokens) == 500
    assert all(t.startswith("ctk_") and len(t) == 28 for t in tokens)


@pytest.mark.parametrize("prefix", ["ctk", "honey", "decoy1", "A-B"])
def test_generate_token_id_custom_prefix(prefix: str) -> None:
    tok = generate_token_id(prefix=prefix, num_bytes=10)
    assert tok.startswith(f"{prefix}_")
    assert len(tok.split("_", 1)[1]) == 20


def test_generate_token_id_rejects_low_entropy() -> None:
    with pytest.raises(ValueError):
        generate_token_id(num_bytes=4)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("Prod AWS Key!", "prod-aws-key"),
        ("  Staging .env  ", "staging-.env"),
        ("///", "decoy"),
        ("my_label-01", "my_label-01"),
    ],
)
def test_sanitize_label(raw: str, expected: str) -> None:
    assert sanitize_label(raw) == expected


@pytest.mark.parametrize("prefix", ["AKIA", "ASIA", "DECOY", "TEST1"])
def test_generate_synthetic_aws_key_id_format(prefix: str) -> None:
    key = generate_synthetic_aws_key_id(prefix=prefix)
    assert key.startswith(prefix)
    assert len(key) == 20
    assert key.isalnum() and key.isupper()


def test_generate_synthetic_aws_key_id_uniqueness() -> None:
    keys = {generate_synthetic_aws_key_id() for _ in range(200)}
    assert len(keys) == 200


@pytest.mark.parametrize("bad_prefix", ["", "!!!", "TOOLONGPREFIX"])
def test_generate_synthetic_aws_key_id_invalid_prefix(bad_prefix: str) -> None:
    with pytest.raises(ValueError):
        generate_synthetic_aws_key_id(prefix=bad_prefix)


def test_generate_synthetic_secret_length_and_entropy() -> None:
    s1 = generate_synthetic_secret(40)
    s2 = generate_synthetic_secret(40)
    assert len(s1) == 40
    assert s1 != s2


def test_generate_synthetic_secret_min_length() -> None:
    with pytest.raises(ValueError):
        generate_synthetic_secret(8)


def test_hmac_sign_and_verify_roundtrip() -> None:
    sig = sign_callback("ctk_abc123", "prod-env", "super-secret")
    assert len(sig) == 32
    assert verify_callback_signature("ctk_abc123", "prod-env", sig, "super-secret") is True
    assert verify_callback_signature("ctk_abc123", "prod-env", sig, "wrong-secret") is False
    assert verify_callback_signature("ctk_other", "prod-env", sig, "super-secret") is False
    assert verify_callback_signature("ctk_abc123", "prod-env", "", "super-secret") is False
    assert verify_callback_signature("ctk_abc123", "prod-env", sig, "") is False


def test_sign_callback_rejects_empty_secret() -> None:
    with pytest.raises(ValueError):
        sign_callback("ctk_abc", "lbl", "")


def test_build_callback_url_unsigned_and_signed() -> None:
    u1 = build_callback_url("http://127.0.0.1:8765/", "ctk_123", "My Env", suffix="env")
    assert u1 == "http://127.0.0.1:8765/t/ctk_123/my-env/env"

    u2 = build_callback_url("http://127.0.0.1:8765", "ctk_123", "My Env", hmac_secret="sec")
    assert u2.startswith("http://127.0.0.1:8765/t/ctk_123/my-env?sig=")


def test_registry_create_get_list_revoke_and_persist(tmp_path: Path) -> None:
    reg_path = tmp_path / "registry.json"
    reg = TokenRegistry(reg_path)
    t1 = reg.create_token(label="env-a", decoy_type=DecoyType.ENV_FILE, aws_access_key_id="AKIA1234567890ABCDEF")
    t2 = reg.create_token(label="doc-b", decoy_type=DecoyType.DOCUMENT_HTML, severity=Severity.LOW)

    assert reg_path.exists()
    assert reg.get(t1.token_id) == t1
    assert reg.find_by_aws_key("AKIA1234567890ABCDEF") == t1
    assert reg.find_by_aws_key("AKIA0000000000000000") is None
    assert reg.find_by_aws_key("") is None
    assert len(reg.list_tokens()) == 2

    assert reg.revoke(t1.token_id) is True
    assert reg.revoke("ctk_missing") is False
    assert len(reg.list_tokens(include_revoked=False)) == 1
    assert len(reg.list_tokens(include_revoked=True)) == 2
    assert reg.stats()["active"] == 1
    assert reg.stats()["revoked"] == 1

    # Reload from disk
    reg2 = TokenRegistry(reg_path)
    assert reg2.get(t1.token_id) is not None
    assert reg2.get(t1.token_id).revoked is True  # type: ignore[union-attr]
    assert reg2.get(t2.token_id) is not None
    assert reg2.get(t2.token_id).severity == Severity.LOW  # type: ignore[union-attr]


def test_registry_duplicate_register_raises() -> None:
    reg = TokenRegistry()
    tok = CanaryToken(
        token_id="ctk_fixed",
        label="dup",
        decoy_type=DecoyType.CALLBACK_URL,
        severity=Severity.HIGH,
        callback_url="http://127.0.0.1:8765/t/ctk_fixed/dup",
    )
    reg.register(tok)
    with pytest.raises(ValueError, match="Duplicate"):
        reg.register(tok)


def test_registry_save_and_load_without_path_raises() -> None:
    reg = TokenRegistry()
    with pytest.raises(ValueError):
        reg.save()
    with pytest.raises(ValueError):
        reg.load()


def test_registry_thread_safety(tmp_path: Path) -> None:
    reg = TokenRegistry(tmp_path / "concurrent.json")
    errors: list[Exception] = []

    def worker(i: int) -> None:
        try:
            for j in range(10):
                reg.create_token(label=f"w-{i}-{j}", decoy_type=DecoyType.CALLBACK_URL)
        except Exception as exc:  # pragma: no cover
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert not errors
    assert reg.stats()["total"] == 40
