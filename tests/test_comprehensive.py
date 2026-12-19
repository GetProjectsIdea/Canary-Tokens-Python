"""Comprehensive parametrized deterministic test suite for edge cases, security properties, and API contracts."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from canary_tokens.alerts import AlertDispatcher, ConsoleAlertSink, JsonlAlertSink, MemoryAlertSink
from canary_tokens.audit import AuditLog, compute_entry_hash
from canary_tokens.cli import main
from canary_tokens.generators import (
    generate_aws_credentials_decoy,
    generate_callback_url_decoy,
    generate_csv_decoy,
    generate_decoy_bundle,
    generate_env_decoy,
    generate_html_decoy,
    generate_markdown_decoy,
)
from canary_tokens.models import CanaryToken, DecoyType, Severity, TriggerEvent
from canary_tokens.server import CanaryServer
from canary_tokens.simulator import run_simulation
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


def _http_get(url: str, headers: dict[str, str] | None = None) -> tuple[int, bytes]:
    req = urllib.request.Request(url, headers=headers or {}, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, err.read()


@pytest.mark.parametrize("num_bytes", [8, 10, 12, 16, 20, 24, 32])
def test_token_id_entropy_lengths(num_bytes: int) -> None:
    tok = generate_token_id(prefix="ctk", num_bytes=num_bytes)
    assert tok.startswith("ctk_")
    assert len(tok.split("_", 1)[1]) == num_bytes * 2


@pytest.mark.parametrize("bad_bytes", [0, 1, 2, 4, 7, -1])
def test_token_id_rejects_short_entropy(bad_bytes: int) -> None:
    with pytest.raises(ValueError):
        generate_token_id(num_bytes=bad_bytes)


@pytest.mark.parametrize(
    "prefix",
    ["AKIA", "ASIA", "DECOY", "CANARY", "LAB01", "TRAP99", "TESTKEY1", "X"],
)
def test_aws_key_prefixes_valid(prefix: str) -> None:
    key = generate_synthetic_aws_key_id(prefix=prefix)
    assert key.startswith(prefix)
    assert len(key) == 20
    assert key.isupper() and key.isalnum()


@pytest.mark.parametrize("length", [16, 20, 24, 32, 40, 48, 64])
def test_synthetic_secret_various_lengths(length: int) -> None:
    val = generate_synthetic_secret(length)
    assert len(val) == length


@pytest.mark.parametrize(
    ("label", "secret"),
    [
        ("prod-env", "secret-1"),
        ("staging-aws", "secret-2"),
        ("doc_memo.html", "s3cr3t-with-symbols!@#"),
        ("UPPER CASE LABEL", "unicode-secret-key"),
        ("nested/path/name", "another-key"),
        ("csv-export-2026", "k" * 64),
    ],
)
def test_hmac_signature_deterministic_and_sensitive(label: str, secret: str) -> None:
    tok_id = generate_token_id()
    sig1 = sign_callback(tok_id, label, secret)
    sig2 = sign_callback(tok_id, label, secret)
    assert sig1 == sig2
    assert verify_callback_signature(tok_id, label, sig1, secret) is True
    assert verify_callback_signature(tok_id, label, sig1[:-1] + ("0" if sig1[-1] != "0" else "1"), secret) is False


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("Hello World", "hello-world"),
        ("prod/aws:key", "prod-aws-key"),
        ("---leading---", "leading"),
        ("a_b.c-d", "a_b.c-d"),
        ("   ", "decoy"),
        ("12345", "12345"),
    ],
)
def test_sanitize_label_matrix(raw: str, expected: str) -> None:
    assert sanitize_label(raw) == expected


@pytest.mark.parametrize("decoy_type", list(DecoyType))
@pytest.mark.parametrize("severity", list(Severity))
def test_token_roundtrip_serialization_matrix(decoy_type: DecoyType, severity: Severity) -> None:
    tok = CanaryToken(
        token_id=generate_token_id(),
        label=f"lbl-{decoy_type.value}",
        decoy_type=decoy_type,
        severity=severity,
        callback_url=f"http://127.0.0.1:8765/t/ctk_1/{decoy_type.value}",
        aws_access_key_id="AKIA1234567890ABCDEF" if decoy_type == DecoyType.AWS_KEY else None,
        notes="matrix test",
    )
    rebuilt = CanaryToken.from_dict(tok.to_dict())
    assert rebuilt == tok


@pytest.mark.parametrize("severity", list(Severity))
def test_env_decoy_custom_severities(tmp_path: Path, severity: Severity) -> None:
    reg = TokenRegistry(tmp_path / "reg.json")
    art = generate_env_decoy(reg, severity=severity, out_dir=tmp_path)
    assert art.token.severity == severity
    assert art.file_path is not None and Path(art.file_path).exists()


@pytest.mark.parametrize("severity", list(Severity))
def test_aws_decoy_custom_severities(tmp_path: Path, severity: Severity) -> None:
    reg = TokenRegistry(tmp_path / "reg.json")
    art = generate_aws_credentials_decoy(reg, severity=severity, out_dir=tmp_path)
    assert art.token.severity == severity
    assert art.token.aws_access_key_id is not None


@pytest.mark.parametrize("severity", list(Severity))
def test_doc_decoys_custom_severities(tmp_path: Path, severity: Severity) -> None:
    reg = TokenRegistry(tmp_path / "reg.json")
    md = generate_markdown_decoy(reg, severity=severity, out_dir=tmp_path)
    html = generate_html_decoy(reg, severity=severity, out_dir=tmp_path)
    csv_art = generate_csv_decoy(reg, severity=severity, out_dir=tmp_path)
    url_art = generate_callback_url_decoy(reg, severity=severity, out_dir=tmp_path)
    assert {md.token.severity, html.token.severity, csv_art.token.severity, url_art.token.severity} == {severity}


@pytest.mark.parametrize("tamper_index", [0, 1, 2, 3, 4])
def test_audit_log_detects_tamper_at_any_index(tmp_path: Path, tamper_index: int) -> None:
    path = tmp_path / f"audit_{tamper_index}.jsonl"
    log = AuditLog(path)
    for i in range(5):
        log.append({"token_id": f"ctk_{i}", "severity": "high", "seq_hint": i})

    lines = path.read_text(encoding="utf-8").splitlines()
    rec = json.loads(lines[tamper_index])
    rec["event"]["severity"] = "low"
    lines[tamper_index] = json.dumps(rec)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    res = log.verify()
    assert res.valid is False
    assert res.broken_at == tamper_index + 1


@pytest.mark.parametrize("delete_index", [0, 1, 2, 3])
def test_audit_log_detects_deletion_at_any_index(tmp_path: Path, delete_index: int) -> None:
    path = tmp_path / f"del_{delete_index}.jsonl"
    log = AuditLog(path)
    for i in range(5):
        log.append({"token_id": f"ctk_{i}", "severity": "medium"})

    lines = path.read_text(encoding="utf-8").splitlines()
    del lines[delete_index]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    res = log.verify()
    assert res.valid is False
    assert res.broken_at == delete_index + 1


@pytest.mark.parametrize("field", ["seq", "timestamp", "prev_hash", "event", "entry_hash"])
def test_audit_log_detects_missing_required_field(tmp_path: Path, field: str) -> None:
    path = tmp_path / f"missing_{field}.jsonl"
    log = AuditLog(path)
    rec = log.append({"token_id": "ctk_x", "severity": "high"})
    del rec[field]
    path.write_text(json.dumps(rec) + "\n", encoding="utf-8")
    res = log.verify()
    assert res.valid is False
    assert res.broken_at == 1
    assert field in (res.reason or "")


def test_compute_entry_hash_is_canonical() -> None:
    h1 = compute_entry_hash(1, "2026-12-19T00:00:00Z", "0" * 64, {"b": 2, "a": 1})
    h2 = compute_entry_hash(1, "2026-12-19T00:00:00Z", "0" * 64, {"a": 1, "b": 2})
    assert h1 == h2


@pytest.mark.parametrize(
    "safe_path",
    [
        "/",
        "/health",
        "/api/health",
        "/baseline/ok",
        "/api/tokens",
        "/api/events",
        "/api/verify",
        "/not-a-token",
        "/t/ctk_unregistered/abc",
        "/favicon.ico",
    ],
)
def test_server_safe_and_unknown_paths_never_false_alert(tmp_path: Path, safe_path: str) -> None:
    reg = TokenRegistry(tmp_path / "reg.json")
    audit = AuditLog(tmp_path / "audit.jsonl")
    generate_env_decoy(reg)
    with CanaryServer(registry=reg, audit_log=audit, port=0) as srv:
        _http_get(f"{srv.base_url}{safe_path}")
        assert len(srv.memory_sink.alerts) == 0
        assert audit.verify().total_entries == 0


@pytest.mark.parametrize(
    "user_agent",
    [
        "AutonomousAgent/1.0",
        "curl/8.5.0",
        "python-urllib/3.12",
        "Mozilla/5.0 (X11; Linux x86_64)",
        "",
    ],
)
def test_server_records_user_agent_on_trigger(tmp_path: Path, user_agent: str) -> None:
    reg = TokenRegistry(tmp_path / "reg.json")
    audit = AuditLog(tmp_path / "audit.jsonl")
    with CanaryServer(registry=reg, audit_log=audit, port=0) as srv:
        art = generate_callback_url_decoy(reg, base_url=srv.base_url)
        headers = {"User-Agent": user_agent} if user_agent else {}
        st, _ = _http_get(art.token.callback_url, headers=headers)
        assert st == 200
        assert len(srv.memory_sink.alerts) == 1
        if user_agent:
            assert srv.memory_sink.alerts[0].user_agent == user_agent


def test_revoked_token_still_logged_with_revoked_flag(tmp_path: Path) -> None:
    reg = TokenRegistry(tmp_path / "reg.json")
    audit = AuditLog(tmp_path / "audit.jsonl")
    with CanaryServer(registry=reg, audit_log=audit, port=0) as srv:
        art = generate_env_decoy(reg, base_url=srv.base_url)
        reg.revoke(art.token.token_id)
        st, _ = _http_get(art.token.callback_url)
        assert st == 200
        entries = audit.read_entries()
        assert len(entries) == 1
        assert entries[0]["event"]["token_revoked"] is True


def test_simulator_is_deterministic_across_repeated_runs(tmp_path: Path) -> None:
    s1 = run_simulation(out_dir=tmp_path / "run1")
    s2 = run_simulation(out_dir=tmp_path / "run2")
    assert s1.all_passed and s2.all_passed
    assert s1.alerts_triggered == s2.alerts_triggered == 3
    assert s1.false_alerts == s2.false_alerts == 0
    assert s1.audit_entries == s2.audit_entries == 3
    assert s1.chain_valid and s2.chain_valid


def test_cli_list_empty_registry(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rc = main(["list", "--registry", str(tmp_path / "empty.json")])
    assert rc == 0
    assert "No canary tokens registered." in capsys.readouterr().out


def test_cli_generate_with_custom_label_and_hmac(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rc = main(
        [
            "generate",
            "--type",
            "url",
            "--label",
            "custom-beacon",
            "--hmac-secret",
            "topsecret",
            "--out-dir",
            str(tmp_path / "out"),
            "--registry",
            str(tmp_path / "reg.json"),
            "--json",
        ]
    )
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    url = data["generated"][0]["token"]["callback_url"]
    assert "custom-beacon" in url
    assert "?sig=" in url


def test_build_callback_url_strips_slashes() -> None:
    u = build_callback_url("http://127.0.0.1:8765///", "ctk_a", "lbl", suffix="/sub/path")
    assert u == "http://127.0.0.1:8765/t/ctk_a/lbl/sub/path"


def test_trigger_event_to_dict_contains_expected_keys() -> None:
    ev = TriggerEvent(
        event_id="evt_1",
        timestamp="2026-12-19T00:00:00Z",
        token_id="ctk_1",
        label="lbl",
        decoy_type="env_file",
        severity="high",
        source_ip="127.0.0.1",
        http_method="GET",
        path="/t/ctk_1/lbl",
        user_agent="Agent/1",
        headers={"Host": "127.0.0.1"},
    )
    d = ev.to_dict()
    assert d["token_id"] == "ctk_1"
    assert d["token_revoked"] is False
    assert d["details"] == {}


def test_generate_decoy_bundle_registers_all_paths(tmp_path: Path) -> None:
    reg = TokenRegistry(tmp_path / "reg.json")
    arts = generate_decoy_bundle(reg, out_dir=tmp_path / "decoys")
    reloaded = TokenRegistry(tmp_path / "reg.json")
    assert reloaded.stats()["total"] == len(arts) == 6
    for tok in reloaded.list_tokens():
        assert tok.target_path is not None
        assert Path(tok.target_path).exists()


def test_alert_dispatcher_with_all_local_sinks(tmp_path: Path) -> None:
    mem = MemoryAlertSink()
    jlog = JsonlAlertSink(tmp_path / "alerts.jsonl")
    import io

    buf = io.StringIO()
    con = ConsoleAlertSink(buf)
    disp = AlertDispatcher([mem, jlog, con])
    reg = TokenRegistry(tmp_path / "reg.json")
    audit = AuditLog(tmp_path / "audit.jsonl")
    with CanaryServer(registry=reg, audit_log=audit, dispatcher=disp, port=0) as srv:
        art = generate_markdown_decoy(reg, base_url=srv.base_url)
        st, _ = _http_get(art.token.callback_url)
        assert st == 200
        assert len(mem.alerts) == 1
        assert "CANARY ALERT" in buf.getvalue()
        assert len((tmp_path / "alerts.jsonl").read_text(encoding="utf-8").splitlines()) == 1
