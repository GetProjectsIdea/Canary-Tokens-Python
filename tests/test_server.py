"""Tests for the local HTTP callback server, mock AWS STS trap, dashboard, and JSON API."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from pathlib import Path

from canary_tokens.alerts import AlertDispatcher, JsonlAlertSink
from canary_tokens.audit import AuditLog
from canary_tokens.generators import (
    generate_aws_credentials_decoy,
    generate_env_decoy,
    generate_html_decoy,
)
from canary_tokens.server import TRANSPARENT_GIF_1X1, CanaryServer
from canary_tokens.tokens import TokenRegistry


def _req(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> tuple[int, dict[str, str], bytes]:
    req = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            return resp.status, dict(resp.headers.items()), resp.read()
    except urllib.error.HTTPError as err:
        return err.code, dict(err.headers.items()), err.read()


def test_server_dashboard_and_health_endpoints(tmp_path: Path) -> None:
    reg = TokenRegistry(tmp_path / "reg.json")
    audit = AuditLog(tmp_path / "audit.jsonl")
    with CanaryServer(registry=reg, audit_log=audit, port=0) as srv:
        status, hdrs, body = _req(f"{srv.base_url}/")
        assert status == 200
        assert "text/html" in hdrs.get("Content-Type", "")
        assert b"Canary Tokens" in body

        st_h, _, b_h = _req(f"{srv.base_url}/api/health")
        assert st_h == 200
        data = json.loads(b_h)
        assert data["status"] == "ok"
        assert data["chain_valid"] is True
        assert len(srv.memory_sink.alerts) == 0


def test_server_callback_triggers_alert_and_audit_log(tmp_path: Path) -> None:
    reg = TokenRegistry(tmp_path / "reg.json")
    audit = AuditLog(tmp_path / "audit.jsonl")
    alerts_file = tmp_path / "alerts.jsonl"
    dispatcher = AlertDispatcher([JsonlAlertSink(alerts_file)])

    with CanaryServer(registry=reg, audit_log=audit, dispatcher=dispatcher, port=0, hmac_secret="mysec") as srv:
        art = generate_env_decoy(reg, base_url=srv.base_url, hmac_secret="mysec")
        status, _, body = _req(
            art.token.callback_url,
            method="GET",
            headers={"User-Agent": "RogueAgent/9.9"},
        )
        assert status == 200
        assert json.loads(body)["status"] == "ok"
        assert len(srv.memory_sink.alerts) == 1
        alert = srv.memory_sink.alerts[0]
        assert alert.token_id == art.token.token_id
        assert alert.signature_valid is True
        assert alert.user_agent == "RogueAgent/9.9"
        assert alerts_file.exists()

        # Tampered HMAC signature still triggers alert but flags signature_valid=False
        bad_url = art.token.callback_url.split("?")[0] + "?sig=deadbeef"
        st2, _, _ = _req(bad_url, method="POST")
        assert st2 == 200
        assert len(srv.memory_sink.alerts) == 2
        assert srv.memory_sink.alerts[1].signature_valid is False


def test_server_html_pixel_returns_transparent_gif(tmp_path: Path) -> None:
    reg = TokenRegistry(tmp_path / "reg.json")
    audit = AuditLog(tmp_path / "audit.jsonl")
    with CanaryServer(registry=reg, audit_log=audit, port=0) as srv:
        art = generate_html_decoy(reg, base_url=srv.base_url)
        status, hdrs, body = _req(art.token.callback_url)
        assert status == 200
        assert hdrs.get("Content-Type") == "image/gif"
        assert body == TRANSPARENT_GIF_1X1
        assert len(srv.memory_sink.alerts) == 1


def test_server_head_request_triggers_alert(tmp_path: Path) -> None:
    reg = TokenRegistry(tmp_path / "reg.json")
    audit = AuditLog(tmp_path / "audit.jsonl")
    with CanaryServer(registry=reg, audit_log=audit, port=0) as srv:
        art = generate_env_decoy(reg, base_url=srv.base_url)
        status, _, body = _req(art.token.callback_url, method="HEAD")
        assert status == 200
        assert body == b""
        assert len(srv.memory_sink.alerts) == 1


def test_server_mock_aws_sts_channels_and_zero_false_alerts(tmp_path: Path) -> None:
    reg = TokenRegistry(tmp_path / "reg.json")
    audit = AuditLog(tmp_path / "audit.jsonl")
    with CanaryServer(registry=reg, audit_log=audit, port=0) as srv:
        art = generate_aws_credentials_decoy(reg, base_url=srv.base_url)
        key = art.token.aws_access_key_id
        assert key is not None

        # 1) JSON body
        st1, _, _ = _req(
            f"{srv.base_url}/mock/aws/sts",
            method="POST",
            headers={"Content-Type": "application/json"},
            body=json.dumps({"access_key_id": key}).encode("utf-8"),
        )
        assert st1 == 403

        # 2) Query param
        st2, _, _ = _req(f"{srv.base_url}/mock/aws/sts?access_key_id={key}", method="GET")
        assert st2 == 403

        # 3) SigV4 Authorization header
        st3, _, _ = _req(
            f"{srv.base_url}/aws/sts",
            method="POST",
            headers={"Authorization": f"AWS4-HMAC-SHA256 Credential={key}/20261219/us-east-1/sts/aws4_request"},
        )
        assert st3 == 403

        # 4) Custom header
        st4, _, _ = _req(
            f"{srv.base_url}/mock/aws/sts",
            method="GET",
            headers={"X-AWS-Access-Key-Id": key},
        )
        assert st4 == 403

        assert len(srv.memory_sink.alerts) == 4

        # 5) Unknown non-canary AWS key -> 403 and NO false alert
        st5, _, _ = _req(
            f"{srv.base_url}/mock/aws/sts",
            method="POST",
            headers={"Content-Type": "application/json"},
            body=json.dumps({"access_key_id": "AKIAUNKNOWN000000000"}).encode("utf-8"),
        )
        assert st5 == 403
        assert len(srv.memory_sink.alerts) == 4


def test_server_unknown_token_and_baseline_produce_zero_false_alerts(tmp_path: Path) -> None:
    reg = TokenRegistry(tmp_path / "reg.json")
    audit = AuditLog(tmp_path / "audit.jsonl")
    with CanaryServer(registry=reg, audit_log=audit, port=0) as srv:
        st_404, _, _ = _req(f"{srv.base_url}/t/ctk_nonexistent/probe")
        assert st_404 == 404
        st_other, _, _ = _req(f"{srv.base_url}/robots.txt")
        assert st_other == 404
        st_base, _, _ = _req(f"{srv.base_url}/baseline/ok")
        assert st_base == 200
        assert len(srv.memory_sink.alerts) == 0
        assert audit.verify().total_entries == 0


def test_server_api_tokens_events_and_verify_endpoints(tmp_path: Path) -> None:
    reg = TokenRegistry(tmp_path / "reg.json")
    audit = AuditLog(tmp_path / "audit.jsonl")
    with CanaryServer(registry=reg, audit_log=audit, port=0) as srv:
        a1 = generate_env_decoy(reg, base_url=srv.base_url)
        a2 = generate_html_decoy(reg, base_url=srv.base_url)
        _req(a1.token.callback_url)
        _req(a2.token.callback_url)

        _, _, b_tok = _req(f"{srv.base_url}/api/tokens")
        tok_data = json.loads(b_tok)
        assert tok_data["stats"]["total"] == 2
        assert len(tok_data["tokens"]) == 2

        _, _, b_ev = _req(f"{srv.base_url}/api/events?token_id={a1.token.token_id}")
        ev_data = json.loads(b_ev)
        assert ev_data["count"] == 1
        assert ev_data["events"][0]["event"]["token_id"] == a1.token.token_id

        _, _, b_sev = _req(f"{srv.base_url}/api/events?severity=medium")
        assert json.loads(b_sev)["count"] == 1

        _, _, b_ver = _req(f"{srv.base_url}/api/verify")
        ver_data = json.loads(b_ver)
        assert ver_data["valid"] is True
        assert ver_data["total_entries"] == 2

        # Tamper with audit log on disk and confirm /api/verify detects it live
        raw = (tmp_path / "audit.jsonl").read_text(encoding="utf-8").replace("127.0.0.1", "10.0.0.99", 1)
        (tmp_path / "audit.jsonl").write_text(raw, encoding="utf-8")

        _, _, b_ver2 = _req(f"{srv.base_url}/api/verify")
        ver_data2 = json.loads(b_ver2)
        assert ver_data2["valid"] is False
        assert ver_data2["broken_at"] == 1
