"""Tests for alert sinks and AlertDispatcher."""

from __future__ import annotations

import io
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from canary_tokens.alerts import (
    AlertDispatcher,
    ConsoleAlertSink,
    JsonlAlertSink,
    MemoryAlertSink,
    WebhookAlertSink,
)
from canary_tokens.models import AlertRecord


def _sample_alert(severity: str = "critical") -> AlertRecord:
    return AlertRecord(
        alert_id="alrt_test1",
        timestamp="2026-12-19T09:00:00Z",
        severity=severity,
        token_id="ctk_abc123",
        label="staging-dotenv",
        decoy_type="env_file",
        summary="Canary triggered",
        source_ip="127.0.0.1",
        http_method="GET",
        path="/t/ctk_abc123/staging-dotenv",
        user_agent="RogueAgent/1.0",
        audit_seq=1,
        audit_hash="a" * 64,
        signature_valid=True,
    )


def test_memory_alert_sink() -> None:
    sink = MemoryAlertSink()
    alert = _sample_alert()
    sink.emit(alert)
    assert len(sink.alerts) == 1
    assert sink.alerts[0].alert_id == "alrt_test1"
    sink.clear()
    assert sink.alerts == []


def test_console_alert_sink() -> None:
    buf = io.StringIO()
    sink = ConsoleAlertSink(stream=buf)
    sink.emit(_sample_alert("high"))
    out = buf.getvalue()
    assert "[CANARY ALERT][HIGH]" in out
    assert "ctk_abc123" in out
    assert "RogueAgent/1.0" in out


def test_jsonl_alert_sink(tmp_path: Path) -> None:
    path = tmp_path / "alerts.jsonl"
    sink = JsonlAlertSink(path)
    sink.emit(_sample_alert("critical"))
    sink.emit(_sample_alert("medium"))
    lines = path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    parsed = [json.loads(line) for line in lines]
    assert parsed[0]["severity"] == "critical"
    assert parsed[1]["severity"] == "medium"


def test_webhook_alert_sink_local_delivery() -> None:
    received: list[dict] = []

    class Receiver(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            return

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length)
            received.append(json.loads(body.decode("utf-8")))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")

    httpd = HTTPServer(("127.0.0.1", 0), Receiver)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        sink = WebhookAlertSink(f"http://127.0.0.1:{port}/hook", headers={"X-Test": "1"})
        sink.emit(_sample_alert("critical"))
        assert sink.delivered_count == 1
        assert sink.last_error is None
        assert len(received) == 1
        assert received[0]["token_id"] == "ctk_abc123"
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_webhook_alert_sink_unreachable_records_error() -> None:
    sink = WebhookAlertSink("http://127.0.0.1:1/unreachable", timeout=0.5)
    sink.emit(_sample_alert())
    assert sink.delivered_count == 0
    assert sink.last_error is not None


def test_alert_dispatcher_fan_out(tmp_path: Path) -> None:
    mem = MemoryAlertSink()
    buf = io.StringIO()
    con = ConsoleAlertSink(stream=buf)
    jlog = JsonlAlertSink(tmp_path / "alerts.jsonl")
    dispatcher = AlertDispatcher([mem, con])
    dispatcher.add_sink(jlog)

    assert len(dispatcher.sinks) == 3
    dispatcher.dispatch(_sample_alert("high"))

    assert len(mem.alerts) == 1
    assert "ctk_abc123" in buf.getvalue()
    assert (tmp_path / "alerts.jsonl").exists()
