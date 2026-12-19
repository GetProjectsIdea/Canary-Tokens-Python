"""Alert engine and pluggable alert sinks (console, JSONL file, local webhook, memory)."""

from __future__ import annotations

import json
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path
from typing import Protocol, TextIO

from canary_tokens.models import AlertRecord


class AlertSink(Protocol):
    """Protocol implemented by alert delivery sinks."""

    def emit(self, alert: AlertRecord) -> None: ...


class MemoryAlertSink:
    """Thread-safe in-memory alert sink useful for tests and dashboard stats."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._alerts: list[AlertRecord] = []

    def emit(self, alert: AlertRecord) -> None:
        with self._lock:
            self._alerts.append(alert)

    @property
    def alerts(self) -> list[AlertRecord]:
        with self._lock:
            return list(self._alerts)

    def clear(self) -> None:
        with self._lock:
            self._alerts.clear()


class ConsoleAlertSink:
    """Formats and writes structured canary alerts to a text stream."""

    def __init__(self, stream: TextIO | None = None) -> None:
        self._stream = stream or sys.stderr
        self._lock = threading.Lock()

    def emit(self, alert: AlertRecord) -> None:
        line = (
            f"[CANARY ALERT][{alert.severity.upper()}] {alert.timestamp} "
            f"token={alert.token_id} label={alert.label} type={alert.decoy_type} "
            f"src={alert.source_ip} {alert.http_method} {alert.path} "
            f"ua={alert.user_agent!r} seq={alert.audit_seq} hash={alert.audit_hash[:12]}"
        )
        with self._lock:
            self._stream.write(line + "\n")
            self._stream.flush()


class JsonlAlertSink:
    """Appends structured AlertRecord entries as JSONL to a local file."""

    def __init__(self, path: str | Path) -> None:
        self._path = Path(path)
        self._lock = threading.Lock()

    @property
    def path(self) -> Path:
        return self._path

    def emit(self, alert: AlertRecord) -> None:
        with self._lock:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            with self._path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(alert.to_dict(), sort_keys=True) + "\n")


class WebhookAlertSink:
    """Dispatches AlertRecord JSON payloads via HTTP POST to a configured webhook endpoint."""

    def __init__(
        self,
        url: str,
        *,
        timeout: float = 3.0,
        headers: dict[str, str] | None = None,
    ) -> None:
        self.url = url
        self.timeout = timeout
        self.headers = dict(headers or {})
        self.last_error: str | None = None
        self.delivered_count = 0
        self._lock = threading.Lock()

    def emit(self, alert: AlertRecord) -> None:
        body = json.dumps(alert.to_dict()).encode("utf-8")
        req_headers = {
            "Content-Type": "application/json",
            "User-Agent": "CanaryTokensPython/1.0",
            **self.headers,
        }
        request = urllib.request.Request(self.url, data=body, headers=req_headers, method="POST")
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as resp:
                resp.read()
            with self._lock:
                self.delivered_count += 1
                self.last_error = None
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            with self._lock:
                self.last_error = str(exc)


class AlertDispatcher:
    """Fans out canary AlertRecord objects to one or more AlertSink instances."""

    def __init__(self, sinks: list[AlertSink] | None = None) -> None:
        self._sinks: list[AlertSink] = list(sinks or [])
        self._lock = threading.Lock()
        self.errors: list[str] = []

    def add_sink(self, sink: AlertSink) -> None:
        with self._lock:
            self._sinks.append(sink)

    @property
    def sinks(self) -> list[AlertSink]:
        with self._lock:
            return list(self._sinks)

    def dispatch(self, alert: AlertRecord) -> None:
        with self._lock:
            sinks = list(self._sinks)
        for sink in sinks:
            try:
                sink.emit(alert)
            except Exception as exc:  # pragma: no cover - defensive isolation
                with self._lock:
                    self.errors.append(f"{type(sink).__name__}: {exc}")
