"""Local HTTP callback server, mock AWS STS trap endpoint, JSON API, and self-contained web dashboard."""

from __future__ import annotations

import base64
import json
import re
import secrets
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from canary_tokens.alerts import AlertDispatcher, MemoryAlertSink
from canary_tokens.audit import AuditLog
from canary_tokens.models import AlertRecord, CanaryToken, TriggerEvent, utc_now_iso
from canary_tokens.tokens import TokenRegistry, verify_callback_signature

# 1x1 transparent GIF for HTML/Markdown tracking pixel responses
TRANSPARENT_GIF_1X1 = base64.b64decode("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7")

_CALLBACK_RE = re.compile(r"^/t/(?P<token_id>[^/]+)(?:/(?P<rest>.*))?$")
_AWS_CRED_RE = re.compile(r"Credential=(?P<key>[A-Z0-9]{16,32})/")

DASHBOARD_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Canary Tokens Local Dashboard</title>
<style>
  :root {
    --bg: #0b1120; --panel: #111827; --border: #1f2937;
    --text: #e5e7eb; --muted: #94a3b8; --accent: #38bdf8;
    --ok: #22c55e; --warn: #f59e0b; --high: #fb923c; --crit: #ef4444;
  }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background: var(--bg); color: var(--text); }
  header { display: flex; justify-content: space-between; align-items: center; padding: 18px 28px; border-bottom: 1px solid var(--border); background: #0f172a; }
  header h1 { margin: 0; font-size: 1.25rem; letter-spacing: 0.01em; }
  header .sub { color: var(--muted); font-size: 0.85rem; }
  main { max-width: 1200px; margin: 0 auto; padding: 24px 28px 48px; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 16px; margin-bottom: 24px; }
  .card { background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 16px 18px; }
  .card .k { color: var(--muted); font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.05em; }
  .card .v { font-size: 1.8rem; font-weight: 700; margin-top: 6px; }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 0.75rem; font-weight: 700; text-transform: uppercase; }
  .sev-critical { background: rgba(239,68,68,.18); color: #fca5a5; border: 1px solid rgba(239,68,68,.4); }
  .sev-high { background: rgba(251,146,60,.18); color: #fdba74; border: 1px solid rgba(251,146,60,.4); }
  .sev-medium { background: rgba(245,158,11,.18); color: #fcd34d; border: 1px solid rgba(245,158,11,.4); }
  .sev-low { background: rgba(56,189,248,.18); color: #7dd3fc; border: 1px solid rgba(56,189,248,.4); }
  .ok { color: var(--ok); }
  .bad { color: var(--crit); }
  section { background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 18px; margin-bottom: 22px; }
  section h2 { margin: 0 0 12px; font-size: 1.05rem; display: flex; justify-content: space-between; align-items: center; }
  button { background: #1e293b; color: var(--text); border: 1px solid #334155; padding: 7px 14px; border-radius: 6px; cursor: pointer; font-weight: 600; }
  button:hover { background: #334155; }
  table { width: 100%; border-collapse: collapse; font-size: 0.88rem; }
  th, td { text-align: left; padding: 9px 10px; border-bottom: 1px solid var(--border); }
  th { color: var(--muted); font-weight: 600; font-size: 0.78rem; text-transform: uppercase; }
  code { background: #0f172a; padding: 2px 6px; border-radius: 4px; font-size: 0.82rem; color: #93c5fd; }
  .empty { color: var(--muted); padding: 12px 0; }
</style>
</head>
<body>
<header>
  <div>
    <h1>Canary Tokens &amp; Honeytoken Alert Dashboard</h1>
    <div class="sub">Local Defensive Deception Console &middot; SHA-256 Hash-Chained Audit Log</div>
  </div>
  <div>
    <button id="refreshBtn" type="button">Refresh &amp; Verify Chain</button>
  </div>
</header>
<main>
  <div class="grid">
    <div class="card"><div class="k">Active Tokens</div><div class="v" id="statActive">-</div></div>
    <div class="card"><div class="k">Total Triggers</div><div class="v" id="statEvents">-</div></div>
    <div class="card"><div class="k">Critical / High</div><div class="v" id="statSevere">-</div></div>
    <div class="card"><div class="k">Audit Chain</div><div class="v" id="statChain">-</div></div>
  </div>

  <section>
    <h2>Recent Trigger Events</h2>
    <table>
      <thead>
        <tr><th>Seq</th><th>Timestamp (UTC)</th><th>Severity</th><th>Token</th><th>Type</th><th>Source IP</th><th>Request</th><th>User-Agent</th></tr>
      </thead>
      <tbody id="eventsBody"><tr><td colspan="8" class="empty">Loading events...</td></tr></tbody>
    </table>
  </section>

  <section>
    <h2>Registered Canary Tokens</h2>
    <table>
      <thead>
        <tr><th>Token ID</th><th>Label</th><th>Decoy Type</th><th>Severity</th><th>AWS Key ID</th><th>Status</th></tr>
      </thead>
      <tbody id="tokensBody"><tr><td colspan="6" class="empty">Loading tokens...</td></tr></tbody>
    </table>
  </section>
</main>
<script>
function esc(s) {
  return String(s == null ? "" : s).replace(/[&<>"']/g, function(c) {
    return {"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c];
  });
}
async function loadAll() {
  const [health, tokensRes, eventsRes, verify] = await Promise.all([
    fetch("/api/health").then(function(r) { return r.json(); }),
    fetch("/api/tokens").then(function(r) { return r.json(); }),
    fetch("/api/events").then(function(r) { return r.json(); }),
    fetch("/api/verify").then(function(r) { return r.json(); }),
  ]);
  document.getElementById("statActive").textContent = health.active_tokens;
  document.getElementById("statEvents").textContent = health.total_events;
  const severe = (eventsRes.events || []).filter(function(e) {
    return ["critical","high"].indexOf((e.event || {}).severity) !== -1;
  }).length;
  document.getElementById("statSevere").textContent = severe;
  const chainEl = document.getElementById("statChain");
  chainEl.textContent = verify.valid ? "VERIFIED" : "TAMPERED";
  chainEl.className = "v " + (verify.valid ? "ok" : "bad");

  const evBody = document.getElementById("eventsBody");
  const evs = (eventsRes.events || []).slice().reverse();
  evBody.innerHTML = evs.length ? evs.map(function(r) {
    const e = r.event || {};
    return "<tr>"
      + "<td>" + esc(r.seq) + "</td>"
      + "<td>" + esc(e.timestamp) + "</td>"
      + '<td><span class="badge sev-' + esc(e.severity) + '">' + esc(e.severity) + "</span></td>"
      + "<td><code>" + esc(e.token_id) + "</code></td>"
      + "<td>" + esc(e.decoy_type) + "</td>"
      + "<td>" + esc(e.source_ip) + "</td>"
      + "<td><code>" + esc(e.http_method) + " " + esc(e.path) + "</code></td>"
      + "<td>" + esc(e.user_agent) + "</td>"
      + "</tr>";
  }).join("") : '<tr><td colspan="8" class="empty">No canary triggers recorded yet.</td></tr>';

  const tokBody = document.getElementById("tokensBody");
  const toks = tokensRes.tokens || [];
  tokBody.innerHTML = toks.length ? toks.map(function(t) {
    return "<tr>"
      + "<td><code>" + esc(t.token_id) + "</code></td>"
      + "<td>" + esc(t.label) + "</td>"
      + "<td>" + esc(t.decoy_type) + "</td>"
      + '<td><span class="badge sev-' + esc(t.severity) + '">' + esc(t.severity) + "</span></td>"
      + "<td>" + (t.aws_access_key_id ? "<code>" + esc(t.aws_access_key_id) + "</code>" : "-") + "</td>"
      + "<td>" + (t.revoked ? "Revoked" : "Active") + "</td>"
      + "</tr>";
  }).join("") : '<tr><td colspan="6" class="empty">No canary tokens registered.</td></tr>';
}
document.getElementById("refreshBtn").addEventListener("click", loadAll);
loadAll();
</script>
</body>
</html>
"""


class CanaryServer:
    """Local threaded HTTP callback server, mock AWS STS trap, JSON API, and web dashboard."""

    def __init__(
        self,
        *,
        registry: TokenRegistry,
        audit_log: AuditLog,
        dispatcher: AlertDispatcher | None = None,
        host: str = "127.0.0.1",
        port: int = 8765,
        hmac_secret: str | None = None,
        quiet: bool = True,
    ) -> None:
        self.registry = registry
        self.audit_log = audit_log
        self.memory_sink = MemoryAlertSink()
        self.dispatcher = dispatcher or AlertDispatcher()
        self.dispatcher.add_sink(self.memory_sink)
        self.host = host
        self.port = port
        self.hmac_secret = hmac_secret
        self.quiet = quiet
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def base_url(self) -> str:
        actual_port = self._httpd.server_address[1] if self._httpd else self.port
        return f"http://{self.host}:{actual_port}"

    def _record_trigger(
        self,
        *,
        token: CanaryToken,
        source_ip: str,
        method: str,
        path: str,
        headers: dict[str, str],
        query_params: dict[str, str],
        signature_valid: bool | None,
        details: dict[str, Any] | None = None,
    ) -> tuple[dict[str, Any], AlertRecord]:
        event = TriggerEvent(
            event_id=f"evt_{secrets.token_hex(8)}",
            timestamp=utc_now_iso(),
            token_id=token.token_id,
            label=token.label,
            decoy_type=token.decoy_type.value,
            severity=token.severity.value,
            source_ip=source_ip,
            http_method=method,
            path=path,
            user_agent=headers.get("User-Agent", ""),
            headers=headers,
            query_params=query_params,
            signature_valid=signature_valid,
            token_revoked=token.revoked,
            details=details or {},
        )
        audit_entry = self.audit_log.append(event)
        alert = AlertRecord(
            alert_id=f"alrt_{secrets.token_hex(8)}",
            timestamp=event.timestamp,
            severity=event.severity,
            token_id=token.token_id,
            label=token.label,
            decoy_type=token.decoy_type.value,
            summary=(
                f"Canary token '{token.label}' ({token.decoy_type.value}) triggered via "
                f"{method} {path} from {source_ip}"
            ),
            source_ip=source_ip,
            http_method=method,
            path=path,
            user_agent=event.user_agent,
            audit_seq=int(audit_entry["seq"]),
            audit_hash=str(audit_entry["entry_hash"]),
            signature_valid=signature_valid,
        )
        self.dispatcher.dispatch(alert)
        return audit_entry, alert

    def _make_handler(self) -> type[BaseHTTPRequestHandler]:
        canary_server = self

        class CanaryRequestHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:
                if not canary_server.quiet:
                    super().log_message(format, *args)

            def _send_bytes(self, status: int, body: bytes, content_type: str) -> None:
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)

            def _send_json(self, status: int, payload: Any) -> None:
                body = json.dumps(payload, indent=2).encode("utf-8")
                self._send_bytes(status, body, "application/json; charset=utf-8")

            def _read_body(self) -> bytes:
                length = int(self.headers.get("Content-Length", "0") or "0")
                if length <= 0:
                    return b""
                return self.rfile.read(min(length, 65536))

            def _safe_headers(self) -> dict[str, str]:
                return {k: v for k, v in self.headers.items()}

            def _handle_all(self) -> None:
                parsed = urlparse(self.path)
                route = parsed.path
                raw_qs = parse_qs(parsed.query, keep_blank_values=True)
                qs = {k: v[0] if v else "" for k, v in raw_qs.items()}
                source_ip = self.client_address[0] if self.client_address else "127.0.0.1"

                # Dashboard
                if route == "/" and self.command in ("GET", "HEAD"):
                    self._send_bytes(
                        HTTPStatus.OK,
                        DASHBOARD_HTML.encode("utf-8"),
                        "text/html; charset=utf-8",
                    )
                    return

                # Baseline non-canary endpoints (must never trigger alerts)
                if route in ("/health", "/api/health") and self.command in ("GET", "HEAD"):
                    stats = canary_server.registry.stats()
                    verification = canary_server.audit_log.verify()
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "status": "ok",
                            "active_tokens": stats["active"],
                            "total_tokens": stats["total"],
                            "total_events": verification.total_entries,
                            "chain_valid": verification.valid,
                        },
                    )
                    return

                if route == "/baseline/ok" and self.command in ("GET", "POST", "HEAD"):
                    self._send_json(HTTPStatus.OK, {"status": "ok", "baseline": True})
                    return

                # JSON API endpoints
                if route == "/api/tokens" and self.command in ("GET", "HEAD"):
                    include_revoked = qs.get("include_revoked", "").lower() in ("1", "true", "yes")
                    tokens = canary_server.registry.list_tokens(include_revoked=include_revoked)
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "stats": canary_server.registry.stats(),
                            "tokens": [t.to_dict() for t in tokens],
                        },
                    )
                    return

                if route == "/api/events" and self.command in ("GET", "HEAD"):
                    limit_raw = qs.get("limit")
                    limit = int(limit_raw) if limit_raw and limit_raw.isdigit() else None
                    entries = canary_server.audit_log.read_entries(
                        limit=limit,
                        token_id=qs.get("token_id") or None,
                        severity=qs.get("severity") or None,
                    )
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "count": len(entries),
                            "events": entries,
                        },
                    )
                    return

                if route == "/api/verify" and self.command in ("GET", "HEAD"):
                    result = canary_server.audit_log.verify()
                    self._send_json(HTTPStatus.OK, result.to_dict())
                    return

                # Mock local AWS STS endpoint for fake AWS-style canary keys
                if route in ("/mock/aws/sts", "/aws/sts") and self.command in ("GET", "POST"):
                    body_bytes = self._read_body()
                    access_key = qs.get("access_key_id", "").strip()
                    if not access_key and body_bytes:
                        try:
                            payload = json.loads(body_bytes.decode("utf-8"))
                            if isinstance(payload, dict):
                                access_key = str(payload.get("access_key_id", "")).strip()
                        except json.JSONDecodeError:
                            pass
                    if not access_key:
                        auth_hdr = self.headers.get("Authorization", "")
                        m_cred = _AWS_CRED_RE.search(auth_hdr)
                        if m_cred:
                            access_key = m_cred.group("key")
                    if not access_key:
                        access_key = self.headers.get("X-AWS-Access-Key-Id", "").strip()

                    token = canary_server.registry.find_by_aws_key(access_key)
                    if token is not None:
                        canary_server._record_trigger(
                            token=token,
                            source_ip=source_ip,
                            method=self.command,
                            path=route,
                            headers=self._safe_headers(),
                            query_params=qs,
                            signature_valid=None,
                            details={
                                "trigger_channel": "mock_aws_sts",
                                "aws_access_key_id": access_key,
                            },
                        )
                        self._send_json(
                            HTTPStatus.FORBIDDEN,
                            {
                                "error": "InvalidClientTokenId",
                                "message": "The security token included in the request is invalid.",
                            },
                        )
                        return

                    # Non-canary key: return 403 without raising a canary alert
                    self._send_json(
                        HTTPStatus.FORBIDDEN,
                        {
                            "error": "AccessDenied",
                            "message": "Unknown access key (not a registered canary token).",
                        },
                    )
                    return

                # Canary callback route: /t/<token_id>[/<extra>]
                match = _CALLBACK_RE.match(route)
                if match:
                    token_id = unquote(match.group("token_id"))
                    token = canary_server.registry.get(token_id)
                    if token is None:
                        # Unknown token path does not raise a false canary alert
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})
                        return

                    sig_param = qs.get("sig")
                    sig_valid: bool | None = None
                    if canary_server.hmac_secret:
                        sig_valid = verify_callback_signature(
                            token.token_id,
                            token.label,
                            sig_param or "",
                            canary_server.hmac_secret,
                        )
                    elif sig_param:
                        sig_valid = False

                    canary_server._record_trigger(
                        token=token,
                        source_ip=source_ip,
                        method=self.command,
                        path=route,
                        headers=self._safe_headers(),
                        query_params=qs,
                        signature_valid=sig_valid,
                        details={"trigger_channel": "http_callback"},
                    )

                    if route.endswith(".gif"):
                        self._send_bytes(HTTPStatus.OK, TRANSPARENT_GIF_1X1, "image/gif")
                    else:
                        self._send_json(HTTPStatus.OK, {"status": "ok"})
                    return

                self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})

            def do_GET(self) -> None:
                self._handle_all()

            def do_POST(self) -> None:
                self._handle_all()

            def do_HEAD(self) -> None:
                self._handle_all()

        return CanaryRequestHandler

    def start(self) -> str:
        """Start the HTTP server in a background daemon thread and return its base URL."""
        if self._httpd is not None:
            return self.base_url
        handler = self._make_handler()
        self._httpd = ThreadingHTTPServer((self.host, self.port), handler)
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        return self.base_url

    def serve_forever(self) -> None:
        """Run the HTTP server in the foreground until interrupted."""
        handler = self._make_handler()
        self._httpd = ThreadingHTTPServer((self.host, self.port), handler)
        try:
            self._httpd.serve_forever()
        finally:
            self.stop()

    def stop(self) -> None:
        """Gracefully shut down the HTTP server."""
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None

    def __enter__(self) -> CanaryServer:
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.stop()
