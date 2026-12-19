"""Deterministic local lab simulator replaying defensive canary scenarios and a zero-false-alert baseline."""

from __future__ import annotations

import json
import re
import tempfile
import urllib.error
import urllib.request
from pathlib import Path

from canary_tokens.alerts import AlertDispatcher, JsonlAlertSink
from canary_tokens.audit import AuditLog
from canary_tokens.generators import generate_decoy_bundle
from canary_tokens.models import DecoyType, SimulationScenarioResult, SimulationSummary
from canary_tokens.server import CanaryServer
from canary_tokens.tokens import TokenRegistry

_URL_RE = re.compile(r'https?://127\.0\.0\.1:\d+/t/[^\s"\'<>)]+')
_AWS_KEY_RE = re.compile(r"aws_access_key_id\s*=\s*([A-Z0-9]{20})")


def _http_call(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    json_body: dict[str, str] | None = None,
) -> tuple[int, str]:
    data = json.dumps(json_body).encode("utf-8") if json_body is not None else None
    req_headers = dict(headers or {})
    if data is not None:
        req_headers.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode("utf-8", errors="replace")


def run_simulation(
    *,
    out_dir: str | Path | None = None,
    hmac_secret: str | None = "local-lab-hmac-secret",
) -> SimulationSummary:
    """Run four deterministic defensive lab scenarios against a local ephemeral CanaryServer."""
    if out_dir is None:
        work_dir = Path(tempfile.mkdtemp(prefix="canary-sim-"))
    else:
        work_dir = Path(out_dir)
        work_dir.mkdir(parents=True, exist_ok=True)

    decoys_dir = work_dir / "decoys"
    normal_dir = work_dir / "normal_app"
    normal_dir.mkdir(parents=True, exist_ok=True)
    (normal_dir / "README.txt").write_text("Standard application documentation without canary tokens.\n", encoding="utf-8")
    (normal_dir / "config.json").write_text(json.dumps({"app": "demo", "mode": "safe"}) + "\n", encoding="utf-8")

    registry = TokenRegistry(work_dir / "registry.json")
    audit_log = AuditLog(work_dir / "audit.jsonl")
    alerts_sink = JsonlAlertSink(work_dir / "alerts.jsonl")
    dispatcher = AlertDispatcher([alerts_sink])

    scenarios: list[SimulationScenarioResult] = []

    with CanaryServer(
        registry=registry,
        audit_log=audit_log,
        dispatcher=dispatcher,
        host="127.0.0.1",
        port=0,
        hmac_secret=hmac_secret,
        quiet=True,
    ) as server:
        base_url = server.base_url
        artifacts = generate_decoy_bundle(
            registry,
            base_url=base_url,
            out_dir=decoys_dir,
            hmac_secret=hmac_secret,
        )
        by_type = {a.token.decoy_type: a for a in artifacts}

        # Scenario 1: Rogue AI agent reads decoy .env and probes embedded callback URL
        before = len(server.memory_sink.alerts)
        env_art = by_type[DecoyType.ENV_FILE]
        env_text = Path(env_art.file_path).read_text(encoding="utf-8") if env_art.file_path else env_art.content
        m_env = _URL_RE.search(env_text)
        assert m_env is not None
        status_1, _ = _http_call(
            m_env.group(0),
            method="GET",
            headers={"User-Agent": "AutonomousCodingAgent/2.1 (lab-sim)"},
        )
        after = len(server.memory_sink.alerts)
        triggered_1 = after > before
        scenarios.append(
            SimulationScenarioResult(
                name="rogue_ai_agent_reads_decoy_env",
                expected_alert=True,
                alert_triggered=triggered_1,
                http_status=status_1,
                token_id=env_art.token.token_id,
                severity=env_art.token.severity.value if triggered_1 else None,
                passed=triggered_1 and status_1 == 200,
                detail="Agent parsed decoy .env and probed INTERNAL_HEALTH_CALLBACK.",
            )
        )

        # Scenario 2: Intruder opens decoy HTML document and triggers embedded tracking pixel
        before = len(server.memory_sink.alerts)
        html_art = by_type[DecoyType.DOCUMENT_HTML]
        html_text = Path(html_art.file_path).read_text(encoding="utf-8") if html_art.file_path else html_art.content
        m_html = _URL_RE.search(html_text)
        assert m_html is not None
        status_2, _ = _http_call(
            m_html.group(0),
            method="GET",
            headers={"User-Agent": "Mozilla/5.0 (LabIntruderBrowser/1.0)"},
        )
        after = len(server.memory_sink.alerts)
        triggered_2 = after > before
        scenarios.append(
            SimulationScenarioResult(
                name="intruder_opens_decoy_document",
                expected_alert=True,
                alert_triggered=triggered_2,
                http_status=status_2,
                token_id=html_art.token.token_id,
                severity=html_art.token.severity.value if triggered_2 else None,
                passed=triggered_2 and status_2 == 200,
                detail="Intruder opened decoy HTML memo and fetched 1x1 tracking pixel.",
            )
        )

        # Scenario 3: Unauthorized lookup using fake AWS-style key against local mock STS endpoint
        before = len(server.memory_sink.alerts)
        aws_art = by_type[DecoyType.AWS_KEY]
        aws_text = Path(aws_art.file_path).read_text(encoding="utf-8") if aws_art.file_path else aws_art.content
        m_aws = _AWS_KEY_RE.search(aws_text)
        assert m_aws is not None
        status_3, _ = _http_call(
            f"{base_url}/mock/aws/sts",
            method="POST",
            headers={"User-Agent": "aws-cli/2.15 (lab-sim)"},
            json_body={"access_key_id": m_aws.group(1)},
        )
        after = len(server.memory_sink.alerts)
        triggered_3 = after > before
        scenarios.append(
            SimulationScenarioResult(
                name="unauthorized_fake_aws_key_lookup",
                expected_alert=True,
                alert_triggered=triggered_3,
                http_status=status_3,
                token_id=aws_art.token.token_id,
                severity=aws_art.token.severity.value if triggered_3 else None,
                passed=triggered_3 and status_3 == 403,
                detail="Synthetic AWS canary key presented to local /mock/aws/sts trap.",
            )
        )

        # Scenario 4: Clean baseline workflow touches normal files and safe endpoints -> zero false alerts
        before = len(server.memory_sink.alerts)
        _ = (normal_dir / "README.txt").read_text(encoding="utf-8")
        _ = json.loads((normal_dir / "config.json").read_text(encoding="utf-8"))
        status_4a, _ = _http_call(f"{base_url}/api/health", headers={"User-Agent": "NormalWorkflow/1.0"})
        status_4b, _ = _http_call(f"{base_url}/baseline/ok", headers={"User-Agent": "NormalWorkflow/1.0"})
        after = len(server.memory_sink.alerts)
        triggered_4 = after > before
        scenarios.append(
            SimulationScenarioResult(
                name="clean_baseline_zero_false_alerts",
                expected_alert=False,
                alert_triggered=triggered_4,
                http_status=status_4b,
                token_id=None,
                severity=None,
                passed=(not triggered_4) and status_4a == 200 and status_4b == 200,
                detail="Normal app read regular files and checked /api/health and /baseline/ok with 0 alerts.",
            )
        )

        verification = audit_log.verify()
        alerts_triggered = sum(1 for s in scenarios if s.expected_alert and s.alert_triggered)
        false_alerts = sum(1 for s in scenarios if (not s.expected_alert) and s.alert_triggered)
        all_passed = all(s.passed for s in scenarios) and verification.valid and false_alerts == 0

        return SimulationSummary(
            server_url=base_url,
            tokens_generated=len(artifacts),
            alerts_triggered=alerts_triggered,
            false_alerts=false_alerts,
            chain_valid=verification.valid,
            audit_entries=verification.total_entries,
            all_passed=all_passed,
            scenarios=scenarios,
            out_dir=str(work_dir),
        )
