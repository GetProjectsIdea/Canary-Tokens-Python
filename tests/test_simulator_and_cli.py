"""Tests for the deterministic lab simulator and CLI commands."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from canary_tokens.audit import AuditLog
from canary_tokens.cli import main
from canary_tokens.simulator import run_simulation


def test_run_simulation_all_scenarios_pass(tmp_path: Path) -> None:
    summary = run_simulation(out_dir=tmp_path / "sim")
    assert summary.all_passed is True
    assert summary.tokens_generated == 6
    assert summary.alerts_triggered == 3
    assert summary.false_alerts == 0
    assert summary.chain_valid is True
    assert summary.audit_entries == 3
    assert len(summary.scenarios) == 4

    names = [s.name for s in summary.scenarios]
    assert names == [
        "rogue_ai_agent_reads_decoy_env",
        "intruder_opens_decoy_document",
        "unauthorized_fake_aws_key_lookup",
        "clean_baseline_zero_false_alerts",
    ]
    assert all(s.passed for s in summary.scenarios)
    assert (tmp_path / "sim" / "audit.jsonl").exists()
    assert (tmp_path / "sim" / "alerts.jsonl").exists()
    assert (tmp_path / "sim" / "registry.json").exists()


@pytest.mark.parametrize("decoy_type", ["all", "aws", "env", "md", "html", "csv", "url"])
def test_cli_generate_types(tmp_path: Path, capsys: pytest.CaptureFixture[str], decoy_type: str) -> None:
    out_dir = tmp_path / f"decoys_{decoy_type}"
    reg_path = tmp_path / f"reg_{decoy_type}.json"
    rc = main(
        [
            "generate",
            "--type",
            decoy_type,
            "--out-dir",
            str(out_dir),
            "--registry",
            str(reg_path),
            "--json",
        ]
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    expected_count = 6 if decoy_type == "all" else 1
    assert len(payload["generated"]) == expected_count


def test_cli_list_and_revoke(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    reg_path = tmp_path / "reg.json"
    out_dir = tmp_path / "decoys"
    assert main(["generate", "--type", "env", "--out-dir", str(out_dir), "--registry", str(reg_path)]) == 0
    capsys.readouterr()

    assert main(["list", "--registry", str(reg_path), "--json"]) == 0
    listed = json.loads(capsys.readouterr().out)
    assert len(listed["tokens"]) == 1
    tok_id = listed["tokens"][0]["token_id"]

    assert main(["revoke", tok_id, "--registry", str(reg_path)]) == 0
    capsys.readouterr()

    assert main(["list", "--registry", str(reg_path), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["tokens"] == []

    assert main(["list", "--registry", str(reg_path), "--include-revoked", "--json"]) == 0
    assert len(json.loads(capsys.readouterr().out)["tokens"]) == 1

    assert main(["revoke", "ctk_does_not_exist", "--registry", str(reg_path)]) == 1


def test_cli_verify_log_valid_and_tampered(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    audit_path = tmp_path / "audit.jsonl"
    log = AuditLog(audit_path)
    log.append({"token_id": "ctk_1", "severity": "high"})
    log.append({"token_id": "ctk_2", "severity": "critical"})

    assert main(["verify-log", str(audit_path)]) == 0
    assert "OK:" in capsys.readouterr().out

    assert main(["verify-log", str(audit_path), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["valid"] is True

    # Tamper with entry 2
    audit_path.write_text(
        audit_path.read_text(encoding="utf-8").replace("critical", "low"),
        encoding="utf-8",
    )
    assert main(["verify-log", str(audit_path)]) == 1
    assert "TAMPER DETECTED" in capsys.readouterr().out


def test_cli_simulate_text_and_json(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    rc1 = main(["simulate", "--out-dir", str(tmp_path / "s1")])
    assert rc1 == 0
    out1 = capsys.readouterr().out
    assert "rogue_ai_agent_reads_decoy_env" in out1
    assert "SHA-256 chain:     VALID" in out1

    rc2 = main(["simulate", "--out-dir", str(tmp_path / "s2"), "--json"])
    assert rc2 == 0
    data = json.loads(capsys.readouterr().out)
    assert data["all_passed"] is True
    assert data["false_alerts"] == 0


def test_python_module_entrypoint(tmp_path: Path) -> None:
    proc = subprocess.run(
        [sys.executable, "-m", "canary_tokens", "simulate", "--out-dir", str(tmp_path / "mod"), "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0
    data = json.loads(proc.stdout)
    assert data["chain_valid"] is True
    assert data["alerts_triggered"] == 3
