"""Tests for the tamper-evident SHA-256 hash-chained JSONL audit log."""

from __future__ import annotations

import json
import threading
from pathlib import Path

from canary_tokens.audit import GENESIS_HASH, AuditLog
from canary_tokens.models import TriggerEvent, utc_now_iso


def _sample_event(token_id: str = "ctk_001", severity: str = "high") -> TriggerEvent:
    return TriggerEvent(
        event_id="evt_1",
        timestamp=utc_now_iso(),
        token_id=token_id,
        label="test-label",
        decoy_type="env_file",
        severity=severity,
        source_ip="127.0.0.1",
        http_method="GET",
        path=f"/t/{token_id}/test-label",
        user_agent="pytest/1.0",
        headers={"User-Agent": "pytest/1.0"},
    )


def test_empty_and_missing_audit_log_verify_valid(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "missing.jsonl")
    res = log.verify()
    assert res.valid is True
    assert res.total_entries == 0
    assert res.head_hash == GENESIS_HASH

    empty_file = tmp_path / "empty.jsonl"
    empty_file.write_text("", encoding="utf-8")
    res2 = AuditLog(empty_file).verify()
    assert res2.valid is True
    assert res2.total_entries == 0


def test_append_hash_chain_and_resume(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    r1 = log.append(_sample_event("ctk_a", "high"))
    r2 = log.append(_sample_event("ctk_b", "critical"))

    assert r1["seq"] == 1
    assert r1["prev_hash"] == GENESIS_HASH
    assert r2["seq"] == 2
    assert r2["prev_hash"] == r1["entry_hash"]

    # Reopen from disk and append entry 3
    log2 = AuditLog(path)
    r3 = log2.append(_sample_event("ctk_c", "medium"))
    assert r3["seq"] == 3
    assert r3["prev_hash"] == r2["entry_hash"]

    ver = log2.verify()
    assert ver.valid is True
    assert ver.total_entries == 3
    assert ver.head_hash == r3["entry_hash"]


def test_read_entries_filters(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "audit.jsonl")
    log.append(_sample_event("ctk_1", "high"))
    log.append(_sample_event("ctk_2", "critical"))
    log.append(_sample_event("ctk_1", "medium"))

    assert len(log.read_entries()) == 3
    assert len(log.read_entries(token_id="ctk_1")) == 2
    assert len(log.read_entries(severity="critical")) == 1
    assert len(log.read_entries(limit=2)) == 2
    assert len(log.read_entries(limit=0)) == 0


def test_tamper_detection_modified_event_payload(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    for i in range(4):
        log.append(_sample_event(f"ctk_{i}"))

    lines = path.read_text(encoding="utf-8").splitlines()
    rec = json.loads(lines[1])
    rec["event"]["source_ip"] = "10.99.99.99"
    lines[1] = json.dumps(rec)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    res = log.verify()
    assert res.valid is False
    assert res.broken_at == 2
    assert "Hash mismatch" in (res.reason or "")


def test_tamper_detection_deleted_middle_entry(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    for i in range(3):
        log.append(_sample_event(f"ctk_{i}"))

    lines = path.read_text(encoding="utf-8").splitlines()
    del lines[1]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    res = log.verify()
    assert res.valid is False
    assert res.broken_at == 2


def test_tamper_detection_reordered_entries(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    log.append(_sample_event("ctk_1"))
    log.append(_sample_event("ctk_2"))

    lines = path.read_text(encoding="utf-8").splitlines()
    lines[0], lines[1] = lines[1], lines[0]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    res = log.verify()
    assert res.valid is False
    assert res.broken_at == 1


def test_tamper_detection_broken_prev_hash(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    log.append(_sample_event("ctk_1"))
    log.append(_sample_event("ctk_2"))

    lines = path.read_text(encoding="utf-8").splitlines()
    rec = json.loads(lines[1])
    rec["prev_hash"] = "f" * 64
    lines[1] = json.dumps(rec)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    res = log.verify()
    assert res.valid is False
    assert res.broken_at == 2
    assert "prev_hash" in (res.reason or "")


def test_tamper_detection_corrupted_json_and_missing_field(tmp_path: Path) -> None:
    p1 = tmp_path / "bad_json.jsonl"
    p1.write_text("{not-valid-json\n", encoding="utf-8")
    r1 = AuditLog(p1).verify()
    assert r1.valid is False and r1.broken_at == 1

    p2 = tmp_path / "missing_key.jsonl"
    p2.write_text(json.dumps({"seq": 1, "timestamp": "2026-01-01T00:00:00Z"}) + "\n", encoding="utf-8")
    r2 = AuditLog(p2).verify()
    assert r2.valid is False and r2.broken_at == 1

    p3 = tmp_path / "not_obj.jsonl"
    p3.write_text("[1, 2, 3]\n", encoding="utf-8")
    r3 = AuditLog(p3).verify()
    assert r3.valid is False and r3.broken_at == 1


def test_audit_log_concurrent_appends_stay_valid(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "concurrent.jsonl")

    def worker(idx: int) -> None:
        for j in range(10):
            log.append(_sample_event(f"ctk_{idx}_{j}"))

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    res = log.verify()
    assert res.valid is True
    assert res.total_entries == 40
