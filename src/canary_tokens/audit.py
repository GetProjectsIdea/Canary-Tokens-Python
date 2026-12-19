"""Tamper-evident SHA-256 hash-chained JSONL audit log for canary trigger events."""

from __future__ import annotations

import hashlib
import json
import threading
from pathlib import Path
from typing import Any

from canary_tokens.models import ChainVerificationResult, TriggerEvent, utc_now_iso

GENESIS_HASH = "0" * 64


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_entry_hash(seq: int, timestamp: str, prev_hash: str, event: dict[str, Any]) -> str:
    """Compute the deterministic SHA-256 hash for an audit log entry."""
    payload = _canonical_json(
        {
            "seq": seq,
            "timestamp": timestamp,
            "prev_hash": prev_hash,
            "event": event,
        }
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class AuditLog:
    """Append-only SHA-256 hash-chained JSONL audit log with integrity verification."""

    def __init__(self, path: str | Path) -> None:
        self._path = Path(path)
        self._lock = threading.Lock()
        self._seq = 0
        self._head_hash = GENESIS_HASH
        if self._path.exists():
            self._sync_tail()

    @property
    def path(self) -> Path:
        return self._path

    def _sync_tail(self) -> None:
        """Scan an existing log file to recover the latest sequence number and head hash."""
        lines = [line for line in self._path.read_text(encoding="utf-8").splitlines() if line.strip()]
        if not lines:
            self._seq = 0
            self._head_hash = GENESIS_HASH
            return
        try:
            last = json.loads(lines[-1])
            if isinstance(last, dict) and "seq" in last and "entry_hash" in last:
                self._seq = int(last["seq"])
                self._head_hash = str(last["entry_hash"])
        except (json.JSONDecodeError, KeyError, TypeError, ValueError):
            self._seq = len(lines)
            self._head_hash = GENESIS_HASH

    def append(self, event: TriggerEvent | dict[str, Any]) -> dict[str, Any]:
        """Append a trigger event to the hash-chained JSONL audit log."""
        event_dict = event.to_dict() if isinstance(event, TriggerEvent) else dict(event)
        with self._lock:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            if self._path.exists() and self._seq == 0:
                self._sync_tail()
            seq = self._seq + 1
            timestamp = str(event_dict.get("timestamp") or utc_now_iso())
            prev_hash = self._head_hash
            entry_hash = compute_entry_hash(seq, timestamp, prev_hash, event_dict)
            record = {
                "seq": seq,
                "timestamp": timestamp,
                "prev_hash": prev_hash,
                "event": event_dict,
                "entry_hash": entry_hash,
            }
            with self._path.open("a", encoding="utf-8") as fh:
                fh.write(_canonical_json(record) + "\n")
            self._seq = seq
            self._head_hash = entry_hash
            return record

    def read_entries(
        self,
        *,
        limit: int | None = None,
        token_id: str | None = None,
        severity: str | None = None,
    ) -> list[dict[str, Any]]:
        """Read audit entries with optional filtering by token_id, severity, and limit."""
        with self._lock:
            if not self._path.exists():
                return []
            entries: list[dict[str, Any]] = []
            for raw in self._path.read_text(encoding="utf-8").splitlines():
                if not raw.strip():
                    continue
                rec = json.loads(raw)
                ev = rec.get("event", {})
                if token_id and ev.get("token_id") != token_id:
                    continue
                if severity and ev.get("severity") != severity:
                    continue
                entries.append(rec)
            if limit is not None and limit >= 0:
                entries = entries[-limit:] if limit > 0 else []
            return entries

    def verify(self) -> ChainVerificationResult:
        """Verify every entry's sequence, prev_hash link, and SHA-256 digest."""
        with self._lock:
            if not self._path.exists():
                return ChainVerificationResult(
                    valid=True,
                    total_entries=0,
                    broken_at=None,
                    reason=None,
                    head_hash=GENESIS_HASH,
                )

            raw_lines = [line for line in self._path.read_text(encoding="utf-8").splitlines() if line.strip()]
            if not raw_lines:
                return ChainVerificationResult(
                    valid=True,
                    total_entries=0,
                    broken_at=None,
                    reason=None,
                    head_hash=GENESIS_HASH,
                )

            expected_prev = GENESIS_HASH
            for idx, raw in enumerate(raw_lines, start=1):
                try:
                    rec = json.loads(raw)
                except json.JSONDecodeError as exc:
                    return ChainVerificationResult(
                        valid=False,
                        total_entries=len(raw_lines),
                        broken_at=idx,
                        reason=f"Invalid JSON at line {idx}: {exc.msg}",
                        head_hash=expected_prev,
                    )

                if not isinstance(rec, dict):
                    return ChainVerificationResult(
                        valid=False,
                        total_entries=len(raw_lines),
                        broken_at=idx,
                        reason=f"Line {idx} is not a JSON object",
                        head_hash=expected_prev,
                    )

                for required_key in ("seq", "timestamp", "prev_hash", "event", "entry_hash"):
                    if required_key not in rec:
                        return ChainVerificationResult(
                            valid=False,
                            total_entries=len(raw_lines),
                            broken_at=idx,
                            reason=f"Missing required field '{required_key}' at line {idx}",
                            head_hash=expected_prev,
                        )

                if rec["seq"] != idx:
                    return ChainVerificationResult(
                        valid=False,
                        total_entries=len(raw_lines),
                        broken_at=idx,
                        reason=f"Sequence mismatch at line {idx}: expected {idx}, got {rec['seq']}",
                        head_hash=expected_prev,
                    )

                if rec["prev_hash"] != expected_prev:
                    return ChainVerificationResult(
                        valid=False,
                        total_entries=len(raw_lines),
                        broken_at=idx,
                        reason=f"Broken prev_hash link at entry {idx}",
                        head_hash=expected_prev,
                    )

                recomputed = compute_entry_hash(
                    seq=int(rec["seq"]),
                    timestamp=str(rec["timestamp"]),
                    prev_hash=str(rec["prev_hash"]),
                    event=rec["event"],
                )
                if recomputed != rec["entry_hash"]:
                    return ChainVerificationResult(
                        valid=False,
                        total_entries=len(raw_lines),
                        broken_at=idx,
                        reason=f"Hash mismatch at entry {idx}: entry contents were modified",
                        head_hash=expected_prev,
                    )

                expected_prev = rec["entry_hash"]

            return ChainVerificationResult(
                valid=True,
                total_entries=len(raw_lines),
                broken_at=None,
                reason=None,
                head_hash=expected_prev,
            )
