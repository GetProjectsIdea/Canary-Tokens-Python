"""Data models for canary tokens, trigger events, alerts, audit verification, and simulations."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


def utc_now_iso() -> str:
    """Return an ISO-8601 UTC timestamp with Z suffix."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


class DecoyType(str, Enum):
    """Supported defensive honeytoken decoy formats."""

    AWS_KEY = "aws_key"
    ENV_FILE = "env_file"
    DOCUMENT_MD = "document_md"
    DOCUMENT_HTML = "document_html"
    DOCUMENT_CSV = "document_csv"
    CALLBACK_URL = "callback_url"


class Severity(str, Enum):
    """Alert severity levels for canary triggers."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


DEFAULT_SEVERITY: dict[DecoyType, Severity] = {
    DecoyType.AWS_KEY: Severity.CRITICAL,
    DecoyType.ENV_FILE: Severity.HIGH,
    DecoyType.DOCUMENT_MD: Severity.MEDIUM,
    DecoyType.DOCUMENT_HTML: Severity.MEDIUM,
    DecoyType.DOCUMENT_CSV: Severity.HIGH,
    DecoyType.CALLBACK_URL: Severity.HIGH,
}


@dataclass
class CanaryToken:
    """Represents a single registered canary honeytoken."""

    token_id: str
    label: str
    decoy_type: DecoyType
    severity: Severity
    callback_url: str
    created_at: str = field(default_factory=utc_now_iso)
    aws_access_key_id: str | None = None
    target_path: str | None = None
    revoked: bool = False
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "token_id": self.token_id,
            "label": self.label,
            "decoy_type": self.decoy_type.value,
            "severity": self.severity.value,
            "callback_url": self.callback_url,
            "created_at": self.created_at,
            "aws_access_key_id": self.aws_access_key_id,
            "target_path": self.target_path,
            "revoked": self.revoked,
            "notes": self.notes,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CanaryToken:
        return cls(
            token_id=str(data["token_id"]),
            label=str(data["label"]),
            decoy_type=DecoyType(data["decoy_type"]),
            severity=Severity(data["severity"]),
            callback_url=str(data["callback_url"]),
            created_at=str(data.get("created_at") or utc_now_iso()),
            aws_access_key_id=data.get("aws_access_key_id"),
            target_path=data.get("target_path"),
            revoked=bool(data.get("revoked", False)),
            notes=str(data.get("notes", "")),
        )


@dataclass
class ArtifactResult:
    """Output of a decoy generator."""

    token: CanaryToken
    file_path: str | None
    content: str
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "token": self.token.to_dict(),
            "file_path": self.file_path,
            "metadata": self.metadata,
        }


@dataclass
class TriggerEvent:
    """Captured event when a canary token is touched or queried."""

    event_id: str
    timestamp: str
    token_id: str
    label: str
    decoy_type: str
    severity: str
    source_ip: str
    http_method: str
    path: str
    user_agent: str
    headers: dict[str, str]
    query_params: dict[str, str] = field(default_factory=dict)
    signature_valid: bool | None = None
    token_revoked: bool = False
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class AlertRecord:
    """Alert emitted by the alert engine for a verified canary trigger."""

    alert_id: str
    timestamp: str
    severity: str
    token_id: str
    label: str
    decoy_type: str
    summary: str
    source_ip: str
    http_method: str
    path: str
    user_agent: str
    audit_seq: int
    audit_hash: str
    signature_valid: bool | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ChainVerificationResult:
    """Result of verifying the SHA-256 hash chain in an audit log."""

    valid: bool
    total_entries: int
    broken_at: int | None = None
    reason: str | None = None
    head_hash: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class SimulationScenarioResult:
    """Outcome of a single defensive lab simulation scenario."""

    name: str
    expected_alert: bool
    alert_triggered: bool
    http_status: int
    token_id: str | None
    severity: str | None
    passed: bool
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class SimulationSummary:
    """Aggregate summary of a deterministic lab simulation run."""

    server_url: str
    tokens_generated: int
    alerts_triggered: int
    false_alerts: int
    chain_valid: bool
    audit_entries: int
    all_passed: bool
    scenarios: list[SimulationScenarioResult]
    out_dir: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "server_url": self.server_url,
            "tokens_generated": self.tokens_generated,
            "alerts_triggered": self.alerts_triggered,
            "false_alerts": self.false_alerts,
            "chain_valid": self.chain_valid,
            "audit_entries": self.audit_entries,
            "all_passed": self.all_passed,
            "scenarios": [s.to_dict() for s in self.scenarios],
            "out_dir": self.out_dir,
        }
