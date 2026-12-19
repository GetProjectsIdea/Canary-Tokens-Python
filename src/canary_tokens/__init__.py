"""Canary Tokens in Python: defensive honeytokens, local callback server, and tamper-evident audit logging."""

from canary_tokens.alerts import (
    AlertDispatcher,
    AlertSink,
    ConsoleAlertSink,
    JsonlAlertSink,
    MemoryAlertSink,
    WebhookAlertSink,
)
from canary_tokens.audit import GENESIS_HASH, AuditLog
from canary_tokens.generators import (
    generate_aws_credentials_decoy,
    generate_callback_url_decoy,
    generate_csv_decoy,
    generate_decoy_bundle,
    generate_env_decoy,
    generate_html_decoy,
    generate_markdown_decoy,
)
from canary_tokens.models import (
    AlertRecord,
    ArtifactResult,
    CanaryToken,
    ChainVerificationResult,
    DecoyType,
    Severity,
    SimulationScenarioResult,
    SimulationSummary,
    TriggerEvent,
)
from canary_tokens.server import CanaryServer
from canary_tokens.simulator import run_simulation
from canary_tokens.tokens import (
    TokenRegistry,
    generate_token_id,
    sign_callback,
    verify_callback_signature,
)

__version__ = "1.0.0"

__all__ = [
    "__version__",
    "GENESIS_HASH",
    "AlertDispatcher",
    "AlertRecord",
    "AlertSink",
    "ArtifactResult",
    "AuditLog",
    "CanaryServer",
    "CanaryToken",
    "ChainVerificationResult",
    "ConsoleAlertSink",
    "DecoyType",
    "JsonlAlertSink",
    "MemoryAlertSink",
    "Severity",
    "SimulationScenarioResult",
    "SimulationSummary",
    "TokenRegistry",
    "TriggerEvent",
    "WebhookAlertSink",
    "generate_aws_credentials_decoy",
    "generate_callback_url_decoy",
    "generate_csv_decoy",
    "generate_decoy_bundle",
    "generate_env_decoy",
    "generate_html_decoy",
    "generate_markdown_decoy",
    "generate_token_id",
    "run_simulation",
    "sign_callback",
    "verify_callback_signature",
]
