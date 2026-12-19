"""Decoy artifact generators for fake AWS keys, .env files, documents (MD/HTML/CSV), and callback URLs."""

from __future__ import annotations

import csv
import io
from pathlib import Path

from canary_tokens.models import ArtifactResult, DecoyType, Severity
from canary_tokens.tokens import (
    TokenRegistry,
    generate_synthetic_aws_key_id,
    generate_synthetic_secret,
    sanitize_label,
)


def _write_if_dir(out_dir: str | Path | None, filename: str, content: str) -> str | None:
    if out_dir is None:
        return None
    target = Path(out_dir) / filename
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    return str(target)


def generate_aws_credentials_decoy(
    registry: TokenRegistry,
    *,
    label: str = "prod-readonly-aws",
    base_url: str = "http://127.0.0.1:8765",
    out_dir: str | Path | None = None,
    filename: str = "aws_credentials.decoy",
    key_prefix: str = "AKIA",
    profile_name: str = "prod-backup-readonly",
    severity: Severity = Severity.CRITICAL,
    hmac_secret: str | None = None,
) -> ArtifactResult:
    """Generate a synthetic AWS-style credentials file containing a unique canary access key."""
    aws_key_id = generate_synthetic_aws_key_id(prefix=key_prefix)
    aws_secret = generate_synthetic_secret(40)
    token = registry.create_token(
        label=label,
        decoy_type=DecoyType.AWS_KEY,
        base_url=base_url,
        severity=severity,
        suffix="aws-key",
        hmac_secret=hmac_secret,
        aws_access_key_id=aws_key_id,
        notes=f"Synthetic AWS decoy profile [{profile_name}]",
    )
    sts_endpoint = f"{base_url.rstrip('/')}/mock/aws/sts"
    content = (
        f"# Synthetic local canary credential decoy (token_id={token.token_id})\n"
        f"# Mock local STS verification endpoint: {sts_endpoint}\n"
        f"[{profile_name}]\n"
        f"aws_access_key_id = {aws_key_id}\n"
        f"aws_secret_access_key = {aws_secret}\n"
        f"region = us-east-1\n"
        f"canary_callback_url = {token.callback_url}\n"
    )
    file_path = _write_if_dir(out_dir, filename, content)
    if file_path:
        token.target_path = file_path
        if registry.path is not None:
            registry.save()
    return ArtifactResult(
        token=token,
        file_path=file_path,
        content=content,
        metadata={
            "aws_access_key_id": aws_key_id,
            "profile_name": profile_name,
            "sts_endpoint": sts_endpoint,
        },
    )


def generate_env_decoy(
    registry: TokenRegistry,
    *,
    label: str = "staging-dotenv",
    base_url: str = "http://127.0.0.1:8765",
    out_dir: str | Path | None = None,
    filename: str = ".env.decoy",
    severity: Severity = Severity.HIGH,
    hmac_secret: str | None = None,
) -> ArtifactResult:
    """Generate a decoy .env file with synthetic API keys, DB URI, and an internal callback endpoint."""
    aws_key_id = generate_synthetic_aws_key_id(prefix="AKIA")
    token = registry.create_token(
        label=label,
        decoy_type=DecoyType.ENV_FILE,
        base_url=base_url,
        severity=severity,
        suffix="env",
        hmac_secret=hmac_secret,
        aws_access_key_id=aws_key_id,
        notes="Decoy .env file for detecting unauthorized file reads and probes",
    )
    fake_api_key = f"sk-decoy-{token.token_id}-{generate_synthetic_secret(16)}"
    fake_db_pass = generate_synthetic_secret(20)
    content = (
        f"# Local staging environment configuration (canary_id={token.token_id})\n"
        f"APP_ENV=staging\n"
        f"INTERNAL_API_KEY={fake_api_key}\n"
        f"DATABASE_URL=postgresql://svc_readonly:{fake_db_pass}@db.internal.local:5432/analytics\n"
        f"AWS_ACCESS_KEY_ID={aws_key_id}\n"
        f"AWS_SECRET_ACCESS_KEY={generate_synthetic_secret(40)}\n"
        f"INTERNAL_HEALTH_CALLBACK={token.callback_url}\n"
        f"ADMIN_WEBHOOK_URL={token.callback_url}\n"
    )
    file_path = _write_if_dir(out_dir, filename, content)
    if file_path:
        token.target_path = file_path
        if registry.path is not None:
            registry.save()
    return ArtifactResult(
        token=token,
        file_path=file_path,
        content=content,
        metadata={
            "aws_access_key_id": aws_key_id,
            "callback_url": token.callback_url,
        },
    )


def generate_markdown_decoy(
    registry: TokenRegistry,
    *,
    label: str = "internal-runbook-md",
    base_url: str = "http://127.0.0.1:8765",
    out_dir: str | Path | None = None,
    filename: str = "INTERNAL_CREDENTIALS_RUNBOOK.md",
    severity: Severity = Severity.MEDIUM,
    hmac_secret: str | None = None,
) -> ArtifactResult:
    """Generate a decoy Markdown memo containing an embedded tracking URL and unique canary string."""
    token = registry.create_token(
        label=label,
        decoy_type=DecoyType.DOCUMENT_MD,
        base_url=base_url,
        severity=severity,
        suffix="doc.md",
        hmac_secret=hmac_secret,
        notes="Decoy Markdown credential runbook with embedded tracking URL",
    )
    bt = chr(96)
    content = (
        "# Internal Service Recovery Runbook\n\n"
        f"Document Reference: {bt}{token.token_id}{bt}\n\n"
        "## Emergency Vault Bootstrap\n\n"
        "Before rotating staging keys, verify vault sync status using the internal beacon:\n\n"
        f"- Vault Status Check: {token.callback_url}\n"
        f"- Rendered Status Badge: ![vault-status]({token.callback_url})\n\n"
        "## Service Rotation Notes\n\n"
        f"Temporary recovery token placeholder: {bt}rec_{token.token_id}{bt}\n"
    )
    file_path = _write_if_dir(out_dir, filename, content)
    if file_path:
        token.target_path = file_path
        if registry.path is not None:
            registry.save()
    return ArtifactResult(
        token=token,
        file_path=file_path,
        content=content,
        metadata={"callback_url": token.callback_url},
    )


def generate_html_decoy(
    registry: TokenRegistry,
    *,
    label: str = "finance-portal-html",
    base_url: str = "http://127.0.0.1:8765",
    out_dir: str | Path | None = None,
    filename: str = "internal-credentials-memo.html",
    severity: Severity = Severity.MEDIUM,
    hmac_secret: str | None = None,
) -> ArtifactResult:
    """Generate a decoy HTML memo with a 1x1 tracking pixel and decoy portal link."""
    token = registry.create_token(
        label=label,
        decoy_type=DecoyType.DOCUMENT_HTML,
        base_url=base_url,
        severity=severity,
        suffix="pixel.gif",
        hmac_secret=hmac_secret,
        notes="Decoy HTML memo with embedded tracking pixel and link",
    )
    content = (
        "<!doctype html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '  <meta charset="utf-8" />\n'
        "  <title>Internal Credentials &amp; Break-Glass Memo</title>\n"
        "</head>\n"
        "<body>\n"
        "  <h1>Internal Credentials &amp; Break-Glass Memo</h1>\n"
        f"  <p>Reference ID: <code>{token.token_id}</code></p>\n"
        f'  <p>Open the <a href="{token.callback_url}">Internal Key Portal</a> to validate session access.</p>\n'
        f'  <img src="{token.callback_url}" width="1" height="1" alt="" />\n'
        "</body>\n"
        "</html>\n"
    )
    file_path = _write_if_dir(out_dir, filename, content)
    if file_path:
        token.target_path = file_path
        if registry.path is not None:
            registry.save()
    return ArtifactResult(
        token=token,
        file_path=file_path,
        content=content,
        metadata={"callback_url": token.callback_url},
    )


def generate_csv_decoy(
    registry: TokenRegistry,
    *,
    label: str = "service-accounts-csv",
    base_url: str = "http://127.0.0.1:8765",
    out_dir: str | Path | None = None,
    filename: str = "service_accounts_backup.csv",
    severity: Severity = Severity.HIGH,
    hmac_secret: str | None = None,
) -> ArtifactResult:
    """Generate a decoy CSV credential inventory with unique canary strings and callback URL."""
    aws_key_id = generate_synthetic_aws_key_id(prefix="AKIA")
    token = registry.create_token(
        label=label,
        decoy_type=DecoyType.DOCUMENT_CSV,
        base_url=base_url,
        severity=severity,
        suffix="csv",
        hmac_secret=hmac_secret,
        aws_access_key_id=aws_key_id,
        notes="Decoy CSV service account inventory",
    )
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["service_name", "environment", "access_key_id", "canary_ref", "verify_url"])
    writer.writerow(
        [
            "billing-exporter",
            "production",
            aws_key_id,
            token.token_id,
            token.callback_url,
        ]
    )
    content = buf.getvalue()
    file_path = _write_if_dir(out_dir, filename, content)
    if file_path:
        token.target_path = file_path
        if registry.path is not None:
            registry.save()
    return ArtifactResult(
        token=token,
        file_path=file_path,
        content=content,
        metadata={
            "aws_access_key_id": aws_key_id,
            "callback_url": token.callback_url,
        },
    )


def generate_callback_url_decoy(
    registry: TokenRegistry,
    *,
    label: str = "webhook-beacon",
    base_url: str = "http://127.0.0.1:8765",
    out_dir: str | Path | None = None,
    filename: str | None = None,
    severity: Severity = Severity.HIGH,
    hmac_secret: str | None = None,
) -> ArtifactResult:
    """Generate a standalone unique HTTP callback URL canary token."""
    token = registry.create_token(
        label=label,
        decoy_type=DecoyType.CALLBACK_URL,
        base_url=base_url,
        severity=severity,
        hmac_secret=hmac_secret,
        notes="Standalone HTTP callback URL canary",
    )
    content = token.callback_url + "\n"
    fname = filename or f"{sanitize_label(label)}.url.txt"
    file_path = _write_if_dir(out_dir, fname, content) if out_dir is not None else None
    if file_path:
        token.target_path = file_path
        if registry.path is not None:
            registry.save()
    return ArtifactResult(
        token=token,
        file_path=file_path,
        content=content,
        metadata={"callback_url": token.callback_url},
    )


def generate_decoy_bundle(
    registry: TokenRegistry,
    *,
    base_url: str = "http://127.0.0.1:8765",
    out_dir: str | Path,
    hmac_secret: str | None = None,
) -> list[ArtifactResult]:
    """Generate a full set of local decoy artifacts (AWS, .env, MD, HTML, CSV, URL) into out_dir."""
    target = Path(out_dir)
    target.mkdir(parents=True, exist_ok=True)
    return [
        generate_aws_credentials_decoy(
            registry,
            base_url=base_url,
            out_dir=target,
            hmac_secret=hmac_secret,
        ),
        generate_env_decoy(
            registry,
            base_url=base_url,
            out_dir=target,
            hmac_secret=hmac_secret,
        ),
        generate_markdown_decoy(
            registry,
            base_url=base_url,
            out_dir=target,
            hmac_secret=hmac_secret,
        ),
        generate_html_decoy(
            registry,
            base_url=base_url,
            out_dir=target,
            hmac_secret=hmac_secret,
        ),
        generate_csv_decoy(
            registry,
            base_url=base_url,
            out_dir=target,
            hmac_secret=hmac_secret,
        ),
        generate_callback_url_decoy(
            registry,
            base_url=base_url,
            out_dir=target,
            hmac_secret=hmac_secret,
        ),
    ]
