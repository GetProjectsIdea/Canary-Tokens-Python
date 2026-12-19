"""Cryptographic canary token generation, HMAC callback signing, and JSON token registry."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
import threading
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlencode

from canary_tokens.models import DEFAULT_SEVERITY, CanaryToken, DecoyType, Severity, utc_now_iso

_SAFE_LABEL_RE = re.compile(r"[^a-zA-Z0-9._-]+")
_AWS_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"


def generate_token_id(prefix: str = "ctk", num_bytes: int = 12) -> str:
    """Generate a cryptographically random canary token identifier."""
    if num_bytes < 8:
        raise ValueError("num_bytes must be at least 8 for sufficient entropy")
    clean_prefix = _SAFE_LABEL_RE.sub("", prefix) or "ctk"
    return f"{clean_prefix}_{secrets.token_hex(num_bytes)}"


def sanitize_label(label: str) -> str:
    """Convert an arbitrary label into a URL-safe slug."""
    slug = _SAFE_LABEL_RE.sub("-", label.strip()).strip("-").lower()
    return slug or "decoy"


def generate_synthetic_aws_key_id(prefix: str = "AKIA") -> str:
    """Generate a clearly synthetic 20-character AWS-style access key ID for local decoys."""
    clean_prefix = re.sub(r"[^A-Z0-9]", "", prefix.upper())
    if not clean_prefix or len(clean_prefix) > 8:
        raise ValueError("AWS key prefix must be 1 to 8 uppercase alphanumeric characters")
    suffix_len = 20 - len(clean_prefix)
    suffix = "".join(secrets.choice(_AWS_ALPHABET) for _ in range(suffix_len))
    return f"{clean_prefix}{suffix}"


def generate_synthetic_secret(length: int = 40) -> str:
    """Generate a synthetic high-entropy decoy secret value."""
    if length < 16:
        raise ValueError("length must be at least 16")
    raw = secrets.token_urlsafe(length)
    return raw[:length]


def sign_callback(token_id: str, label: str, secret: str) -> str:
    """Compute a truncated HMAC-SHA256 signature for a callback URL."""
    if not secret:
        raise ValueError("HMAC secret must be non-empty")
    message = f"{token_id}:{sanitize_label(label)}".encode()
    digest = hmac.new(secret.encode("utf-8"), message, hashlib.sha256).hexdigest()
    return digest[:32]


def verify_callback_signature(token_id: str, label: str, signature: str, secret: str) -> bool:
    """Constant-time verification of a callback URL HMAC signature."""
    if not signature or not secret:
        return False
    expected = sign_callback(token_id, label, secret)
    return hmac.compare_digest(expected, signature)


def build_callback_url(
    base_url: str,
    token_id: str,
    label: str,
    suffix: str | None = None,
    hmac_secret: str | None = None,
) -> str:
    """Build a unique callback URL for a canary token with optional HMAC signature."""
    base = base_url.rstrip("/")
    slug = sanitize_label(label)
    path = f"/t/{quote(token_id, safe='')}/{quote(slug, safe='')}"
    if suffix:
        clean_suffix = suffix.lstrip("/")
        path = f"{path}/{clean_suffix}"
    url = f"{base}{path}"
    if hmac_secret:
        sig = sign_callback(token_id, label, hmac_secret)
        url = f"{url}?{urlencode({'sig': sig})}"
    return url


class TokenRegistry:
    """Thread-safe JSON-backed registry of active and revoked canary tokens."""

    def __init__(self, path: str | Path | None = None) -> None:
        self._path = Path(path) if path is not None else None
        self._lock = threading.RLock()
        self._tokens: dict[str, CanaryToken] = {}
        if self._path is not None and self._path.exists():
            self.load()

    @property
    def path(self) -> Path | None:
        return self._path

    def create_token(
        self,
        *,
        label: str,
        decoy_type: DecoyType,
        base_url: str = "http://127.0.0.1:8765",
        severity: Severity | None = None,
        suffix: str | None = None,
        hmac_secret: str | None = None,
        aws_access_key_id: str | None = None,
        target_path: str | None = None,
        notes: str = "",
        auto_save: bool = True,
    ) -> CanaryToken:
        """Create and register a new unique canary token."""
        with self._lock:
            token_id = generate_token_id()
            while token_id in self._tokens:
                token_id = generate_token_id()
            sev = severity or DEFAULT_SEVERITY[decoy_type]
            callback_url = build_callback_url(
                base_url=base_url,
                token_id=token_id,
                label=label,
                suffix=suffix,
                hmac_secret=hmac_secret,
            )
            token = CanaryToken(
                token_id=token_id,
                label=label,
                decoy_type=decoy_type,
                severity=sev,
                callback_url=callback_url,
                created_at=utc_now_iso(),
                aws_access_key_id=aws_access_key_id,
                target_path=target_path,
                revoked=False,
                notes=notes,
            )
            self._tokens[token_id] = token
            if auto_save and self._path is not None:
                self.save()
            return token

    def register(self, token: CanaryToken, auto_save: bool = True) -> None:
        """Register an existing CanaryToken instance."""
        with self._lock:
            if token.token_id in self._tokens:
                raise ValueError(f"Duplicate token_id: {token.token_id}")
            self._tokens[token.token_id] = token
            if auto_save and self._path is not None:
                self.save()

    def get(self, token_id: str) -> CanaryToken | None:
        """Look up a token by its ID."""
        with self._lock:
            return self._tokens.get(token_id)

    def find_by_aws_key(self, access_key_id: str) -> CanaryToken | None:
        """Look up a registered token by its synthetic AWS access key ID."""
        if not access_key_id:
            return None
        with self._lock:
            for tok in self._tokens.values():
                if tok.aws_access_key_id and hmac.compare_digest(tok.aws_access_key_id, access_key_id):
                    return tok
            return None

    def list_tokens(self, include_revoked: bool = False) -> list[CanaryToken]:
        """Return registered tokens ordered by creation time."""
        with self._lock:
            items = list(self._tokens.values())
            if not include_revoked:
                items = [t for t in items if not t.revoked]
            return sorted(items, key=lambda t: (t.created_at, t.token_id))

    def revoke(self, token_id: str, auto_save: bool = True) -> bool:
        """Mark a token as revoked. Returns True if found."""
        with self._lock:
            tok = self._tokens.get(token_id)
            if tok is None:
                return False
            tok.revoked = True
            if auto_save and self._path is not None:
                self.save()
            return True

    def stats(self) -> dict[str, Any]:
        """Return counts of active/revoked tokens and breakdown by decoy type."""
        with self._lock:
            by_type: dict[str, int] = {}
            active = 0
            revoked = 0
            for tok in self._tokens.values():
                if tok.revoked:
                    revoked += 1
                else:
                    active += 1
                by_type[tok.decoy_type.value] = by_type.get(tok.decoy_type.value, 0) + 1
            return {
                "total": len(self._tokens),
                "active": active,
                "revoked": revoked,
                "by_type": by_type,
            }

    def save(self, path: str | Path | None = None) -> Path:
        """Persist the token registry atomically to JSON."""
        target = Path(path) if path is not None else self._path
        if target is None:
            raise ValueError("No registry file path configured")
        with self._lock:
            target.parent.mkdir(parents=True, exist_ok=True)
            payload = {
                "version": 1,
                "tokens": [t.to_dict() for t in self.list_tokens(include_revoked=True)],
            }
            tmp = target.with_suffix(target.suffix + ".tmp")
            tmp.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
            tmp.replace(target)
            return target

    def load(self, path: str | Path | None = None) -> None:
        """Load tokens from a JSON registry file."""
        target = Path(path) if path is not None else self._path
        if target is None:
            raise ValueError("No registry file path configured")
        if not target.exists():
            return
        with self._lock:
            data = json.loads(target.read_text(encoding="utf-8"))
            loaded: dict[str, CanaryToken] = {}
            for item in data.get("tokens", []):
                tok = CanaryToken.from_dict(item)
                loaded[tok.token_id] = tok
            self._tokens = loaded
