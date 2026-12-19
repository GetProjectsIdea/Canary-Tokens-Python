"""Tests for all decoy artifact generators."""

from __future__ import annotations

import csv
import io
from pathlib import Path

import pytest

from canary_tokens.generators import (
    generate_aws_credentials_decoy,
    generate_callback_url_decoy,
    generate_csv_decoy,
    generate_decoy_bundle,
    generate_env_decoy,
    generate_html_decoy,
    generate_markdown_decoy,
)
from canary_tokens.models import DecoyType, Severity
from canary_tokens.tokens import TokenRegistry


def test_generate_aws_credentials_decoy(tmp_path: Path) -> None:
    reg = TokenRegistry(tmp_path / "reg.json")
    art = generate_aws_credentials_decoy(
        reg,
        out_dir=tmp_path / "decoys",
        base_url="http://127.0.0.1:9000",
        key_prefix="DECOY",
        profile_name="backup-ro",
        hmac_secret="s3cr3t",
    )
    assert art.token.decoy_type == DecoyType.AWS_KEY
    assert art.token.severity == Severity.CRITICAL
    assert art.token.aws_access_key_id is not None
    assert art.token.aws_access_key_id.startswith("DECOY")
    assert len(art.token.aws_access_key_id) == 20
    assert "[backup-ro]" in art.content
    assert "/mock/aws/sts" in art.content
    assert "?sig=" in art.token.callback_url
    assert art.file_path is not None and Path(art.file_path).exists()
    assert reg.find_by_aws_key(art.token.aws_access_key_id) == art.token


def test_generate_env_decoy(tmp_path: Path) -> None:
    reg = TokenRegistry(tmp_path / "reg.json")
    art = generate_env_decoy(reg, out_dir=tmp_path / "decoys", hmac_secret="sec")
    assert art.token.decoy_type == DecoyType.ENV_FILE
    assert art.token.severity == Severity.HIGH
    assert "INTERNAL_API_KEY=sk-decoy-" in art.content
    assert "DATABASE_URL=postgresql://" in art.content
    assert f"INTERNAL_HEALTH_CALLBACK={art.token.callback_url}" in art.content
    assert art.token.aws_access_key_id in art.content  # type: ignore[operator]
    assert art.file_path is not None and Path(art.file_path).read_text(encoding="utf-8") == art.content


def test_generate_markdown_decoy(tmp_path: Path) -> None:
    reg = TokenRegistry(tmp_path / "reg.json")
    art = generate_markdown_decoy(reg, out_dir=tmp_path / "decoys")
    assert art.token.decoy_type == DecoyType.DOCUMENT_MD
    assert art.token.token_id in art.content
    assert f"![vault-status]({art.token.callback_url})" in art.content
    assert art.file_path is not None and art.file_path.endswith(".md")


def test_generate_html_decoy(tmp_path: Path) -> None:
    reg = TokenRegistry(tmp_path / "reg.json")
    art = generate_html_decoy(reg, out_dir=tmp_path / "decoys")
    assert art.token.decoy_type == DecoyType.DOCUMENT_HTML
    assert "<img src=" in art.content
    assert "pixel.gif" in art.token.callback_url
    assert art.token.token_id in art.content
    assert art.file_path is not None and art.file_path.endswith(".html")


def test_generate_csv_decoy(tmp_path: Path) -> None:
    reg = TokenRegistry(tmp_path / "reg.json")
    art = generate_csv_decoy(reg, out_dir=tmp_path / "decoys")
    assert art.token.decoy_type == DecoyType.DOCUMENT_CSV
    rows = list(csv.DictReader(io.StringIO(art.content)))
    assert len(rows) == 1
    assert rows[0]["canary_ref"] == art.token.token_id
    assert rows[0]["verify_url"] == art.token.callback_url
    assert rows[0]["access_key_id"] == art.token.aws_access_key_id


def test_generate_callback_url_decoy_memory_and_disk(tmp_path: Path) -> None:
    reg = TokenRegistry()
    art_mem = generate_callback_url_decoy(reg, label="alert-beacon", out_dir=None)
    assert art_mem.file_path is None
    assert art_mem.content.strip() == art_mem.token.callback_url

    art_disk = generate_callback_url_decoy(reg, label="alert-beacon-2", out_dir=tmp_path)
    assert art_disk.file_path is not None and Path(art_disk.file_path).exists()


def test_generate_decoy_bundle_creates_all_six_types(tmp_path: Path) -> None:
    reg = TokenRegistry(tmp_path / "reg.json")
    arts = generate_decoy_bundle(
        reg,
        base_url="http://127.0.0.1:8888",
        out_dir=tmp_path / "bundle",
        hmac_secret="bundle-sec",
    )
    assert len(arts) == 6
    types = {a.token.decoy_type for a in arts}
    assert types == set(DecoyType)
    token_ids = {a.token.token_id for a in arts}
    assert len(token_ids) == 6
    for a in arts:
        assert a.file_path is not None
        assert Path(a.file_path).exists()
        assert "?sig=" in a.token.callback_url
        assert "http://127.0.0.1:8888/t/" in a.token.callback_url


@pytest.mark.parametrize(
    ("fn", "expected_type"),
    [
        (generate_aws_credentials_decoy, DecoyType.AWS_KEY),
        (generate_env_decoy, DecoyType.ENV_FILE),
        (generate_markdown_decoy, DecoyType.DOCUMENT_MD),
        (generate_html_decoy, DecoyType.DOCUMENT_HTML),
        (generate_csv_decoy, DecoyType.DOCUMENT_CSV),
        (generate_callback_url_decoy, DecoyType.CALLBACK_URL),
    ],
)
def test_each_generator_supports_in_memory_without_out_dir(fn, expected_type: DecoyType) -> None:
    reg = TokenRegistry()
    art = fn(reg, out_dir=None)
    assert art.file_path is None
    assert art.token.decoy_type == expected_type
    assert art.to_dict()["token"]["token_id"] == art.token.token_id
