"""Tests for external vault checkpoint anchoring (AnchorProvider)."""

from __future__ import annotations

import io
import json
from pathlib import Path

import httpx
import pytest

from marshalix import config as cfg
from marshalix.models import VaultEventType
from marshalix.vault.anchor import (
    FileAnchor,
    S3ObjectLockAnchor,
    WebhookAnchor,
    build_anchor_provider,
)
from marshalix.vault.store import VaultStore

# --- FileAnchor ---


def test_file_anchor_memory_is_noop():
    anchor = FileAnchor.for_vault(":memory:")
    assert anchor.checkpoint_path is None
    assert anchor.load() is None
    cp = {"genesis": "", "count": 1, "last_hash": "abc"}
    anchor.publish(cp)
    assert anchor.verify(cp) is True


def test_file_anchor_persists_and_detects_sidecar_tampering(tmp_path: Path):
    db = tmp_path / "vault.db"
    v = VaultStore(str(db))
    assert isinstance(v._anchor, FileAnchor)
    e1 = v.append(VaultEventType.CASE_OPENED, "c1", {"intent": "test"})
    cp_path = Path(str(db.resolve()) + ".checkpoint")
    assert cp_path.exists()
    data = json.loads(cp_path.read_text())
    assert data == {"genesis": "", "count": 1, "last_hash": e1.entry_hash}
    assert v.verify_chain() is True

    # Tampering with the sidecar file is caught by verify_chain().
    cp_path.write_text(json.dumps({"genesis": "", "count": 1, "last_hash": "forged"}))
    assert v.verify_chain() is False

    # Deleting the sidecar file is also caught.
    cp_path.unlink()
    assert v.verify_chain() is False


# --- WebhookAnchor ---


def test_webhook_anchor_requires_url():
    with pytest.raises(ValueError, match="MARSHALIX_ANCHOR_URL"):
        WebhookAnchor("")


def test_webhook_anchor_publish_and_verify():
    published: list[dict] = []
    verify_response: dict = {"verified": True}

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode())
        if request.url.path == "/hook":
            published.append(body)
            return httpx.Response(200, json={"ok": True})
        if request.url.path == "/hook/verify":
            return httpx.Response(200, json=verify_response)
        return httpx.Response(404)

    client = httpx.Client(transport=httpx.MockTransport(handler))
    anchor = WebhookAnchor("https://anchor.example.test/hook", client=client)

    v = VaultStore(":memory:", anchor=anchor)
    e1 = v.append(VaultEventType.CASE_OPENED, "c1", {"intent": "a"})
    assert len(published) == 1
    assert published[0]["count"] == 1
    assert published[0]["last_hash"] == e1.entry_hash
    assert v.verify_chain() is True

    # Remote rejection fails verification.
    verify_response = {"verified": False}
    assert v.verify_chain() is False


def test_webhook_anchor_verify_handles_http_error():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/hook":
            return httpx.Response(202)
        return httpx.Response(503)

    client = httpx.Client(transport=httpx.MockTransport(handler))
    anchor = WebhookAnchor("https://anchor.example.test/hook", client=client)
    cp = {"genesis": "", "count": 1, "last_hash": "abc"}
    anchor.publish(cp)
    assert anchor.verify(cp) is False


# --- S3ObjectLockAnchor ---


class _FakeS3Client:
    def __init__(self) -> None:
        self.objects: dict[tuple[str, str], dict] = {}

    def put_object(self, **kwargs) -> dict:
        self.objects[(kwargs["Bucket"], kwargs["Key"])] = kwargs
        return {"ETag": '"fake"'}

    def get_object(self, *, Bucket: str, Key: str) -> dict:
        item = self.objects.get((Bucket, Key))
        if item is None:
            raise KeyError("NoSuchKey")
        return {"Body": io.BytesIO(item["Body"])}


def test_s3_anchor_requires_bucket():
    with pytest.raises(ValueError, match="MARSHALIX_ANCHOR_S3_BUCKET"):
        S3ObjectLockAnchor("")


def test_s3_anchor_publish_and_verify():
    fake_s3 = _FakeS3Client()
    anchor = S3ObjectLockAnchor(
        "audit-worm-bucket",
        prefix="bank-a/checkpoints",
        retention_days=90,
        retention_mode="COMPLIANCE",
        client=fake_s3,
    )
    v = VaultStore(":memory:", anchor=anchor)
    e1 = v.append(VaultEventType.DECISION, "c1", {"verdict": "ALLOW"})
    assert len(fake_s3.objects) == 1
    (_bucket, key), req = next(iter(fake_s3.objects.items()))
    assert key.startswith("bank-a/checkpoints/000000000001-")
    assert req["ObjectLockMode"] == "COMPLIANCE"
    assert "ObjectLockRetainUntilDate" in req
    assert v.verify_chain() is True

    # Tampered S3 object fails verify().
    req["Body"] = json.dumps({"genesis": "", "count": 1, "last_hash": "bad"}).encode()
    assert anchor.verify({"genesis": "", "count": 1, "last_hash": e1.entry_hash}) is False


# --- Config wiring ---


def test_build_anchor_provider_from_config(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    monkeypatch.setattr(cfg, "_settings", None)
    monkeypatch.delenv("MARSHALIX_ANCHOR_PROVIDER", raising=False)
    monkeypatch.delenv("MARSHALIX_ANCHOR_URL", raising=False)
    monkeypatch.delenv("MARSHALIX_ANCHOR_S3_BUCKET", raising=False)

    # Default -> FileAnchor
    default_anchor = build_anchor_provider(str(tmp_path / "v.db"))
    assert isinstance(default_anchor, FileAnchor)

    # MARSHALIX_ANCHOR_URL -> WebhookAnchor
    monkeypatch.setenv("MARSHALIX_ANCHOR_URL", "https://anchor.internal/ingest")
    monkeypatch.setattr(cfg, "_settings", None)
    wh_anchor = build_anchor_provider(":memory:")
    assert isinstance(wh_anchor, WebhookAnchor)
    assert wh_anchor.url == "https://anchor.internal/ingest"

    # MARSHALIX_ANCHOR_PROVIDER=s3 -> S3ObjectLockAnchor
    monkeypatch.setenv("MARSHALIX_ANCHOR_PROVIDER", "s3")
    monkeypatch.setenv("MARSHALIX_ANCHOR_S3_BUCKET", "my-worm-bucket")
    monkeypatch.setattr(cfg, "_settings", None)
    s3_anchor = build_anchor_provider(":memory:")
    assert isinstance(s3_anchor, S3ObjectLockAnchor)
    assert s3_anchor.bucket == "my-worm-bucket"

    # Unknown provider -> ValueError
    monkeypatch.setenv("MARSHALIX_ANCHOR_PROVIDER", "unknown")
    monkeypatch.setattr(cfg, "_settings", None)
    with pytest.raises(ValueError, match="Unknown anchor provider"):
        build_anchor_provider(":memory:")

    monkeypatch.setattr(cfg, "_settings", None)
