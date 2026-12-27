"""External checkpoint anchoring for the evidence vault.

The vault hash chain alone cannot detect tail-truncation (removing the newest
rows leaves rows 1..N internally consistent). An :class:`AnchorProvider`
publishes each new checkpoint (``genesis``, ``count``, ``last_hash``) outside
the SQLite table and verifies the local chain against that external anchor.

Built-in providers:
- :class:`FileAnchor` — atomic local sidecar file (``<vault>.checkpoint``),
  the default when no external anchor is configured.
- :class:`WebhookAnchor` — HTTP ``POST`` of the checkpoint JSON to
  ``MARSHALIX_ANCHOR_URL`` (and verification against ``<url>/verify``).
- :class:`S3ObjectLockAnchor` — immutable per-checkpoint object in an S3 bucket
  with Object Lock retention (``COMPLIANCE`` / ``GOVERNANCE``).
"""

from __future__ import annotations

import json
from abc import ABC, abstractmethod
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any

import httpx

if TYPE_CHECKING:
    from marshalix.config import Settings


class AnchorProvider(ABC):
    """Interface for publishing and verifying external vault checkpoints."""

    @abstractmethod
    def publish(self, checkpoint: dict[str, Any]) -> None:
        """Persist or transmit ``checkpoint`` to the external anchor."""

    @abstractmethod
    def verify(self, checkpoint: dict[str, Any]) -> bool:
        """Return True iff the external anchor agrees with ``checkpoint``."""

    def load(self) -> dict[str, Any] | None:
        """Optionally load the latest anchored checkpoint on startup."""
        return None


class FileAnchor(AnchorProvider):
    """Local sidecar checkpoint file (``<vault_path>.checkpoint``).

    When ``checkpoint_path`` is ``None`` (used for ``:memory:`` vaults),
    ``publish`` and ``load`` are no-ops and ``verify`` returns ``True``.
    """

    def __init__(self, checkpoint_path: str | Path | None) -> None:
        self.checkpoint_path: Path | None = (
            Path(checkpoint_path) if checkpoint_path is not None else None
        )

    @classmethod
    def for_vault(cls, vault_path: str) -> FileAnchor:
        if vault_path == ":memory:":
            return cls(None)
        resolved = Path(vault_path).expanduser().resolve()
        return cls(str(resolved) + ".checkpoint")

    def load(self) -> dict[str, Any] | None:
        if self.checkpoint_path is None or not self.checkpoint_path.exists():
            return None
        try:
            with open(self.checkpoint_path) as f:
                data = json.load(f)
            return data if isinstance(data, dict) else None
        except (OSError, ValueError):
            return None

    def publish(self, checkpoint: dict[str, Any]) -> None:
        if self.checkpoint_path is None:
            return
        self.checkpoint_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = Path(str(self.checkpoint_path) + ".tmp")
        with open(tmp, "w") as f:
            json.dump(checkpoint, f)
        tmp.replace(self.checkpoint_path)

    def verify(self, checkpoint: dict[str, Any]) -> bool:
        if self.checkpoint_path is None:
            return True
        if checkpoint.get("count", 0) == 0 and not self.checkpoint_path.exists():
            return True
        stored = self.load()
        if stored is None:
            return False
        return (
            stored.get("count") == checkpoint.get("count")
            and stored.get("last_hash") == checkpoint.get("last_hash")
            and stored.get("genesis", "") == checkpoint.get("genesis", "")
        )


class WebhookAnchor(AnchorProvider):
    """Publishes checkpoints via HTTP POST to an external webhook URL.

    ``publish`` sends ``POST <url>`` with the checkpoint JSON.
    ``verify`` sends ``POST <verify_url>`` (defaulting to ``<url>/verify``)
    with the checkpoint JSON and expects HTTP 2xx with either
    ``{"verified": true}`` or a matching checkpoint payload.
    """

    def __init__(
        self,
        url: str,
        *,
        verify_url: str | None = None,
        timeout: float = 5.0,
        headers: dict[str, str] | None = None,
        client: httpx.Client | None = None,
    ) -> None:
        clean = url.strip().rstrip("/")
        if not clean:
            raise ValueError("WebhookAnchor requires a non-empty URL (MARSHALIX_ANCHOR_URL)")
        self.url = clean
        self.verify_url = (
            verify_url.strip().rstrip("/") if verify_url else f"{self.url}/verify"
        )
        self.timeout = timeout
        self.headers = dict(headers or {})
        self._client = client

    def _get_client(self) -> tuple[httpx.Client, bool]:
        if self._client is not None:
            return self._client, False
        return httpx.Client(timeout=self.timeout, headers=self.headers), True

    def publish(self, checkpoint: dict[str, Any]) -> None:
        client, owns = self._get_client()
        try:
            resp = client.post(self.url, json=checkpoint, headers=self.headers or None)
            resp.raise_for_status()
        finally:
            if owns:
                client.close()

    def verify(self, checkpoint: dict[str, Any]) -> bool:
        if checkpoint.get("count", 0) == 0:
            return True
        client, owns = self._get_client()
        try:
            resp = client.post(
                self.verify_url, json=checkpoint, headers=self.headers or None
            )
            if resp.status_code >= 400:
                return False
            data = resp.json()
            if isinstance(data, dict):
                if "verified" in data:
                    return bool(data["verified"])
                return (
                    data.get("count") == checkpoint.get("count")
                    and data.get("last_hash") == checkpoint.get("last_hash")
                    and data.get("genesis", "") == checkpoint.get("genesis", "")
                )
            return False
        except (httpx.HTTPError, ValueError):
            return False
        finally:
            if owns:
                client.close()


class S3ObjectLockAnchor(AnchorProvider):
    """WORM checkpoint anchor backed by S3 Object Lock (stub/ready adapter).

    Each checkpoint is written as an immutable JSON object keyed by sequence
    count and hash prefix so ``COMPLIANCE``/``GOVERNANCE`` retention never
    conflicts with overwrites.
    """

    def __init__(
        self,
        bucket: str,
        prefix: str = "marshalix/checkpoints/",
        *,
        retention_days: int = 365,
        retention_mode: str = "COMPLIANCE",
        client: Any = None,
    ) -> None:
        if not bucket.strip():
            raise ValueError(
                "S3ObjectLockAnchor requires a non-empty bucket (MARSHALIX_ANCHOR_S3_BUCKET)"
            )
        self.bucket = bucket.strip()
        self.prefix = prefix.lstrip("/")
        if self.prefix and not self.prefix.endswith("/"):
            self.prefix += "/"
        self.retention_days = retention_days
        self.retention_mode = retention_mode
        self._client = client

    def _s3(self) -> Any:
        if self._client is None:
            import boto3

            self._client = boto3.client("s3")
        return self._client

    def _object_key(self, checkpoint: dict[str, Any]) -> str:
        count = int(checkpoint.get("count", 0))
        last_hash = str(checkpoint.get("last_hash", ""))[:12] or "empty"
        return f"{self.prefix}{count:012d}-{last_hash}.json"

    def publish(self, checkpoint: dict[str, Any]) -> None:
        retain_until = datetime.now(UTC) + timedelta(days=self.retention_days)
        body = json.dumps(checkpoint, sort_keys=True, ensure_ascii=True).encode()
        self._s3().put_object(
            Bucket=self.bucket,
            Key=self._object_key(checkpoint),
            Body=body,
            ContentType="application/json",
            ObjectLockMode=self.retention_mode,
            ObjectLockRetainUntilDate=retain_until,
        )

    def verify(self, checkpoint: dict[str, Any]) -> bool:
        if checkpoint.get("count", 0) == 0:
            return True
        from botocore.exceptions import BotoCoreError, ClientError

        try:
            resp = self._s3().get_object(
                Bucket=self.bucket,
                Key=self._object_key(checkpoint),
            )
            raw = resp["Body"].read()
            stored = json.loads(raw.decode() if isinstance(raw, (bytes, bytearray)) else raw)
        except (BotoCoreError, ClientError, KeyError, ValueError, OSError):
            return False
        if not isinstance(stored, dict):
            return False
        return (
            stored.get("count") == checkpoint.get("count")
            and stored.get("last_hash") == checkpoint.get("last_hash")
            and stored.get("genesis", "") == checkpoint.get("genesis", "")
        )


def build_anchor_provider(
    vault_path: str,
    settings: Settings | None = None,
) -> AnchorProvider:
    """Construct the configured :class:`AnchorProvider` (default: :class:`FileAnchor`)."""
    if settings is None:
        from marshalix.config import get_settings

        settings = get_settings()

    provider = (settings.anchor_provider or "").strip().lower()
    if not provider:
        provider = "webhook" if settings.anchor_url else "file"

    if provider == "file":
        return FileAnchor.for_vault(vault_path)
    if provider == "webhook":
        return WebhookAnchor(settings.anchor_url)
    if provider == "s3":
        return S3ObjectLockAnchor(
            settings.anchor_s3_bucket,
            prefix=settings.anchor_s3_prefix,
        )
    raise ValueError(f"Unknown anchor provider: {provider!r}")
