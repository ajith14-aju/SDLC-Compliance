"""Tier 0 JSONL and S3-compatible Object Lock ledger storage. @req REQ-024"""

from __future__ import annotations

import json
import os
from collections.abc import Iterator, Mapping
from contextlib import AbstractContextManager, contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol

from botocore.exceptions import ClientError  # type: ignore[import-untyped]

from app.json_types import JsonObject
from app.ledger.locking import exclusive_file_lock

if TYPE_CHECKING:
    from app.ledger.anchoring import AnchorProvider
    from app.ledger.hashchain import HashChainLedger
    from app.ledger.signing import Signer


class LedgerStorage(Protocol):
    """Append-only byte storage consumed by the hash-chain implementation."""

    def exclusive(self) -> AbstractContextManager[None]:
        """Serialize writers where the backend supports a local lock."""

    def read_entries(self) -> tuple[bytes, ...]:
        """Read all committed records in sequence order."""

    def append_entry(self, sequence: int, entry: bytes) -> bool:
        """Atomically append if the sequence key does not already exist."""

    def seal(self) -> None:
        """Seal the active segment when supported."""


class LocalJsonlStorage:
    """NOT FOR PRODUCTION: append-only JSONL with locally sealed segments."""

    WARNING = "NOT FOR PRODUCTION"

    def __init__(self, path: Path) -> None:
        self.path = path
        self._segments = path.with_suffix(path.suffix + ".segments")
        self.path.parent.mkdir(parents=True, exist_ok=True)

    @contextmanager
    def exclusive(self) -> Iterator[None]:
        """Lock this ledger across threads and processes."""
        with exclusive_file_lock(self.path):
            yield

    def read_entries(self) -> tuple[bytes, ...]:
        """Read sealed segments followed by the active JSONL file."""
        records: list[bytes] = []
        if self._segments.exists():
            for segment in sorted(self._segments.glob("*.jsonl")):
                records.extend(segment.read_bytes().splitlines(keepends=True))
        if self.path.exists():
            records.extend(self.path.read_bytes().splitlines(keepends=True))
        return tuple(records)

    def append_entry(self, sequence: int, entry: bytes) -> bool:
        """Durably append one canonical entry line."""
        del sequence
        with self.path.open("ab") as ledger_file:
            ledger_file.write(entry + b"\n")
            ledger_file.flush()
            os.fsync(ledger_file.fileno())
        return True

    def seal(self) -> None:
        """Move the active file into a locally read-only segment."""
        if not self.path.exists() or self.path.stat().st_size == 0:
            return
        content = self.path.read_bytes()
        lines = content.splitlines(keepends=True)
        if not lines or any(not line.endswith(b"\n") for line in lines):
            raise ValueError("cannot seal an incomplete JSONL segment")
        first_record = json.loads(lines[0])
        last_record = json.loads(lines[-1])
        first = (
            first_record["seq"] if "seq" in first_record else first_record["payload"]["sequence"]
        )
        last = last_record["seq"] if "seq" in last_record else last_record["payload"]["sequence"]
        if not isinstance(first, int) or not isinstance(last, int) or first > last:
            raise ValueError("cannot seal a malformed ledger segment")
        self._segments.mkdir(parents=True, exist_ok=True)
        target = self._segments / f"{first:020}-{last:020}.jsonl"
        descriptor = os.open(target, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(descriptor, "wb") as segment_file:
            segment_file.write(content)
            segment_file.flush()
            os.fsync(segment_file.fileno())
        try:
            target.chmod(0o400)
        except OSError:
            pass
        with self.path.open("wb") as ledger_file:
            ledger_file.flush()
            os.fsync(ledger_file.fileno())


class ObjectLockClient(Protocol):
    """Operations required from a MinIO/S3-compatible client."""

    def put_if_absent(
        self,
        bucket: str,
        key: str,
        body: bytes,
        *,
        retain_until: datetime,
        mode: str,
    ) -> bool:
        """Create an object once with server-enforced Object Lock retention."""

    def list_keys(self, bucket: str, prefix: str) -> tuple[str, ...]:
        """List object keys under a prefix."""

    def get_bytes(self, bucket: str, key: str) -> bytes:
        """Read an immutable object."""


class Boto3ObjectLockClient:
    """Boto3 adapter for MinIO S3 API or AWS S3 Object Lock."""

    def __init__(self, client: Any) -> None:
        self._client = client

    def put_if_absent(
        self,
        bucket: str,
        key: str,
        body: bytes,
        *,
        retain_until: datetime,
        mode: str,
    ) -> bool:
        """Use conditional create plus service-enforced retention."""
        try:
            self._client.put_object(
                Bucket=bucket,
                Key=key,
                Body=body,
                IfNoneMatch="*",
                ObjectLockMode=mode,
                ObjectLockRetainUntilDate=retain_until.astimezone(UTC),
            )
        except ClientError as error:
            status = error.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
            if status in {409, 412}:
                return False
            raise
        return True

    def list_keys(self, bucket: str, prefix: str) -> tuple[str, ...]:
        """List all entry keys, following S3 continuation tokens."""
        keys: list[str] = []
        token: str | None = None
        while True:
            arguments: dict[str, Any] = {"Bucket": bucket, "Prefix": prefix}
            if token is not None:
                arguments["ContinuationToken"] = token
            result = self._client.list_objects_v2(**arguments)
            contents = result.get("Contents", [])
            if not isinstance(contents, list):
                raise ValueError("object store returned malformed object listing")
            for item in contents:
                if not isinstance(item, dict) or not isinstance(item.get("Key"), str):
                    raise ValueError("object store returned a malformed key")
                keys.append(item["Key"])
            if not result.get("IsTruncated"):
                return tuple(sorted(keys))
            token = result.get("NextContinuationToken")
            if not isinstance(token, str):
                raise ValueError("truncated object listing omitted its continuation token")

    def get_bytes(self, bucket: str, key: str) -> bytes:
        """Read an S3-compatible object body."""
        response = self._client.get_object(Bucket=bucket, Key=key)
        body = response["Body"]
        try:
            contents = body.read()
            if not isinstance(contents, bytes):
                raise ValueError("object store returned a non-byte body")
            return contents
        finally:
            body.close()


class ObjectLockLedgerStorage:
    """One immutable object per event, protected by conditional sequence creation."""

    def __init__(
        self,
        client: ObjectLockClient,
        bucket: str,
        prefix: str,
        *,
        retention_days: int,
        object_lock_mode: str,
    ) -> None:
        if not bucket or retention_days < 1:
            raise ValueError("bucket and positive Object Lock retention are required")
        if object_lock_mode not in {"COMPLIANCE", "GOVERNANCE"}:
            raise ValueError("unsupported Object Lock mode")
        self._client = client
        self._bucket = bucket
        self._prefix = prefix.strip("/")
        self._retention_days = retention_days
        self._mode = object_lock_mode

    @contextmanager
    def exclusive(self) -> Iterator[None]:
        """Object storage uses conditional writes instead of a client-side lock."""
        yield

    def read_entries(self) -> tuple[bytes, ...]:
        """Read immutable event objects in numeric sequence order."""
        prefix = f"{self._prefix}/entries/" if self._prefix else "entries/"
        keys = self._client.list_keys(self._bucket, prefix)
        records: list[tuple[int, bytes]] = []
        for key in keys:
            name = key.removeprefix(prefix)
            if not name.endswith(".jsonl") or not name[:-6].isdigit():
                raise ValueError(f"unexpected ledger object key {key!r}")
            sequence = int(name[:-6])
            records.append((sequence, self._client.get_bytes(self._bucket, key)))
        records.sort(key=lambda item: item[0])
        return tuple(body for _, body in records)

    def append_entry(self, sequence: int, entry: bytes) -> bool:
        """Conditionally create the next event object under Object Lock."""
        prefix = f"{self._prefix}/entries" if self._prefix else "entries"
        key = f"{prefix}/{sequence:020}.jsonl"
        retention = datetime.now(UTC) + timedelta(days=self._retention_days)
        return self._client.put_if_absent(
            self._bucket,
            key,
            entry + b"\n",
            retain_until=retention,
            mode=self._mode,
        )

    def seal(self) -> None:
        """Every event object is already sealed by the configured Object Lock."""


class MinIOLedgerStorage(ObjectLockLedgerStorage):
    """Tier 1 MinIO storage configured with compliance-mode Object Lock."""

    def __init__(
        self, client: ObjectLockClient, bucket: str, prefix: str, *, retention_days: int
    ) -> None:
        super().__init__(
            client,
            bucket,
            prefix,
            retention_days=retention_days,
            object_lock_mode="COMPLIANCE",
        )


class S3ComplianceLedgerStorage(ObjectLockLedgerStorage):
    """Tier 2 S3 storage configured with compliance-mode Object Lock."""

    def __init__(
        self, client: ObjectLockClient, bucket: str, prefix: str, *, retention_days: int
    ) -> None:
        super().__init__(
            client,
            bucket,
            prefix,
            retention_days=retention_days,
            object_lock_mode="COMPLIANCE",
        )


class MinIOLedgerSink:
    """Tier 1 MinIO-backed signed ledger sink."""

    def __init__(
        self,
        client: ObjectLockClient,
        bucket: str,
        prefix: str,
        signer: Signer,
        *,
        retention_days: int,
        anchor_provider: AnchorProvider | None = None,
    ) -> None:
        from app.ledger.hashchain import HashChainLedger

        self._ledger: HashChainLedger = HashChainLedger(
            MinIOLedgerStorage(client, bucket, prefix, retention_days=retention_days),
            signer,
            anchor_provider=anchor_provider,
        )

    def append(
        self,
        event_type: str,
        data: JsonObject,
        timestamp: str,
        *,
        actor: str = "system",
        reasoning: str = "",
    ) -> str:
        """Append one signed ledger event."""
        return self._ledger.append(event_type, data, timestamp, actor=actor, reasoning=reasoning)

    def verify(
        self,
        trusted_public_key: bytes | Mapping[str, bytes] | None = None,
        *,
        from_seq: int = 1,
        to_seq: int | None = None,
    ) -> int:
        """Verify the complete object-backed chain."""
        return self._ledger.verify(trusted_public_key, from_seq=from_seq, to_seq=to_seq)

    def seal(self) -> None:
        """Object Lock seals entries at append time."""
        self._ledger.seal()


class S3ComplianceLedgerSink:
    """Tier 2 AWS S3 sink; compliance mode prevents retention bypass."""

    def __init__(
        self,
        client: ObjectLockClient,
        bucket: str,
        prefix: str,
        signer: Signer,
        *,
        retention_days: int,
        anchor_provider: AnchorProvider | None = None,
    ) -> None:
        from app.ledger.hashchain import HashChainLedger

        self._ledger: HashChainLedger = HashChainLedger(
            S3ComplianceLedgerStorage(client, bucket, prefix, retention_days=retention_days),
            signer,
            anchor_provider=anchor_provider,
        )

    def append(
        self,
        event_type: str,
        data: JsonObject,
        timestamp: str,
        *,
        actor: str = "system",
        reasoning: str = "",
    ) -> str:
        """Append one signed ledger event."""
        return self._ledger.append(event_type, data, timestamp, actor=actor, reasoning=reasoning)

    def verify(
        self,
        trusted_public_key: bytes | Mapping[str, bytes] | None = None,
        *,
        from_seq: int = 1,
        to_seq: int | None = None,
    ) -> int:
        """Verify the complete object-backed chain."""
        return self._ledger.verify(trusted_public_key, from_seq=from_seq, to_seq=to_seq)

    def seal(self) -> None:
        """Object Lock seals entries at append time."""
        self._ledger.seal()
