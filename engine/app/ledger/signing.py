"""Ed25519 signer interface and local/Vault Transit implementations. @req REQ-024"""

from __future__ import annotations

import base64
import hashlib
import json
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


class Signer(Protocol):
    """Signing interface for local and production key providers."""

    @property
    def key_id(self) -> str:
        """Return the stable identifier of the key used for new signatures."""

    @property
    def public_key(self) -> bytes:
        """Return the raw Ed25519 public key."""

    def sign(self, payload: bytes) -> bytes:
        """Sign canonical payload bytes."""

    def public_key_for(self, key_id: str) -> bytes | None:
        """Resolve a historical public key by identifier."""


class LocalDevSigner:
    """NOT FOR PRODUCTION: local Ed25519 key with a public rotation keyring."""

    WARNING = "NOT FOR PRODUCTION"

    def __init__(self, key_path: Path, create: bool = True) -> None:
        self._key_path = key_path
        self._public_path = self._key_path.with_suffix(".pub")
        self._keyring_path = self._key_path.with_suffix(".keyring.json")
        self._key_path.parent.mkdir(parents=True, exist_ok=True)
        if self._key_path.exists():
            saved = json.loads(self._key_path.read_text(encoding="utf-8"))
            if not isinstance(saved, dict) or saved.get("warning") != self.WARNING:
                raise ValueError("local signing key is missing the NOT FOR PRODUCTION marker")
            private_bytes = base64.b64decode(saved["private_key_base64"], validate=True)
            self._private_key = Ed25519PrivateKey.from_private_bytes(private_bytes)
        else:
            if not create:
                raise FileNotFoundError("local signing key does not exist")
            self._private_key = Ed25519PrivateKey.generate()
            private_bytes = self._private_key.private_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PrivateFormat.Raw,
                encryption_algorithm=serialization.NoEncryption(),
            )
            self._write_private_key(private_bytes)
        if self._public_path.exists():
            saved_public = self._read_marked_json(self._public_path)
            if saved_public.get("public_key_base64") != base64.b64encode(self.public_key).decode(
                "ascii"
            ):
                raise ValueError("local public key does not match the signing key")
        else:
            self._write_public_key()
        self._add_public_key_to_keyring(self.public_key)

    @property
    def key_id(self) -> str:
        """Return a stable key id derived from the active raw Ed25519 public key."""
        return "local-ed25519:" + hashlib.sha256(self.public_key).hexdigest()

    @property
    def public_key(self) -> bytes:
        """Return raw public key bytes."""
        return self._private_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

    def sign(self, payload: bytes) -> bytes:
        """Sign canonical payload bytes."""
        return self._private_key.sign(payload)

    def public_key_for(self, key_id: str) -> bytes | None:
        """Resolve active or rotated public keys from the local keyring."""
        if key_id == self.key_id:
            return self.public_key
        if not self._keyring_path.exists():
            return None
        saved = self._read_marked_json(self._keyring_path)
        keys = saved.get("public_keys")
        if not isinstance(keys, dict):
            raise ValueError("local public keyring is malformed")
        encoded = keys.get(key_id)
        if not isinstance(encoded, str):
            return None
        public_key = base64.b64decode(encoded, validate=True)
        if self._key_id_for(public_key) != key_id:
            raise ValueError("local keyring key id does not match its public key")
        return public_key

    def rotate(self) -> str:
        """Rotate the local signing key while retaining prior public keys for verification."""
        self._private_key = Ed25519PrivateKey.generate()
        private_bytes = self._private_key.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
        self._write_private_key(private_bytes)
        self._write_public_key()
        self._add_public_key_to_keyring(self.public_key)
        return self.key_id

    @staticmethod
    def verify(payload: bytes, signature: bytes, public_key: bytes) -> bool:
        """Verify an Ed25519 signature."""
        try:
            Ed25519PublicKey.from_public_bytes(public_key).verify(signature, payload)
        except (InvalidSignature, ValueError):
            return False
        return True

    @staticmethod
    def _key_id_for(public_key: bytes) -> str:
        return "local-ed25519:" + hashlib.sha256(public_key).hexdigest()

    def _write_private_key(self, private_bytes: bytes) -> None:
        self._key_path.write_text(
            json.dumps(
                {
                    "warning": self.WARNING,
                    "private_key_base64": base64.b64encode(private_bytes).decode("ascii"),
                },
                sort_keys=True,
            ),
            encoding="utf-8",
        )
        try:
            self._key_path.chmod(0o600)
        except OSError:
            pass

    def _write_public_key(self) -> None:
        encoded = base64.b64encode(self.public_key).decode("ascii")
        self._public_path.write_text(
            json.dumps(
                {
                    "warning": self.WARNING,
                    "key_id": self.key_id,
                    "public_key_base64": encoded,
                },
                sort_keys=True,
            ),
            encoding="utf-8",
        )
        try:
            self._public_path.chmod(0o644)
        except OSError:
            pass

    def _add_public_key_to_keyring(self, public_key: bytes) -> None:
        keys: dict[str, str] = {}
        if self._keyring_path.exists():
            saved = self._read_marked_json(self._keyring_path)
            current = saved.get("public_keys")
            if not isinstance(current, dict) or any(
                not isinstance(key, str) or not isinstance(value, str)
                for key, value in current.items()
            ):
                raise ValueError("local public keyring is malformed")
            keys = dict(current)
        key_id = self._key_id_for(public_key)
        keys[key_id] = base64.b64encode(public_key).decode("ascii")
        self._keyring_path.write_text(
            json.dumps(
                {"warning": self.WARNING, "public_keys": keys},
                sort_keys=True,
                separators=(",", ":"),
            ),
            encoding="utf-8",
        )

    @classmethod
    def _read_marked_json(cls, path: Path) -> dict[str, Any]:
        saved = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(saved, dict) or saved.get("warning") != cls.WARNING:
            raise ValueError("local signing artifact is missing the NOT FOR PRODUCTION marker")
        return saved


class VaultTransitClient(Protocol):
    """Minimal Vault Transit operations required by the signer."""

    def sign(self, key_name: str, key_version: int, payload: bytes) -> bytes:
        """Sign bytes using one fixed Vault Transit key version."""

    def public_key(self, key_name: str, key_version: int) -> bytes:
        """Return the raw public key for the specified key version."""


class VaultTransitHTTPClient:
    """HTTPS client for Vault Transit Ed25519 sign and key-read endpoints."""

    def __init__(
        self,
        address: str,
        token: str,
        *,
        mount: str = "transit",
        namespace: str | None = None,
        timeout_seconds: float = 10,
    ) -> None:
        if not address.startswith("https://"):
            raise ValueError("Vault Transit requires an HTTPS address")
        if not token.strip() or timeout_seconds <= 0:
            raise ValueError("Vault token and positive timeout are required")
        self._address = address.rstrip("/")
        self._token = token
        self._mount = urllib.parse.quote(mount.strip("/"), safe="/")
        self._namespace = namespace
        self._timeout_seconds = timeout_seconds

    def sign(self, key_name: str, key_version: int, payload: bytes) -> bytes:
        """Sign raw payload bytes and return the decoded Vault signature."""
        response = self._request(
            f"/v1/{self._mount}/sign/{urllib.parse.quote(key_name, safe='')}",
            {
                "input": base64.b64encode(payload).decode("ascii"),
                "key_version": key_version,
            },
        )
        try:
            signature = response["data"]["signature"]
            parts = signature.split(":", maxsplit=2)
            if len(parts) != 3 or parts[0] != "vault" or int(parts[1][1:]) != key_version:
                raise ValueError("Vault returned a signature for an unexpected key version")
            return base64.b64decode(parts[2], validate=True)
        except (KeyError, TypeError, ValueError) as error:
            raise ValueError("Vault Transit returned a malformed signature response") from error

    def public_key(self, key_name: str, key_version: int) -> bytes:
        """Fetch and decode the public key for a specific Transit version."""
        response = self._request(
            f"/v1/{self._mount}/keys/{urllib.parse.quote(key_name, safe='')}", None
        )
        try:
            encoded = response["data"]["keys"][str(key_version)]["public_key"]
            if not isinstance(encoded, str):
                raise TypeError("Vault public key must be text")
            key_object = serialization.load_pem_public_key(encoded.encode("ascii"))
            if not isinstance(key_object, Ed25519PublicKey):
                raise ValueError("Vault Transit key must be Ed25519")
            return key_object.public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            )
        except (KeyError, TypeError, ValueError) as error:
            raise ValueError("Vault Transit returned a malformed public key") from error

    def _request(self, path: str, body: dict[str, Any] | None) -> dict[str, Any]:
        data = None if body is None else json.dumps(body).encode("utf-8")
        headers = {"X-Vault-Token": self._token}
        if self._namespace:
            headers["X-Vault-Namespace"] = self._namespace
        if data is not None:
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(
            self._address + path,
            data=data,
            headers=headers,
            method="GET" if data is None else "POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self._timeout_seconds) as response:
                parsed = json.loads(response.read())
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as error:
            raise RuntimeError("Vault Transit request failed") from error
        if not isinstance(parsed, dict):
            raise ValueError("Vault Transit response must be an object")
        return parsed


class VaultTransitSigner:
    """Vault-backed Ed25519 signer with explicit key-version identifiers."""

    def __init__(self, client: VaultTransitClient, key_name: str, key_version: int) -> None:
        if not key_name or key_version < 1:
            raise ValueError("Vault key name and positive key version are required")
        self._client = client
        self._key_name = key_name
        self._key_version = key_version

    @property
    def key_id(self) -> str:
        """Return a key id stable across signing and verification."""
        return f"vault-transit:{self._key_name}:v{self._key_version}"

    @property
    def public_key(self) -> bytes:
        """Return the active Vault key version's public key."""
        return self._client.public_key(self._key_name, self._key_version)

    def sign(self, payload: bytes) -> bytes:
        """Sign bytes using the configured Vault key version."""
        return self._client.sign(self._key_name, self._key_version, payload)

    def public_key_for(self, key_id: str) -> bytes | None:
        """Resolve any Vault key version for this key name."""
        prefix = f"vault-transit:{self._key_name}:v"
        if not key_id.startswith(prefix):
            return None
        version_text = key_id.removeprefix(prefix)
        if not version_text.isdigit() or int(version_text) < 1:
            return None
        return self._client.public_key(self._key_name, int(version_text))


def load_local_public_key(path: Path) -> bytes:
    """Load a NOT FOR PRODUCTION public key for ledger verification."""
    saved = LocalDevSigner._read_marked_json(path)
    return base64.b64decode(saved["public_key_base64"], validate=True)


def load_local_keyring(path: Path) -> dict[str, bytes]:
    """Load all retained public keys for Tier 0 signature verification."""
    saved = LocalDevSigner._read_marked_json(path)
    keys = saved.get("public_keys")
    if not isinstance(keys, dict):
        raise ValueError("local public keyring is malformed")
    result: dict[str, bytes] = {}
    for key_id, encoded in keys.items():
        if not isinstance(key_id, str) or not isinstance(encoded, str):
            raise ValueError("local public keyring is malformed")
        public_key = base64.b64decode(encoded, validate=True)
        if LocalDevSigner._key_id_for(public_key) != key_id:
            raise ValueError("local keyring key id does not match its public key")
        result[key_id] = public_key
    return result
