"""MACAW v0.1 cryptographic identity, JCS canonicalization, and signing helpers."""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

PROTOCOL_NAME = "macaw"
PROTOCOL_VERSION = "0.1"

DOMAIN_ENVELOPE = "macaw:envelope:v0.1"
DOMAIN_DELEGATION = "macaw:delegation:v0.1"
DOMAIN_CAPABILITY = "macaw:capability:v0.1"
DOMAIN_AGENT_CARD = "macaw:agent-card:v0.1"
DOMAIN_HANDSHAKE_NONCE = "macaw:handshake-nonce:v0.1"


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(value: str) -> bytes:
    pad = "=" * ((4 - len(value) % 4) % 4)
    return base64.urlsafe_b64decode(value + pad)


def sha256_prefixed(data: bytes) -> str:
    return f"sha256:{hashlib.sha256(data).hexdigest()}"


def jcs_canonicalize(obj: Any) -> bytes:
    """Serialize JSON object using RFC 8785-compatible rules."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def utc_now_rfc3339(offset_seconds: float = 0.0) -> str:
    dt = datetime.now(timezone.utc) + timedelta(seconds=offset_seconds)
    return dt.replace(microsecond=0).isoformat().replace("+00:00", "Z")


def random_id(prefix: str, nbytes: int = 12) -> str:
    return f"{prefix}_{b64url_encode(secrets.token_bytes(nbytes))}"


def random_nonce() -> str:
    return b64url_encode(secrets.token_bytes(32))


@dataclass(frozen=True)
class KeyPair:
    """Ed25519 keypair with MACAW sha256: key_id thumbprint."""

    private_key: Ed25519PrivateKey
    public_bytes: bytes
    public_key_b64url: str
    key_id: str

    @classmethod
    def generate(cls) -> "KeyPair":
        priv = Ed25519PrivateKey.generate()
        return cls._from_private(priv)

    @classmethod
    def from_seed(cls, seed: bytes) -> "KeyPair":
        if len(seed) != 32:
            raise ValueError(f"Expected 32-byte Ed25519 seed, got {len(seed)}")
        return cls._from_private(Ed25519PrivateKey.from_private_bytes(seed))

    @classmethod
    def from_test_owner(cls, owner_id: str = "owner.local/alice") -> "KeyPair":
        """Derive the deterministic TEST-ONLY owner key trusted by `macawd --trust-test-owner`."""
        seed = hashlib.sha256(f"macaw:test-only-seed:v0.1:{owner_id}".encode("utf-8")).digest()
        return cls.from_seed(seed)

    @classmethod
    def _from_private(cls, priv: Ed25519PrivateKey) -> "KeyPair":
        pub_raw = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        return cls(
            private_key=priv,
            public_bytes=pub_raw,
            public_key_b64url=b64url_encode(pub_raw),
            key_id=sha256_prefixed(pub_raw),
        )

    def sign_bytes(self, domain: str, payload: bytes) -> dict[str, str]:
        sig = self.private_key.sign(f"{domain}\n".encode("utf-8") + payload)
        return {
            "alg": "ed25519",
            "key_id": self.key_id,
            "value": b64url_encode(sig),
        }

    def sign_object(self, domain: str, obj: dict[str, Any]) -> dict[str, Any]:
        unsigned = {k: v for k, v in obj.items() if k != "signature"}
        signed = dict(unsigned)
        signed["signature"] = self.sign_bytes(domain, jcs_canonicalize(unsigned))
        return signed


def verify_object_signature(
    domain: str,
    obj: dict[str, Any],
    public_key_b64url: str,
    expected_key_id: str | None = None,
) -> bool:
    sig_obj = obj.get("signature")
    if not isinstance(sig_obj, dict) or sig_obj.get("alg") != "ed25519":
        return False
    pub_raw = b64url_decode(public_key_b64url)
    actual_kid = sha256_prefixed(pub_raw)
    if expected_key_id is not None and actual_kid != expected_key_id:
        return False
    if sig_obj.get("key_id") != actual_kid:
        return False
    pub = Ed25519PublicKey.from_public_bytes(pub_raw)
    unsigned = {k: v for k, v in obj.items() if k != "signature"}
    signing_input = f"{domain}\n".encode("utf-8") + jcs_canonicalize(unsigned)
    try:
        pub.verify(b64url_decode(sig_obj["value"]), signing_input)
        return True
    except InvalidSignature:
        return False


def verify_nonce_signature(nonce: str, sig_obj: dict[str, str], public_key_b64url: str) -> bool:
    if not isinstance(sig_obj, dict) or sig_obj.get("alg") != "ed25519":
        return False
    pub_raw = b64url_decode(public_key_b64url)
    if sig_obj.get("key_id") != sha256_prefixed(pub_raw):
        return False
    pub = Ed25519PublicKey.from_public_bytes(pub_raw)
    try:
        pub.verify(
            b64url_decode(sig_obj["value"]),
            f"{DOMAIN_HANDSHAKE_NONCE}\n{nonce}".encode("utf-8"),
        )
        return True
    except InvalidSignature:
        return False


def issue_delegation_cert(
    *,
    owner_id: str,
    owner_key: KeyPair,
    agent_id: str,
    instance_id: str,
    instance_key: KeyPair,
    allowed_scopes: list[str] | None = None,
    ttl_seconds: int = 86400 * 30,
) -> dict[str, Any]:
    cert = {
        "cert_type": "macaw.delegation",
        "version": PROTOCOL_VERSION,
        "cert_id": random_id("cert", 8),
        "owner_id": owner_id,
        "owner_key_id": owner_key.key_id,
        "agent_id": agent_id,
        "instance_id": instance_id,
        "instance_public_key": instance_key.public_key_b64url,
        "instance_key_id": instance_key.key_id,
        "issued_at": utc_now_rfc3339(-60),
        "expires_at": utc_now_rfc3339(ttl_seconds),
        "allowed_scopes": allowed_scopes or ["*"],
        "supersedes_key_id": None,
    }
    return owner_key.sign_object(DOMAIN_DELEGATION, cert)
