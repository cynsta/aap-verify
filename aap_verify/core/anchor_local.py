"""Local HMAC anchor proof helpers."""

from __future__ import annotations

import base64
import hmac
import json
import os
from datetime import datetime, timezone

from aap_verify.core.hashing import get_hash_constructor

_INSECURE_LOCAL_KEY = b"aap-core-local-anchor-v1"


class AnchorError(RuntimeError):
    pass


def local_anchor_provider(algorithm: str) -> str:
    _ensure_supported_algorithm(algorithm)
    return f"local-hmac-{algorithm}"


def local_anchor_version(algorithm: str) -> str:
    _ensure_supported_algorithm(algorithm)
    return f"local-hmac-{algorithm}-v1"


def load_anchor_key() -> tuple[bytes, str]:
    kid = os.environ.get("AAP_ANCHOR_KID", "")
    key_b64 = os.environ.get("AAP_ANCHOR_KEY")
    if key_b64:
        try:
            return base64.b64decode(key_b64), kid or "env"
        except Exception as exc:  # pragma: no cover - defensive
            raise AnchorError(f"Invalid AAP_ANCHOR_KEY: {exc}") from exc
    if os.environ.get("AAP_ALLOW_INSECURE_LOCAL") == "1":
        return _INSECURE_LOCAL_KEY, kid or "insecure_local"
    raise AnchorError(
        "No anchor key configured. Set AAP_ANCHOR_KEY (base64) or "
        "AAP_ALLOW_INSECURE_LOCAL=1 for local/dev."
    )


def create_local_proof(
    digest_hex: str,
    algorithm: str,
    key: bytes | None = None,
    kid: str | None = None,
) -> bytes:
    hash_constructor = _get_hash_constructor_or_raise(algorithm)

    if key is None:
        key, loaded_kid = load_anchor_key()
        if kid is None:
            kid = loaded_kid

    timestamp = datetime.now(timezone.utc).isoformat()
    payload = f"{digest_hex}|{timestamp}"
    signature = hmac.new(key, payload.encode("utf-8"), hash_constructor).hexdigest()
    proof = {
        "version": local_anchor_version(algorithm),
        "digest": digest_hex,
        "timestamp": timestamp,
        "signature": signature,
        "kid": kid or "local",
    }
    return json.dumps(proof, separators=(",", ":"), sort_keys=True).encode("utf-8")


def verify_local_proof(
    proof_bytes: bytes,
    expected_digest: str,
    algorithm: str,
    key: bytes | None = None,
) -> bool:
    try:
        hash_constructor = _get_hash_constructor_or_raise(algorithm)
        proof = json.loads(proof_bytes)
    except Exception:
        return False

    if proof.get("version") != local_anchor_version(algorithm):
        return False
    if proof.get("digest") != expected_digest:
        return False

    if key is None:
        try:
            key, _ = load_anchor_key()
        except AnchorError:
            return False

    payload = f"{proof['digest']}|{proof['timestamp']}"
    expected_sig = hmac.new(key, payload.encode("utf-8"), hash_constructor).hexdigest()
    return hmac.compare_digest(proof.get("signature", ""), expected_sig)


def _ensure_supported_algorithm(algorithm: str) -> None:
    _get_hash_constructor_or_raise(algorithm)


def _get_hash_constructor_or_raise(algorithm: str):
    try:
        return get_hash_constructor(algorithm)
    except ValueError as exc:
        raise AnchorError(str(exc)) from exc
