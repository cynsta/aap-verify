"""Merkle root computation for ordered leaf hashes."""

from __future__ import annotations

from aap_verify.core.hashing import get_digest_hex_length, get_hash_constructor, is_lower_hex


class MerkleError(ValueError):
    pass


def _normalize_hash(value: str, digest_hex_length: int) -> bytes:
    if not is_lower_hex(value, digest_hex_length):
        raise MerkleError(f"hash length must be {digest_hex_length} lowercase hex characters")
    try:
        return bytes.fromhex(value)
    except ValueError as exc:
        raise MerkleError("hash must be hex-encoded") from exc


def compute_merkle_root(hashes: list[str], algorithm: str) -> str:
    if not hashes:
        raise MerkleError("cannot compute merkle root for empty list")

    try:
        digest_hex_length = get_digest_hex_length(algorithm)
        hash_constructor = get_hash_constructor(algorithm)
    except ValueError as exc:
        raise MerkleError(str(exc)) from exc

    level = [_normalize_hash(value, digest_hex_length) for value in hashes]
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        next_level: list[bytes] = []
        for index in range(0, len(level), 2):
            next_level.append(hash_constructor(level[index] + level[index + 1]).digest())
        level = next_level
    return level[0].hex()
