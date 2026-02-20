"""Hashing helpers for AAP verification."""

from __future__ import annotations

import hashlib
from typing import Any, Callable

from aap_verify.core.canonicalize import canonicalize_json

SUPPORTED_HASH_ALGORITHMS = ("sha256", "sha384", "sha512")

_HASH_CONSTRUCTORS: dict[str, Callable[[bytes], Any]] = {
    "sha256": hashlib.sha256,
    "sha384": hashlib.sha384,
    "sha512": hashlib.sha512,
}

_DIGEST_HEX_LENGTHS: dict[str, int] = {
    "sha256": 64,
    "sha384": 96,
    "sha512": 128,
}


def get_hash_constructor(algorithm: str) -> Callable[[bytes], Any]:
    normalized = _normalize_algorithm(algorithm)
    return _HASH_CONSTRUCTORS[normalized]


def get_digest_hex_length(algorithm: str) -> int:
    normalized = _normalize_algorithm(algorithm)
    return _DIGEST_HEX_LENGTHS[normalized]


def hash_hex(data: bytes, algorithm: str) -> str:
    constructor = get_hash_constructor(algorithm)
    return constructor(data).hexdigest()


def canonical_json_hash_hex(data: Any, algorithm: str) -> str:
    canonical = canonicalize_json(data).encode("utf-8")
    return hash_hex(canonical, algorithm)


def is_lower_hex(value: str, expected_length: int | None = None) -> bool:
    if not isinstance(value, str):
        return False
    if expected_length is not None and len(value) != expected_length:
        return False
    return all(char in "0123456789abcdef" for char in value)


def parse_prefixed_hash(value: str) -> tuple[str, str]:
    if not isinstance(value, str) or ":" not in value:
        raise ValueError("expected value in '<algorithm>:<hex>' format")
    algorithm, digest = value.split(":", 1)
    normalized = _normalize_algorithm(algorithm)
    expected_length = get_digest_hex_length(normalized)
    if not is_lower_hex(digest, expected_length):
        raise ValueError(f"digest must be {expected_length} lowercase hex characters")
    return normalized, digest


def _normalize_algorithm(algorithm: str) -> str:
    if not isinstance(algorithm, str):
        raise ValueError("hash algorithm must be a string")
    normalized = algorithm.lower()
    if normalized not in _HASH_CONSTRUCTORS:
        raise ValueError(f"unsupported hash algorithm: {algorithm}")
    return normalized
