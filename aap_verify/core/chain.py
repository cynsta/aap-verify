"""Event chain verification primitives."""

from __future__ import annotations

from typing import Any

from aap_verify.core.hashing import canonical_json_hash_hex, get_digest_hex_length, is_lower_hex


def verify_event_chain(
    events: list[dict[str, Any]], algorithm: str, genesis_prev_hash: str
) -> list[str]:
    """Verify event chain integrity for a single session."""
    if not events:
        return ["No events to verify"]

    try:
        digest_hex_length = get_digest_hex_length(algorithm)
    except ValueError as exc:
        return [str(exc)]

    if not is_lower_hex(genesis_prev_hash, digest_hex_length):
        return [f"genesis prev hash must be {digest_hex_length} lowercase hex characters"]

    sorted_events = sorted(events, key=lambda e: e.get("sequence_index", 0))
    errors: list[str] = []
    expected_prev = genesis_prev_hash
    expected_seq = 1

    for event in sorted_events:
        seq = event.get("sequence_index")
        if seq != expected_seq:
            errors.append(f"sequence_index {seq} != expected {expected_seq}")

        if "data" not in event:
            errors.append(f"missing data at sequence {seq}")
            expected_seq += 1
            continue

        computed_hash = canonical_json_hash_hex(event["data"], algorithm)
        stored_hash = event.get("data_hash", "")
        if not is_lower_hex(stored_hash, digest_hex_length):
            errors.append(f"data_hash invalid format at sequence {seq}")
        elif computed_hash != stored_hash:
            errors.append(
                f"data_hash mismatch at sequence {seq}: "
                f"computed={computed_hash[:16]}... stored={stored_hash[:16]}..."
            )

        prev_hash = event.get("prev_hash", "")
        if not is_lower_hex(prev_hash, digest_hex_length):
            errors.append(f"prev_hash invalid format at sequence {seq}")
        elif prev_hash != expected_prev:
            errors.append(
                f"prev_hash mismatch at sequence {seq}: "
                f"got={prev_hash[:16]}... expected={expected_prev[:16]}..."
            )

        expected_prev = stored_hash
        expected_seq += 1

    return errors
