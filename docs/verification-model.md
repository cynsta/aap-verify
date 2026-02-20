# Verification Model

`aap-verify` performs deterministic verification of AAP Core bundle integrity.

## Verification stages

1. Manifest validation:
- Required top-level fields exist.
- `standard.name == "aap-core"` and `standard.version == "1.0"`.
- Integrity profile fields match selected hash algorithm.

2. File hash validation:
- Every `manifest.file_hashes` entry exists in the archive and matches digest.
- Archive must not contain undeclared files (except `manifest.json`).

3. Event chain validation:
- Per-session event files under `events/session_*.jsonl`.
- Chain checks include sequence monotonicity, `prev_hash`, and `data_hash`.

4. Batch Merkle validation:
- Recompute Merkle roots from `leaf_hashes_ordered`.
- Validate `merkle_algorithm` and `merkle_root`.

5. Anchor validation:
- Anchor records must contain `anchor_id` and `batch_id`.
- Anchor digest must match referenced batch root.
- Local HMAC proofs (`local-hmac-*`) are verified if configured.

6. Evidence scope validation:
- `manifest.evidence_scope.sessions` must match discovered session IDs.
- `manifest.evidence_scope.batches` must match validated batch IDs.
- `manifest.evidence_scope.anchors` must match validated anchor IDs.

7. Timestamp evidence validation:
- One-to-one mapping between anchors and `timestamp_evidence`.
- Digest/provider/proof hash consistency checks.

8. Profile validation:
- Required files exist for declared profiles.
- Optional strict `path_prefix` enforcement.

## Error model

Failure results include:

- `error`: human-readable message
- `error_code`: stable machine-readable code
- `errors`: structured list with `{code, message, path?}`
