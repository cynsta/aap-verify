# Threat Model

## In scope

- Tampering with archived files after bundle creation.
- Hash algorithm mismatch or integrity metadata mismatch.
- Event chain mutation (re-ordering, insertion, deletion, hash edits).
- Batch and anchor digest inconsistencies.
- Timestamp evidence mismatch with anchor/proof/file hash data.

## Out of scope

- Compromise of systems that originally generated the bundle.
- Trustworthiness of upstream evidence producers.
- Key-management guarantees beyond configured verifier environment.
- Availability and authenticity guarantees of external timestamp providers.

## Assumptions

- The verifier runtime and Python dependencies are trusted.
- For local HMAC anchors, the configured secret key is controlled by the verifier operator.
- Bundle format follows AAP Core v1.0 conventions.

## Security notes

- `AAP_ALLOW_INSECURE_LOCAL=1` is for local/dev only.
- Production use should set `AAP_ANCHOR_KEY` with a managed secret.
- CI should run tests on every pull request and release tag.
