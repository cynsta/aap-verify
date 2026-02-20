"""AAP Core verification engine."""

from __future__ import annotations

import json
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from aap_verify.core.anchor_local import (
    AnchorError,
    local_anchor_provider,
    verify_local_proof,
)
from aap_verify.core.chain import verify_event_chain
from aap_verify.core.hashing import (
    get_digest_hex_length,
    hash_hex,
    is_lower_hex,
    parse_prefixed_hash,
)
from aap_verify.core.merkle import MerkleError, compute_merkle_root


def verify_package(package_path: str | Path, strict_profiles: bool = False) -> dict[str, Any]:
    package_path = Path(package_path)
    if package_path.suffix.lower() != ".aap":
        return _fail_result("PACKAGE_EXTENSION_INVALID", "Package file must use .aap extension")
    if not package_path.exists():
        return _fail_result("PACKAGE_NOT_FOUND", f"Package file not found: {package_path}")

    try:
        zf_ctx = zipfile.ZipFile(package_path, "r")
    except (zipfile.BadZipFile, OSError) as exc:
        return _fail_result("PACKAGE_INVALID_ZIP", f"Not a valid zip file: {exc}")

    with zf_ctx as zf:
        try:
            manifest = json.loads(zf.read("manifest.json"))
        except (KeyError, json.JSONDecodeError) as exc:
            return _fail_result(
                "MANIFEST_UNREADABLE",
                f"Cannot read manifest.json: {exc}",
                path="manifest.json",
            )

        shape_failure = _validate_manifest_shape(manifest)
        if shape_failure:
            return _fail_result(**shape_failure)

        hash_profile, hash_profile_failure = _resolve_hash_profile(manifest)
        if hash_profile_failure:
            return _fail_result(**hash_profile_failure)

        assert hash_profile is not None
        algorithm = hash_profile["algorithm"]
        digest_length = hash_profile["digest_length"]
        chain_genesis = hash_profile["chain_genesis"]
        merkle_algorithm = hash_profile["merkle_algorithm"]

        result: dict[str, Any] = {
            "verification": "PASS",
            "standard": manifest["standard"],
            "package_id": manifest.get("package_id"),
            "verified_at": datetime.now(timezone.utc).isoformat(),
            "checks": {},
            "summary": {},
        }

        step1 = _verify_manifest_hashes(zf, manifest, algorithm, digest_length)
        if _add_check(result, "manifest_hashes", step1):
            return result

        step2, session_ids = _verify_event_chains(zf, algorithm, chain_genesis)
        if _add_check(result, "event_chains", step2):
            return result

        step3, batch_roots = _verify_batches(zf, algorithm, digest_length, merkle_algorithm)
        if _add_check(result, "merkle_roots", step3):
            return result

        step4, anchors_by_id = _verify_anchors(zf, batch_roots, algorithm, digest_length)
        if _add_check(result, "anchors", step4):
            return result

        step5 = _verify_evidence_scope(
            manifest,
            session_ids=session_ids,
            batch_ids=list(batch_roots.keys()),
            anchor_ids=list(anchors_by_id.keys()),
        )
        if _add_check(result, "evidence_scope", step5):
            return result

        step6 = _verify_timestamp_evidence(
            zf,
            manifest,
            batch_roots,
            anchors_by_id,
            algorithm,
            digest_length,
        )
        if _add_check(result, "timestamp_evidence", step6):
            return result

        step7 = _verify_profiles(zf, manifest, strict_profiles)
        if _add_check(result, "profiles", step7):
            return result

        result["summary"] = {
            "files_checked": step1.get("files_checked", 0),
            "sessions_checked": step2.get("sessions_checked", 0),
            "events_verified": step2.get("events_verified", 0),
            "batches_checked": step3.get("batches_checked", 0),
            "anchors_checked": step4.get("anchors_checked", 0),
            "evidence_scope_sessions": step5.get("sessions_declared", 0),
            "timestamp_evidence_checked": step6.get("entries_checked", 0),
            "profiles_declared": step7.get("profiles_declared", 0),
        }
        return result


def _add_check(result: dict[str, Any], check_name: str, check_result: dict[str, Any]) -> bool:
    result["checks"][check_name] = check_result
    if check_result.get("status") != "FAIL":
        return False

    result["verification"] = "FAIL"
    result["error"] = check_result.get("error", "verification failed")
    if "error_code" in check_result:
        result["error_code"] = check_result["error_code"]
    if "errors" in check_result:
        result["errors"] = check_result["errors"]
    return True


def _validate_manifest_shape(manifest: dict[str, Any]) -> dict[str, str] | None:
    required = [
        "standard",
        "package_id",
        "created_at",
        "producer",
        "evidence_scope",
        "integrity",
        "timestamp_evidence",
        "file_hashes",
    ]
    for key in required:
        if key not in manifest:
            return {
                "code": "MANIFEST_MISSING_FIELD",
                "error": f"manifest missing required field: {key}",
                "path": f"manifest.{key}",
            }

    standard = manifest.get("standard", {})
    if standard.get("name") != "aap-core":
        return {
            "code": "MANIFEST_STANDARD_NAME_INVALID",
            "error": "manifest.standard.name must be 'aap-core'",
            "path": "manifest.standard.name",
        }
    if standard.get("version") != "1.0":
        return {
            "code": "MANIFEST_STANDARD_VERSION_INVALID",
            "error": "manifest.standard.version must be '1.0'",
            "path": "manifest.standard.version",
        }

    if not isinstance(manifest.get("integrity"), dict):
        return {
            "code": "MANIFEST_INTEGRITY_INVALID",
            "error": "manifest.integrity must be an object",
            "path": "manifest.integrity",
        }
    if not isinstance(manifest.get("file_hashes"), dict) or not manifest["file_hashes"]:
        return {
            "code": "MANIFEST_FILE_HASHES_INVALID",
            "error": "manifest.file_hashes must be a non-empty map",
            "path": "manifest.file_hashes",
        }
    if not isinstance(manifest.get("timestamp_evidence"), list):
        return {
            "code": "MANIFEST_TIMESTAMP_EVIDENCE_INVALID",
            "error": "manifest.timestamp_evidence must be a list",
            "path": "manifest.timestamp_evidence",
        }
    return None


def _resolve_hash_profile(
    manifest: dict[str, Any],
) -> tuple[dict[str, Any] | None, dict[str, str] | None]:
    integrity = manifest["integrity"]
    algorithm = integrity.get("hash_algorithm")

    try:
        digest_length = get_digest_hex_length(algorithm)
    except ValueError as exc:
        return None, {
            "code": "INTEGRITY_HASH_ALGORITHM_INVALID",
            "error": str(exc),
            "path": "manifest.integrity.hash_algorithm",
        }
    algorithm = algorithm.lower()

    expected_event_hash_format = f"{algorithm}:<hex>"
    if integrity.get("event_hash_format") != expected_event_hash_format:
        return None, {
            "code": "INTEGRITY_EVENT_HASH_FORMAT_INVALID",
            "error": f"integrity.event_hash_format must be '{expected_event_hash_format}'",
            "path": "manifest.integrity.event_hash_format",
        }

    expected_file_hash_format = f"{algorithm}:<hex>"
    if integrity.get("file_hash_format") != expected_file_hash_format:
        return None, {
            "code": "INTEGRITY_FILE_HASH_FORMAT_INVALID",
            "error": f"integrity.file_hash_format must be '{expected_file_hash_format}'",
            "path": "manifest.integrity.file_hash_format",
        }

    expected_chain_genesis = "0" * digest_length
    if integrity.get("chain_genesis") != expected_chain_genesis:
        return None, {
            "code": "INTEGRITY_CHAIN_GENESIS_INVALID",
            "error": f"integrity.chain_genesis must be {digest_length} lowercase zeros",
            "path": "manifest.integrity.chain_genesis",
        }

    expected_merkle_algorithm = f"{algorithm}-binary-duplicate-last"
    if integrity.get("merkle_algorithm") != expected_merkle_algorithm:
        return None, {
            "code": "INTEGRITY_MERKLE_ALGORITHM_INVALID",
            "error": f"integrity.merkle_algorithm must be '{expected_merkle_algorithm}'",
            "path": "manifest.integrity.merkle_algorithm",
        }

    return {
        "algorithm": algorithm,
        "digest_length": digest_length,
        "chain_genesis": expected_chain_genesis,
        "merkle_algorithm": expected_merkle_algorithm,
    }, None


def _verify_manifest_hashes(
    zf: zipfile.ZipFile,
    manifest: dict[str, Any],
    algorithm: str,
    digest_length: int,
) -> dict[str, Any]:
    checked = 0
    expected_files: set[str] = set()
    for file_path in manifest["file_hashes"].keys():
        if not isinstance(file_path, str):
            return _check_fail(
                "MANIFEST_FILE_HASH_PATH_INVALID",
                "manifest.file_hashes keys must be strings",
                path="manifest.file_hashes",
                files_checked=checked,
            )
        expected_files.add(file_path)

    archive_files = {name for name in zf.namelist() if name and not name.endswith("/")}
    extra_files = sorted(
        name for name in archive_files if name not in expected_files and name != "manifest.json"
    )
    if extra_files:
        return _check_fail(
            "ARCHIVE_EXTRA_FILE",
            f"Archive includes files not declared in manifest.file_hashes: {extra_files[0]}",
            path=extra_files[0],
            files_checked=checked,
            extra_files=extra_files,
        )

    for file_path, expected_hash in manifest["file_hashes"].items():
        if not isinstance(expected_hash, str):
            return _check_fail(
                "MANIFEST_FILE_HASH_VALUE_INVALID",
                f"manifest.file_hashes[{file_path}] must be a string",
                path=f"manifest.file_hashes[{file_path}]",
                files_checked=checked,
            )
        try:
            parsed_algorithm, digest = parse_prefixed_hash(expected_hash)
        except ValueError as exc:
            return _check_fail(
                "MANIFEST_FILE_HASH_FORMAT_INVALID",
                f"Invalid manifest hash for {file_path}: {exc}",
                path=f"manifest.file_hashes[{file_path}]",
                files_checked=checked,
            )

        if parsed_algorithm != algorithm:
            return _check_fail(
                "MANIFEST_FILE_HASH_ALGORITHM_MISMATCH",
                f"Hash algorithm mismatch for {file_path}: expected {algorithm}",
                path=f"manifest.file_hashes[{file_path}]",
                files_checked=checked,
            )
        if not is_lower_hex(digest, digest_length):
            return _check_fail(
                "MANIFEST_FILE_HASH_LENGTH_INVALID",
                f"Hash length mismatch for {file_path}",
                path=f"manifest.file_hashes[{file_path}]",
                files_checked=checked,
            )

        try:
            data = zf.read(file_path)
        except KeyError:
            return _check_fail(
                "ARCHIVE_FILE_MISSING",
                f"File missing from archive: {file_path}",
                path=file_path,
                files_checked=checked,
            )

        computed = hash_hex(data, algorithm)
        if computed != digest:
            return _check_fail(
                "ARCHIVE_FILE_HASH_MISMATCH",
                f"Hash mismatch for {file_path}",
                path=file_path,
                files_checked=checked,
            )
        checked += 1
    return {"status": "PASS", "files_checked": checked}


def _verify_event_chains(
    zf: zipfile.ZipFile, algorithm: str, chain_genesis: str
) -> tuple[dict[str, Any], list[str]]:
    event_files = sorted(
        n for n in zf.namelist() if n.startswith("events/") and n.endswith(".jsonl")
    )
    if not event_files:
        return _check_fail("EVENT_FILES_MISSING", "No event files found"), []

    sessions_checked = 0
    events_verified = 0
    discovered_session_ids: set[str] = set()
    for event_file in event_files:
        session_id = _session_id_from_event_path(event_file)
        discovered_session_ids.add(session_id)
        lines = zf.read(event_file).decode("utf-8").splitlines()
        try:
            events = [json.loads(line) for line in lines if line.strip()]
        except json.JSONDecodeError as exc:
            return (
                _check_fail(
                    "EVENT_FILE_JSON_INVALID",
                    f"Invalid JSON line in {event_file}: {exc}",
                    path=event_file,
                    sessions_checked=sessions_checked,
                    events_verified=events_verified,
                ),
                [],
            )

        if not events:
            continue

        for index, event in enumerate(events, start=1):
            event_session_id = event.get("session_id")
            if event_session_id and event_session_id != session_id:
                return (
                    _check_fail(
                        "EVENT_SESSION_ID_MISMATCH",
                        (
                            "event.session_id does not match file session in "
                            f"{event_file} line {index}"
                        ),
                        path=event_file,
                        sessions_checked=sessions_checked,
                        events_verified=events_verified,
                    ),
                    [],
                )

        errors = verify_event_chain(events, algorithm=algorithm, genesis_prev_hash=chain_genesis)
        if errors:
            return (
                _check_fail(
                    "EVENT_CHAIN_INVALID",
                    f"Event chain verification failed in {event_file}: {errors[0]}",
                    path=event_file,
                    details=errors,
                    sessions_checked=sessions_checked,
                    events_verified=events_verified,
                ),
                [],
            )
        sessions_checked += 1
        events_verified += len(events)

    return {
        "status": "PASS",
        "sessions_checked": sessions_checked,
        "events_verified": events_verified,
        "session_ids": sorted(discovered_session_ids),
    }, sorted(discovered_session_ids)


def _verify_batches(
    zf: zipfile.ZipFile,
    algorithm: str,
    digest_length: int,
    expected_merkle_algorithm: str,
) -> tuple[dict[str, Any], dict[str, str]]:
    batch_files = sorted(
        n for n in zf.namelist() if n.startswith("batches/") and n.endswith(".json")
    )
    if not batch_files:
        return {"status": "SKIPPED", "reason": "no batch files", "batches_checked": 0}, {}

    batch_roots: dict[str, str] = {}
    checked = 0
    for batch_file in batch_files:
        try:
            batch = json.loads(zf.read(batch_file))
        except json.JSONDecodeError as exc:
            return (
                _check_fail(
                    "BATCH_JSON_INVALID",
                    f"Invalid JSON in {batch_file}: {exc}",
                    path=batch_file,
                    batches_checked=checked,
                ),
                {},
            )

        batch_id = batch.get("batch_id")
        leaf_hashes = batch.get("leaf_hashes_ordered", [])
        stored_root = batch.get("merkle_root")
        merkle_algorithm = batch.get("merkle_algorithm")

        if not batch_id or not isinstance(leaf_hashes, list) or not stored_root:
            return (
                _check_fail(
                    "BATCH_FORMAT_INVALID",
                    f"Invalid batch format: {batch_file}",
                    path=batch_file,
                    batches_checked=checked,
                ),
                {},
            )

        if merkle_algorithm and merkle_algorithm != expected_merkle_algorithm:
            return (
                _check_fail(
                    "BATCH_MERKLE_ALGORITHM_MISMATCH",
                    f"Batch merkle_algorithm mismatch in {batch_file}",
                    path=batch_file,
                    batches_checked=checked,
                ),
                {},
            )

        if not is_lower_hex(stored_root, digest_length):
            return (
                _check_fail(
                    "BATCH_MERKLE_ROOT_INVALID",
                    f"Invalid merkle_root format in {batch_file}",
                    path=batch_file,
                    batches_checked=checked,
                ),
                {},
            )

        try:
            computed_root = compute_merkle_root(leaf_hashes, algorithm=algorithm)
        except MerkleError as exc:
            return (
                _check_fail(
                    "BATCH_MERKLE_COMPUTE_FAILED",
                    f"{batch_file}: {exc}",
                    path=batch_file,
                    batches_checked=checked,
                ),
                {},
            )

        if computed_root != stored_root:
            return (
                _check_fail(
                    "BATCH_MERKLE_ROOT_MISMATCH",
                    f"Merkle root mismatch in {batch_file}",
                    path=batch_file,
                    batches_checked=checked,
                ),
                {},
            )
        batch_roots[batch_id] = stored_root
        checked += 1

    return {"status": "PASS", "batches_checked": checked}, batch_roots


def _verify_anchors(
    zf: zipfile.ZipFile,
    batch_roots: dict[str, str],
    algorithm: str,
    digest_length: int,
) -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
    anchor_files = sorted(
        n for n in zf.namelist() if n.startswith("anchors/anchor_") and n.endswith(".json")
    )
    if not anchor_files:
        return {"status": "SKIPPED", "reason": "no anchor files", "anchors_checked": 0}, {}

    checked = 0
    anchors_by_id: dict[str, dict[str, Any]] = {}
    expected_local_provider = local_anchor_provider(algorithm)

    for anchor_file in anchor_files:
        try:
            anchor = json.loads(zf.read(anchor_file))
        except json.JSONDecodeError as exc:
            return (
                _check_fail(
                    "ANCHOR_JSON_INVALID",
                    f"Invalid JSON in {anchor_file}: {exc}",
                    path=anchor_file,
                    anchors_checked=checked,
                ),
                {},
            )

        if "anchor_id" not in anchor:
            return (
                _check_fail(
                    "ANCHOR_MISSING_ID",
                    f"anchor_id missing in {anchor_file}",
                    path=anchor_file,
                    anchors_checked=checked,
                ),
                {},
            )
        if "batch_id" not in anchor:
            return (
                _check_fail(
                    "ANCHOR_MISSING_BATCH_ID",
                    f"batch_id missing in {anchor_file}",
                    path=anchor_file,
                    anchors_checked=checked,
                ),
                {},
            )

        anchor_id = anchor["anchor_id"]
        if not isinstance(anchor_id, str) or not anchor_id:
            return (
                _check_fail(
                    "ANCHOR_ID_INVALID",
                    f"anchor_id must be a non-empty string in {anchor_file}",
                    path=anchor_file,
                    anchors_checked=checked,
                ),
                {},
            )
        if anchor_id in anchors_by_id:
            return (
                _check_fail(
                    "ANCHOR_ID_DUPLICATE",
                    f"Duplicate anchor_id: {anchor_id}",
                    path=anchor_file,
                    anchors_checked=checked,
                ),
                {},
            )
        anchors_by_id[anchor_id] = anchor

        batch_id = anchor["batch_id"]
        if not isinstance(batch_id, str) or not batch_id:
            return (
                _check_fail(
                    "ANCHOR_BATCH_ID_INVALID",
                    f"batch_id must be a non-empty string in {anchor_file}",
                    path=anchor_file,
                    anchors_checked=checked,
                ),
                {},
            )
        digest = anchor.get("digest") or anchor.get("anchor_hash")
        if not is_lower_hex(digest, digest_length):
            return (
                _check_fail(
                    "ANCHOR_DIGEST_INVALID",
                    f"Invalid anchor digest format in {anchor_file}",
                    path=anchor_file,
                    anchors_checked=checked,
                ),
                {},
            )

        if batch_id in batch_roots and digest != batch_roots[batch_id]:
            return (
                _check_fail(
                    "ANCHOR_DIGEST_MISMATCH",
                    f"Anchor digest mismatch for {anchor_file}",
                    path=anchor_file,
                    anchors_checked=checked,
                ),
                {},
            )

        anchor_type = anchor.get("type", "")
        proof_file = anchor.get("proof_file")

        if anchor_type.startswith("local-hmac-") and anchor_type != expected_local_provider:
            return (
                _check_fail(
                    "ANCHOR_PROVIDER_MISMATCH",
                    f"Anchor type does not match manifest algorithm in {anchor_file}",
                    path=anchor_file,
                    anchors_checked=checked,
                ),
                {},
            )

        if proof_file:
            if not isinstance(proof_file, str):
                return (
                    _check_fail(
                        "ANCHOR_PROOF_PATH_INVALID",
                        f"Anchor proof_file must be a string in {anchor_file}",
                        path=anchor_file,
                        anchors_checked=checked,
                    ),
                    {},
                )
            try:
                proof_bytes = zf.read(proof_file)
            except KeyError:
                return (
                    _check_fail(
                        "ANCHOR_PROOF_FILE_MISSING",
                        f"Anchor proof file missing: {proof_file}",
                        path=proof_file,
                        anchors_checked=checked,
                    ),
                    {},
                )

            if anchor_type == expected_local_provider:
                try:
                    ok = verify_local_proof(proof_bytes, digest, algorithm=algorithm)
                except AnchorError as exc:
                    return (
                        _check_fail(
                            "ANCHOR_LOCAL_KEY_INVALID",
                            f"Local anchor key error: {exc}",
                            path=anchor_file,
                            anchors_checked=checked,
                        ),
                        {},
                    )
                if not ok:
                    return (
                        _check_fail(
                            "ANCHOR_LOCAL_PROOF_INVALID",
                            f"Local proof verification failed: {anchor_file}",
                            path=anchor_file,
                            anchors_checked=checked,
                        ),
                        {},
                    )

        checked += 1

    if checked == 0:
        return {"status": "SKIPPED", "reason": "no anchor records", "anchors_checked": 0}, {}
    return {"status": "PASS", "anchors_checked": checked}, anchors_by_id


def _verify_evidence_scope(
    manifest: dict[str, Any],
    session_ids: list[str],
    batch_ids: list[str],
    anchor_ids: list[str],
) -> dict[str, Any]:
    scope = manifest.get("evidence_scope")
    if not isinstance(scope, dict):
        return _check_fail(
            "EVIDENCE_SCOPE_INVALID",
            "manifest.evidence_scope must be an object",
            path="manifest.evidence_scope",
        )

    declared_sessions, sessions_error = _read_scope_ids(scope, "sessions")
    if sessions_error:
        return sessions_error
    declared_batches, batches_error = _read_scope_ids(scope, "batches")
    if batches_error:
        return batches_error
    declared_anchors, anchors_error = _read_scope_ids(scope, "anchors")
    if anchors_error:
        return anchors_error

    assert declared_sessions is not None
    assert declared_batches is not None
    assert declared_anchors is not None

    actual_sessions = set(session_ids)
    actual_batches = set(batch_ids)
    actual_anchors = set(anchor_ids)

    if declared_sessions != actual_sessions:
        return _set_mismatch(
            "EVIDENCE_SCOPE_SESSIONS_MISMATCH",
            "sessions",
            declared_sessions,
            actual_sessions,
        )
    if declared_batches != actual_batches:
        return _set_mismatch(
            "EVIDENCE_SCOPE_BATCHES_MISMATCH",
            "batches",
            declared_batches,
            actual_batches,
        )
    if declared_anchors != actual_anchors:
        return _set_mismatch(
            "EVIDENCE_SCOPE_ANCHORS_MISMATCH",
            "anchors",
            declared_anchors,
            actual_anchors,
        )

    return {
        "status": "PASS",
        "sessions_declared": len(declared_sessions),
        "batches_declared": len(declared_batches),
        "anchors_declared": len(declared_anchors),
    }


def _read_scope_ids(
    scope: dict[str, Any],
    key: str,
) -> tuple[set[str] | None, dict[str, Any] | None]:
    value = scope.get(key, [])
    if not isinstance(value, list):
        return None, _check_fail(
            "EVIDENCE_SCOPE_FIELD_INVALID",
            f"manifest.evidence_scope.{key} must be a list",
            path=f"manifest.evidence_scope.{key}",
        )

    ids: set[str] = set()
    for index, item in enumerate(value):
        if not isinstance(item, str) or not item:
            return None, _check_fail(
                "EVIDENCE_SCOPE_ID_INVALID",
                f"manifest.evidence_scope.{key}[{index}] must be a non-empty string",
                path=f"manifest.evidence_scope.{key}[{index}]",
            )
        ids.add(item)
    return ids, None


def _set_mismatch(
    code: str,
    key: str,
    declared: set[str],
    actual: set[str],
) -> dict[str, Any]:
    missing = sorted(actual - declared)
    extra = sorted(declared - actual)
    return _check_fail(
        code,
        f"manifest.evidence_scope.{key} mismatch (missing={missing}, extra={extra})",
        path=f"manifest.evidence_scope.{key}",
        missing=missing,
        extra=extra,
    )


def _verify_timestamp_evidence(
    zf: zipfile.ZipFile,
    manifest: dict[str, Any],
    batch_roots: dict[str, str],
    anchors_by_id: dict[str, dict[str, Any]],
    algorithm: str,
    digest_length: int,
) -> dict[str, Any]:
    entries = manifest.get("timestamp_evidence", [])
    if not entries:
        if anchors_by_id:
            return _check_fail(
                "TIMESTAMP_EVIDENCE_MISSING",
                "Anchors exist but manifest.timestamp_evidence is empty",
                path="manifest.timestamp_evidence",
            )
        return {
            "status": "SKIPPED",
            "reason": "no timestamp evidence entries",
            "entries_checked": 0,
        }

    if not anchors_by_id:
        return _check_fail(
            "TIMESTAMP_EVIDENCE_WITHOUT_ANCHORS",
            "timestamp_evidence entries exist but no anchors found",
            path="manifest.timestamp_evidence",
        )

    by_anchor: dict[str, dict[str, Any]] = {}
    for index, entry in enumerate(entries):
        anchor_id = entry.get("anchor_id")
        if not anchor_id:
            return _check_fail(
                "TIMESTAMP_EVIDENCE_ANCHOR_ID_MISSING",
                "timestamp_evidence entry missing anchor_id",
                path=f"manifest.timestamp_evidence[{index}].anchor_id",
            )
        if anchor_id in by_anchor:
            return _check_fail(
                "TIMESTAMP_EVIDENCE_ANCHOR_ID_DUPLICATE",
                f"duplicate timestamp_evidence anchor_id: {anchor_id}",
                path=f"manifest.timestamp_evidence[{index}].anchor_id",
            )
        by_anchor[anchor_id] = entry

    if set(by_anchor.keys()) != set(anchors_by_id.keys()):
        missing = sorted(set(anchors_by_id.keys()) - set(by_anchor.keys()))
        extra = sorted(set(by_anchor.keys()) - set(anchors_by_id.keys()))
        return _check_fail(
            "TIMESTAMP_EVIDENCE_ANCHOR_SET_MISMATCH",
            f"timestamp_evidence anchor_id set mismatch (missing={missing}, extra={extra})",
            path="manifest.timestamp_evidence",
            missing=missing,
            extra=extra,
        )

    expected_local_provider = local_anchor_provider(algorithm)

    for anchor_id, entry in by_anchor.items():
        anchor = anchors_by_id[anchor_id]
        batch_id = entry.get("batch_id")
        digest = entry.get("digest")
        digest_algorithm = entry.get("digest_algorithm")
        proof_path = entry.get("proof_path")
        proof_hash = entry.get("proof_hash")
        anchored_at = entry.get("anchored_at")
        provider = entry.get("provider")

        if digest_algorithm != algorithm:
            return _check_fail(
                "TIMESTAMP_EVIDENCE_DIGEST_ALGORITHM_MISMATCH",
                (
                    "timestamp_evidence digest_algorithm must match "
                    f"integrity.hash_algorithm: {anchor_id}"
                ),
                path=f"manifest.timestamp_evidence[{anchor_id}].digest_algorithm",
            )
        if not is_lower_hex(digest, digest_length):
            return _check_fail(
                "TIMESTAMP_EVIDENCE_DIGEST_INVALID",
                f"timestamp_evidence digest format invalid: {anchor_id}",
                path=f"manifest.timestamp_evidence[{anchor_id}].digest",
            )

        if batch_id != anchor.get("batch_id"):
            return _check_fail(
                "TIMESTAMP_EVIDENCE_BATCH_ID_MISMATCH",
                f"timestamp_evidence batch_id mismatch: {anchor_id}",
                path=f"manifest.timestamp_evidence[{anchor_id}].batch_id",
            )

        anchor_digest = anchor.get("digest") or anchor.get("anchor_hash")
        if digest != anchor_digest:
            return _check_fail(
                "TIMESTAMP_EVIDENCE_DIGEST_MISMATCH",
                f"timestamp_evidence digest mismatch: {anchor_id}",
                path=f"manifest.timestamp_evidence[{anchor_id}].digest",
            )
        if batch_id in batch_roots and digest != batch_roots[batch_id]:
            return _check_fail(
                "TIMESTAMP_EVIDENCE_BATCH_ROOT_MISMATCH",
                f"timestamp_evidence digest does not match batch merkle root: {anchor_id}",
                path=f"manifest.timestamp_evidence[{anchor_id}].digest",
            )

        if provider != anchor.get("type"):
            return _check_fail(
                "TIMESTAMP_EVIDENCE_PROVIDER_MISMATCH",
                f"timestamp_evidence provider mismatch: {anchor_id}",
                path=f"manifest.timestamp_evidence[{anchor_id}].provider",
            )

        if provider.startswith("local-hmac-") and provider != expected_local_provider:
            return _check_fail(
                "TIMESTAMP_EVIDENCE_PROVIDER_ALGORITHM_MISMATCH",
                f"timestamp_evidence provider does not match manifest algorithm: {anchor_id}",
                path=f"manifest.timestamp_evidence[{anchor_id}].provider",
            )

        if anchor.get("anchored_at") and anchored_at != anchor.get("anchored_at"):
            return _check_fail(
                "TIMESTAMP_EVIDENCE_ANCHORED_AT_MISMATCH",
                f"timestamp_evidence anchored_at mismatch: {anchor_id}",
                path=f"manifest.timestamp_evidence[{anchor_id}].anchored_at",
            )

        anchor_proof = anchor.get("proof_file")
        if anchor_proof and proof_path != anchor_proof:
            return _check_fail(
                "TIMESTAMP_EVIDENCE_PROOF_PATH_MISMATCH",
                f"timestamp_evidence proof_path mismatch: {anchor_id}",
                path=f"manifest.timestamp_evidence[{anchor_id}].proof_path",
            )

        if proof_path not in zf.namelist():
            return _check_fail(
                "TIMESTAMP_EVIDENCE_PROOF_FILE_MISSING",
                f"timestamp_evidence proof_path missing file: {proof_path}",
                path=str(proof_path),
            )

        if not isinstance(proof_hash, str):
            return _check_fail(
                "TIMESTAMP_EVIDENCE_PROOF_HASH_TYPE_INVALID",
                f"timestamp_evidence proof_hash invalid type: {anchor_id}",
                path=f"manifest.timestamp_evidence[{anchor_id}].proof_hash",
            )

        try:
            proof_algorithm, proof_digest = parse_prefixed_hash(proof_hash)
        except ValueError as exc:
            return _check_fail(
                "TIMESTAMP_EVIDENCE_PROOF_HASH_FORMAT_INVALID",
                f"timestamp_evidence proof_hash invalid format: {anchor_id} ({exc})",
                path=f"manifest.timestamp_evidence[{anchor_id}].proof_hash",
            )

        if proof_algorithm != algorithm or not is_lower_hex(proof_digest, digest_length):
            return _check_fail(
                "TIMESTAMP_EVIDENCE_PROOF_HASH_ALGORITHM_MISMATCH",
                f"timestamp_evidence proof_hash must use {algorithm}: {anchor_id}",
                path=f"manifest.timestamp_evidence[{anchor_id}].proof_hash",
            )

        proof_bytes = zf.read(proof_path)
        computed_hash = hash_hex(proof_bytes, algorithm)
        if proof_digest != computed_hash:
            return _check_fail(
                "TIMESTAMP_EVIDENCE_PROOF_HASH_MISMATCH",
                f"timestamp_evidence proof_hash mismatch: {anchor_id}",
                path=f"manifest.timestamp_evidence[{anchor_id}].proof_hash",
            )

        manifest_hash = manifest.get("file_hashes", {}).get(proof_path)
        if manifest_hash != proof_hash:
            return _check_fail(
                "TIMESTAMP_EVIDENCE_MANIFEST_HASH_MISMATCH",
                f"timestamp_evidence proof_hash does not match manifest.file_hashes: {anchor_id}",
                path=f"manifest.timestamp_evidence[{anchor_id}].proof_hash",
            )

    return {"status": "PASS", "entries_checked": len(entries)}


def _verify_profiles(
    zf: zipfile.ZipFile, manifest: dict[str, Any], strict_profiles: bool
) -> dict[str, Any]:
    profiles = manifest.get("profiles", [])
    if not profiles:
        return {"status": "SKIPPED", "reason": "no profiles declared", "profiles_declared": 0}

    for index, profile in enumerate(profiles):
        required_files = profile.get("required_files", [])
        if not isinstance(required_files, list):
            return _check_fail(
                "PROFILE_REQUIRED_FILES_INVALID",
                f"profile.required_files must be a list: {profile}",
                path=f"manifest.profiles[{index}].required_files",
            )
        for required_path in required_files:
            if required_path not in zf.namelist():
                return _check_fail(
                    "PROFILE_REQUIRED_FILE_MISSING",
                    f"profile required file missing: {required_path}",
                    path=required_path,
                )
        if strict_profiles:
            prefix = profile.get("path_prefix", "")
            normalized = prefix.rstrip("/") + "/"
            if prefix and not any(name.startswith(normalized) for name in zf.namelist()):
                return _check_fail(
                    "PROFILE_PATH_PREFIX_EMPTY",
                    f"profile path_prefix has no files: {prefix}",
                    path=f"manifest.profiles[{index}].path_prefix",
                )

    return {"status": "PASS", "profiles_declared": len(profiles)}


def _session_id_from_event_path(event_path: str) -> str:
    prefix = "events/session_"
    suffix = ".jsonl"
    if event_path.startswith(prefix) and event_path.endswith(suffix):
        return event_path[len(prefix) : -len(suffix)]
    return event_path


def _check_fail(
    code: str,
    error: str,
    path: str | None = None,
    **extra: Any,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "status": "FAIL",
        "error": error,
        "error_code": code,
        "errors": [_error_entry(code, error, path)],
    }
    result.update(extra)
    return result


def _fail_result(code: str, error: str, path: str | None = None) -> dict[str, Any]:
    return {
        "verification": "FAIL",
        "error": error,
        "error_code": code,
        "errors": [_error_entry(code, error, path)],
        "verified_at": datetime.now(timezone.utc).isoformat(),
    }


def _error_entry(code: str, message: str, path: str | None = None) -> dict[str, str]:
    entry = {"code": code, "message": message}
    if path is not None:
        entry["path"] = path
    return entry
