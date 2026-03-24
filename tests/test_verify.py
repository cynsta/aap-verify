from __future__ import annotations

import json
import os
import tempfile
import unittest
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from aap_verify.core.anchor_local import create_local_proof
from aap_verify.core.hashing import (
    canonical_json_hash_hex,
    get_digest_hex_length,
    hash_hex,
)
from aap_verify.core.merkle import compute_merkle_root
from aap_verify.verify.verifier import verify_package

ALGORITHMS = ("sha256", "sha384", "sha512")


def _other_algorithm(algorithm: str) -> str:
    for candidate in ALGORITHMS:
        if candidate != algorithm:
            return candidate
    raise RuntimeError("No alternate algorithm configured")


def _build_events(session_id: str, values: list[str], algorithm: str) -> list[dict]:
    events: list[dict] = []
    prev_hash = "0" * get_digest_hex_length(algorithm)
    for idx, value in enumerate(values, start=1):
        data = {"value": value}
        data_hash = canonical_json_hash_hex(data, algorithm)
        events.append(
            {
                "event_id": f"{session_id}-{idx}",
                "session_id": session_id,
                "event_type": "system_event",
                "sequence_index": idx,
                "prev_hash": prev_hash,
                "data_hash": data_hash,
                "data": data,
            }
        )
        prev_hash = data_hash
    return events


def _write_bundle(
    path: Path,
    algorithm: str = "sha384",
    tamper: str | None = None,
    profile: dict[str, Any] | None = None,
) -> None:
    os.environ["AAP_ALLOW_INSECURE_LOCAL"] = "1"

    digest_len = get_digest_hex_length(algorithm)
    session_id = "s1"
    events = _build_events(session_id, ["one", "two", "three"], algorithm)
    event_hashes = [event["data_hash"] for event in events]
    merkle_root = compute_merkle_root(event_hashes, algorithm=algorithm)
    batch_id = str(uuid.uuid4())
    anchor_id = str(uuid.uuid4())
    proof_path = f"anchors/proof_{anchor_id}.json"

    anchored_at = datetime.now(timezone.utc).isoformat()
    anchor_type = f"local-hmac-{algorithm}"
    if tamper == "anchor_provider_mismatch":
        anchor_type = f"local-hmac-{_other_algorithm(algorithm)}"

    batch = {
        "batch_id": batch_id,
        "event_count": len(event_hashes),
        "leaf_hashes_ordered": event_hashes,
        "merkle_root": merkle_root,
        "merkle_algorithm": f"{algorithm}-binary-duplicate-last",
    }
    proof_bytes = create_local_proof(merkle_root, algorithm=algorithm)
    anchor = {
        "anchor_id": anchor_id,
        "batch_id": batch_id,
        "type": anchor_type,
        "digest": merkle_root,
        "anchored_at": anchored_at,
        "proof_file": proof_path,
        "metadata": {"hash_algorithm": algorithm},
    }
    if tamper == "anchor_missing_id":
        anchor.pop("anchor_id", None)

    event_lines = [json.dumps(event, separators=(",", ":"), ensure_ascii=False) for event in events]
    event_bytes = "\n".join(event_lines).encode("utf-8")
    tool_versions = {
        "aap_verify_version": "0.1.0",
        "hash_algorithm": algorithm,
        "canonicalization": "RFC 8785 (JCS)",
    }
    tool_versions_bytes = json.dumps(tool_versions, indent=2, sort_keys=True).encode("utf-8")
    batch_bytes = json.dumps(batch, indent=2, sort_keys=True).encode("utf-8")
    anchor_bytes = json.dumps(anchor, indent=2, sort_keys=True).encode("utf-8")

    file_contents: dict[str, bytes] = {
        f"events/session_{session_id}.jsonl": event_bytes,
        "tool_versions.json": tool_versions_bytes,
        f"batches/batch_{batch_id}.json": batch_bytes,
        f"anchors/anchor_{anchor_id}.json": anchor_bytes,
        proof_path: proof_bytes,
    }
    profiles = []
    if profile:
        profile_name = profile["name"]
        profile_path = profile.get("path", f"profiles/{profile_name}/decision.json")
        profile_content = profile.get("content") or {
            "profile": profile_name,
            "version": profile.get("version", "1.0"),
            "decision_id": "demo-decision",
        }
        profile_bytes = json.dumps(profile_content, indent=2, sort_keys=True).encode("utf-8")
        file_contents[profile_path] = profile_bytes
        profiles.append(
            {
                "name": profile_name,
                "version": profile.get("version", "1.0"),
                "path_prefix": profile.get("path_prefix", f"profiles/{profile_name}/"),
                "required_files": profile.get("required_files", [profile_path]),
            }
        )
    file_hashes = {
        name: f"{algorithm}:{hash_hex(data, algorithm)}" for name, data in file_contents.items()
    }

    timestamp_entry = {
        "anchor_id": anchor_id,
        "batch_id": batch_id,
        "digest": merkle_root,
        "digest_algorithm": algorithm,
        "proof_path": proof_path,
        "proof_hash": file_hashes[proof_path],
        "anchored_at": anchored_at,
        "provider": anchor_type,
        "tsa_url": None,
        "external_reference": None,
    }

    if tamper == "proof_hash_mismatch":
        timestamp_entry["proof_hash"] = f"{algorithm}:{'0' * digest_len}"
    elif tamper == "digest_algorithm_mismatch":
        timestamp_entry["digest_algorithm"] = _other_algorithm(algorithm)
    elif tamper == "file_hash_prefix_mismatch":
        other = _other_algorithm(algorithm)
        file_hashes[proof_path] = f"{other}:{hash_hex(proof_bytes, other)}"

    manifest = {
        "standard": {"name": "aap-core", "version": "1.0"},
        "package_id": str(uuid.uuid4()),
        "created_at": datetime.now(timezone.utc).isoformat(),
        "producer": {"name": "aap-verify-tests", "version": "1.0.0"},
        "evidence_scope": {
            "sessions": [session_id],
            "batches": [batch_id],
            "anchors": [anchor_id],
            "anchored": True,
        },
        "integrity": {
            "hash_algorithm": algorithm,
            "event_hash_format": f"{algorithm}:<hex>",
            "file_hash_format": f"{algorithm}:<hex>",
            "canonicalization": "JCS (RFC 8785)",
            "chain_genesis": "0" * digest_len,
            "merkle_algorithm": f"{algorithm}-binary-duplicate-last",
            "timestamp_protocol": f"RFC 3161 | local-hmac-{algorithm}",
        },
        "timestamp_evidence": [timestamp_entry],
        "profiles": profiles,
        "file_hashes": file_hashes,
    }

    if tamper == "chain_genesis_mismatch":
        wrong_len = get_digest_hex_length(_other_algorithm(algorithm))
        manifest["integrity"]["chain_genesis"] = "0" * wrong_len
    elif tamper == "evidence_scope_sessions_mismatch":
        manifest["evidence_scope"]["sessions"] = ["unknown-session"]
    elif tamper == "profile_required_file_missing" and profiles:
        profiles[0]["required_files"] = ["profiles/governed_action/missing.json"]

    manifest_bytes = json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8")

    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("manifest.json", manifest_bytes)
        for file_name, data in sorted(file_contents.items()):
            zf.writestr(file_name, data)
        if tamper == "extra_archive_file":
            zf.writestr("extras/unlisted.txt", b"unexpected")


class TestVerify(unittest.TestCase):
    def test_valid_bundle_passes_for_supported_algorithms(self) -> None:
        for algorithm in ALGORITHMS:
            with self.subTest(algorithm=algorithm):
                with tempfile.TemporaryDirectory() as tmp:
                    bundle = Path(tmp) / f"valid_{algorithm}.aap"
                    _write_bundle(bundle, algorithm=algorithm)
                    result = verify_package(bundle)
                    self.assertEqual(result["verification"], "PASS", result)
                    self.assertEqual(result["checks"]["manifest_hashes"]["status"], "PASS")
                    self.assertEqual(result["checks"]["event_chains"]["status"], "PASS")
                    self.assertEqual(result["checks"]["merkle_roots"]["status"], "PASS")
                    self.assertEqual(result["checks"]["anchors"]["status"], "PASS")
                    self.assertEqual(result["checks"]["evidence_scope"]["status"], "PASS")
                    self.assertEqual(result["checks"]["timestamp_evidence"]["status"], "PASS")

    def test_tampered_proof_hash_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp) / "tampered_proof_hash.aap"
            _write_bundle(bundle, algorithm="sha384", tamper="proof_hash_mismatch")
            result = verify_package(bundle)
            self.assertEqual(result["verification"], "FAIL")
            self.assertEqual(result["checks"]["timestamp_evidence"]["status"], "FAIL")
            self.assertEqual(
                result["checks"]["timestamp_evidence"]["error_code"],
                "TIMESTAMP_EVIDENCE_PROOF_HASH_MISMATCH",
            )

    def test_governed_action_profile_bundle_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp) / "governed_action_profile.aap"
            _write_bundle(
                bundle,
                algorithm="sha384",
                profile={
                    "name": "governed_action",
                    "version": "1.0",
                    "path": "profiles/governed_action/decision.json",
                    "content": {
                        "profile": "governed_action",
                        "version": "1.0",
                        "decision_id": "act-123",
                        "final_verdict": "approval_required",
                    },
                },
            )
            result = verify_package(bundle)
            self.assertEqual(result["verification"], "PASS", result)
            self.assertEqual(result["checks"]["profiles"]["status"], "PASS")

    def test_governed_action_profile_missing_required_file_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp) / "governed_action_profile_missing.aap"
            _write_bundle(
                bundle,
                algorithm="sha384",
                tamper="profile_required_file_missing",
                profile={
                    "name": "governed_action",
                    "version": "1.0",
                    "path": "profiles/governed_action/decision.json",
                    "content": {
                        "profile": "governed_action",
                        "version": "1.0",
                        "decision_id": "act-123",
                    },
                },
            )
            result = verify_package(bundle)
            self.assertEqual(result["verification"], "FAIL")
            self.assertEqual(result["checks"]["profiles"]["status"], "FAIL")

    def test_digest_algorithm_mismatch_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp) / "tampered_digest_algorithm.aap"
            _write_bundle(bundle, algorithm="sha384", tamper="digest_algorithm_mismatch")
            result = verify_package(bundle)
            self.assertEqual(result["verification"], "FAIL")
            self.assertEqual(result["checks"]["timestamp_evidence"]["status"], "FAIL")

    def test_file_hash_prefix_mismatch_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp) / "tampered_file_hash_prefix.aap"
            _write_bundle(bundle, algorithm="sha512", tamper="file_hash_prefix_mismatch")
            result = verify_package(bundle)
            self.assertEqual(result["verification"], "FAIL")
            self.assertEqual(result["checks"]["manifest_hashes"]["status"], "FAIL")
            self.assertEqual(
                result["checks"]["manifest_hashes"]["error_code"],
                "MANIFEST_FILE_HASH_ALGORITHM_MISMATCH",
            )

    def test_local_anchor_provider_mismatch_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp) / "tampered_anchor_provider.aap"
            _write_bundle(bundle, algorithm="sha256", tamper="anchor_provider_mismatch")
            result = verify_package(bundle)
            self.assertEqual(result["verification"], "FAIL")
            self.assertEqual(result["checks"]["anchors"]["status"], "FAIL")

    def test_chain_genesis_mismatch_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp) / "tampered_chain_genesis.aap"
            _write_bundle(bundle, algorithm="sha256", tamper="chain_genesis_mismatch")
            result = verify_package(bundle)
            self.assertEqual(result["verification"], "FAIL")
            self.assertIn("integrity.chain_genesis", result.get("error", ""))

    def test_extra_archive_file_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp) / "tampered_extra_file.aap"
            _write_bundle(bundle, algorithm="sha384", tamper="extra_archive_file")
            result = verify_package(bundle)
            self.assertEqual(result["verification"], "FAIL")
            self.assertEqual(result["checks"]["manifest_hashes"]["status"], "FAIL")
            self.assertEqual(result["error_code"], "ARCHIVE_EXTRA_FILE")

    def test_anchor_missing_id_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp) / "tampered_anchor_missing_id.aap"
            _write_bundle(bundle, algorithm="sha384", tamper="anchor_missing_id")
            result = verify_package(bundle)
            self.assertEqual(result["verification"], "FAIL")
            self.assertEqual(result["checks"]["anchors"]["status"], "FAIL")
            self.assertEqual(result["checks"]["anchors"]["error_code"], "ANCHOR_MISSING_ID")

    def test_evidence_scope_mismatch_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp) / "tampered_scope.aap"
            _write_bundle(bundle, algorithm="sha256", tamper="evidence_scope_sessions_mismatch")
            result = verify_package(bundle)
            self.assertEqual(result["verification"], "FAIL")
            self.assertEqual(result["checks"]["evidence_scope"]["status"], "FAIL")
            self.assertEqual(
                result["checks"]["evidence_scope"]["error_code"],
                "EVIDENCE_SCOPE_SESSIONS_MISMATCH",
            )


if __name__ == "__main__":
    unittest.main()
