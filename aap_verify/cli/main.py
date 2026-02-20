"""CLI for AAP Core bundle verification."""

from __future__ import annotations

import argparse
import json
from typing import Any

from aap_verify import __version__
from aap_verify.verify.verifier import verify_package


def main() -> None:
    parser = argparse.ArgumentParser(prog="aap-verify", description="Verify AAP Core bundle")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("package_file", help="Path to bundle file (.aap)")
    parser.add_argument(
        "--output",
        choices=("text", "json"),
        default="text",
        help="Output format (default: text)",
    )
    parser.add_argument("--json", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument(
        "--strict-profiles",
        action="store_true",
        help="Enforce profile path-prefix presence",
    )
    args = parser.parse_args()

    output_format = "json" if args.json else args.output
    result = verify_package(args.package_file, strict_profiles=args.strict_profiles)
    _print_verify_result(result, output_format=output_format)
    raise SystemExit(0 if result.get("verification") == "PASS" else 4)


def _print_verify_result(result: dict[str, Any], output_format: str = "text") -> None:
    if output_format == "json":
        print(json.dumps(result, indent=2))
        return

    status = result.get("verification", "FAIL")
    if status == "PASS":
        print(f"PASS - package_id={result.get('package_id')}")
        summary = result.get("summary", {})
        print(f"  files_checked: {summary.get('files_checked', 0)}")
        print(f"  sessions_checked: {summary.get('sessions_checked', 0)}")
        print(f"  events_verified: {summary.get('events_verified', 0)}")
        print(f"  batches_checked: {summary.get('batches_checked', 0)}")
        print(f"  anchors_checked: {summary.get('anchors_checked', 0)}")
    else:
        print("FAIL")
        if "error" in result:
            print(f"  error: {result['error']}")
        if "error_code" in result:
            print(f"  code: {result['error_code']}")
        checks = result.get("checks", {})
        for check_name, check_result in checks.items():
            if check_result.get("status") == "FAIL":
                print(f"  {check_name}: {check_result.get('error', 'failed')}")


if __name__ == "__main__":
    main()
