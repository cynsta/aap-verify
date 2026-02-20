from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from test_verify import _write_bundle

from aap_verify import __version__
from aap_verify.cli.main import main


def _run_main(argv: list[str]) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    with patch("sys.argv", ["aap-verify", *argv]):
        with redirect_stdout(out), redirect_stderr(err):
            try:
                main()
            except SystemExit as exc:
                return int(exc.code), out.getvalue(), err.getvalue()
    return 0, out.getvalue(), err.getvalue()


class TestCli(unittest.TestCase):
    def test_version_flag(self) -> None:
        code, out, _ = _run_main(["--version"])
        self.assertEqual(code, 0)
        self.assertIn(__version__, out)

    def test_json_output_flag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp) / "valid.aap"
            _write_bundle(bundle)
            code, out, _ = _run_main([str(bundle), "--output", "json"])
            parsed = json.loads(out)
            self.assertEqual(code, 0)
            self.assertEqual(parsed["verification"], "PASS")

    def test_legacy_json_flag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp) / "valid_legacy.aap"
            _write_bundle(bundle)
            code, out, _ = _run_main([str(bundle), "--json"])
            parsed = json.loads(out)
            self.assertEqual(code, 0)
            self.assertEqual(parsed["verification"], "PASS")

    def test_verify_fail_exit_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bundle = Path(tmp) / "invalid.aap"
            _write_bundle(bundle, tamper="extra_archive_file")
            code, out, _ = _run_main([str(bundle)])
            self.assertEqual(code, 4)
            self.assertIn("FAIL", out)

    def test_usage_error_exit_code(self) -> None:
        code, _, err = _run_main([])
        self.assertEqual(code, 2)
        self.assertIn("usage:", err)


if __name__ == "__main__":
    unittest.main()
