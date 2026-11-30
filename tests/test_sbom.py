from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from devsec_platform.sbom import generate_sbom


class SbomTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.output_dir = Path(self._tmpdir.name) / "sbom-out"

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def test_rejects_unsupported_format(self) -> None:
        with self.assertRaises(ValueError):
            generate_sbom(".", self.output_dir, formats=["not-a-format"])

    @patch("devsec_platform.sbom.subprocess.run")
    def test_generates_both_formats_for_fs_scan(self, mock_run) -> None:
        def fake_run(cmd, text=None, capture_output=None, timeout=None):
            Path(cmd[2]).write_text("{}", encoding="utf-8")
            return MagicMock(returncode=0, stdout="", stderr="")

        mock_run.side_effect = fake_run
        result = generate_sbom(".", self.output_dir)

        self.assertEqual(set(result.keys()), {"cyclonedx", "spdx-json"})
        for path in result.values():
            self.assertTrue(Path(path).exists())
        self.assertEqual(mock_run.call_count, 2)

    @patch("devsec_platform.sbom.subprocess.run")
    def test_also_generates_image_reports_when_image_ref_given(self, mock_run) -> None:
        def fake_run(cmd, text=None, capture_output=None, timeout=None):
            Path(cmd[2]).write_text("{}", encoding="utf-8")
            return MagicMock(returncode=0, stdout="", stderr="")

        mock_run.side_effect = fake_run
        result = generate_sbom(".", self.output_dir, image_ref="alpine:3.19")

        self.assertEqual(
            set(result.keys()), {"cyclonedx", "spdx-json", "cyclonedx-image", "spdx-json-image"}
        )
        self.assertEqual(mock_run.call_count, 4)

    @patch("devsec_platform.sbom.subprocess.run")
    def test_failure_reports_clear_reason_not_fabricated_success(self, mock_run) -> None:
        mock_run.return_value = MagicMock(returncode=1, stdout="", stderr="trivy exploded")
        result = generate_sbom(".", self.output_dir, formats=["cyclonedx"])

        self.assertIn("cyclonedx", result)
        self.assertTrue(result["cyclonedx"].startswith("ERROR:"))
        self.assertIn("trivy exploded", result["cyclonedx"])

    @patch("devsec_platform.sbom.subprocess.run")
    def test_timeout_reports_clear_reason(self, mock_run) -> None:
        mock_run.side_effect = subprocess.TimeoutExpired(cmd="trivy-sbom.sh", timeout=1)
        result = generate_sbom(".", self.output_dir, formats=["cyclonedx"])

        self.assertTrue(result["cyclonedx"].startswith("ERROR:"))
        self.assertIn("timed out", result["cyclonedx"])


if __name__ == "__main__":
    unittest.main()
