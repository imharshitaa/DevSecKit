from __future__ import annotations

import json
import os
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import patch

from devsec_platform.threat_intel import fetch_epss, fetch_kev


class _FakeResponse:
    def __init__(self, payload: dict) -> None:
        self._body = json.dumps(payload).encode("utf-8")

    def read(self) -> bytes:
        return self._body

    def __enter__(self) -> "_FakeResponse":
        return self

    def __exit__(self, *exc) -> None:
        return None


class ThreatIntelTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.cache_dir = Path(self._tmpdir.name)
        os.environ.pop("DEVSEC_THREAT_INTEL_OFFLINE", None)

    def tearDown(self) -> None:
        self._tmpdir.cleanup()
        os.environ.pop("DEVSEC_THREAT_INTEL_OFFLINE", None)
        os.environ.pop("DEVSEC_EPSS_MAX_CVES", None)

    def test_fetch_epss_empty_input_makes_no_network_call(self) -> None:
        with patch("urllib.request.urlopen") as mock_urlopen:
            result = fetch_epss([], cache_dir=self.cache_dir)
        self.assertEqual(result, {})
        mock_urlopen.assert_not_called()

    def test_fetch_epss_writes_cache_and_returns_scores(self) -> None:
        payload = {
            "data": [
                {"cve": "CVE-2021-44228", "epss": "0.974", "percentile": "0.999"},
            ]
        }
        with patch("urllib.request.urlopen", return_value=_FakeResponse(payload)):
            result = fetch_epss(["CVE-2021-44228"], cache_dir=self.cache_dir)

        self.assertAlmostEqual(result["CVE-2021-44228"]["epss"], 0.974)
        cache_file = self.cache_dir / "epss.json"
        self.assertTrue(cache_file.exists())
        cached = json.loads(cache_file.read_text(encoding="utf-8"))
        self.assertIn("CVE-2021-44228", cached)

    def test_fetch_epss_reuses_fresh_cache_without_network_call(self) -> None:
        payload = {"data": [{"cve": "CVE-2021-44228", "epss": "0.9", "percentile": "0.9"}]}
        with patch("urllib.request.urlopen", return_value=_FakeResponse(payload)):
            fetch_epss(["CVE-2021-44228"], cache_dir=self.cache_dir, ttl_hours=24.0)

        with patch("urllib.request.urlopen") as mock_urlopen:
            result = fetch_epss(["CVE-2021-44228"], cache_dir=self.cache_dir, ttl_hours=24.0)

        mock_urlopen.assert_not_called()
        self.assertAlmostEqual(result["CVE-2021-44228"]["epss"], 0.9)

    def test_fetch_epss_falls_back_to_stale_cache_on_network_error(self) -> None:
        payload = {"data": [{"cve": "CVE-2021-44228", "epss": "0.9", "percentile": "0.9"}]}
        with patch("urllib.request.urlopen", return_value=_FakeResponse(payload)):
            fetch_epss(["CVE-2021-44228"], cache_dir=self.cache_dir, ttl_hours=0.0)

        with patch("urllib.request.urlopen", side_effect=urllib.error.URLError("boom")):
            result = fetch_epss(["CVE-2021-44228"], cache_dir=self.cache_dir, ttl_hours=0.0)

        self.assertAlmostEqual(result["CVE-2021-44228"]["epss"], 0.9)

    def test_fetch_epss_omits_cves_with_no_data_at_all(self) -> None:
        with patch("urllib.request.urlopen", side_effect=urllib.error.URLError("boom")):
            result = fetch_epss(["CVE-9999-99999"], cache_dir=self.cache_dir)
        self.assertEqual(result, {})

    def test_fetch_epss_respects_offline_env_var(self) -> None:
        os.environ["DEVSEC_THREAT_INTEL_OFFLINE"] = "1"
        with patch("urllib.request.urlopen") as mock_urlopen:
            result = fetch_epss(["CVE-2021-44228"], cache_dir=self.cache_dir)
        mock_urlopen.assert_not_called()
        self.assertEqual(result, {})

    def test_fetch_kev_writes_cache_and_returns_cve_set(self) -> None:
        payload = {"vulnerabilities": [{"cveID": "CVE-2021-44228"}, {"cveID": "CVE-2021-45046"}]}
        with patch("urllib.request.urlopen", return_value=_FakeResponse(payload)):
            result = fetch_kev(cache_dir=self.cache_dir)
        self.assertEqual(result, {"CVE-2021-44228", "CVE-2021-45046"})
        self.assertTrue((self.cache_dir / "kev.json").exists())

    def test_fetch_kev_falls_back_to_cache_on_network_error(self) -> None:
        payload = {"vulnerabilities": [{"cveID": "CVE-2021-44228"}]}
        with patch("urllib.request.urlopen", return_value=_FakeResponse(payload)):
            fetch_kev(cache_dir=self.cache_dir, ttl_hours=0.0)

        with patch("urllib.request.urlopen", side_effect=urllib.error.URLError("boom")):
            result = fetch_kev(cache_dir=self.cache_dir, ttl_hours=0.0)

        self.assertEqual(result, {"CVE-2021-44228"})

    def test_fetch_kev_returns_empty_set_when_no_cache_and_offline(self) -> None:
        os.environ["DEVSEC_THREAT_INTEL_OFFLINE"] = "1"
        result = fetch_kev(cache_dir=self.cache_dir)
        self.assertEqual(result, set())


@unittest.skipUnless(
    os.environ.get("DEVSEC_RUN_LIVE_NETWORK_TESTS") == "1",
    "opt-in live network test; set DEVSEC_RUN_LIVE_NETWORK_TESTS=1 to run",
)
class LiveThreatIntelTests(unittest.TestCase):
    """Real, non-mocked network calls against stable public feeds.

    Log4Shell (CVE-2021-44228) is used as a fixture because it is
    permanently present in both the EPSS and CISA KEV datasets.
    """

    def test_log4shell_has_epss_score_and_is_kev_listed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cache_dir = Path(tmp)
            epss = fetch_epss(["CVE-2021-44228"], cache_dir=cache_dir)
            kev = fetch_kev(cache_dir=cache_dir)

        self.assertIn("CVE-2021-44228", epss)
        self.assertTrue(0.0 <= epss["CVE-2021-44228"]["epss"] <= 1.0)
        self.assertIn("CVE-2021-44228", kev)


if __name__ == "__main__":
    unittest.main()
