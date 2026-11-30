from __future__ import annotations

import socket
import ssl
import unittest
import urllib.error
from unittest.mock import MagicMock, patch

from devsec_platform.plugins import easm_checks
from devsec_platform.plugins.builtin import EASMPlugin
from devsec_platform.schemas import ScanRequest, ScanTarget


class DnsResolutionTests(unittest.TestCase):
    @patch("devsec_platform.plugins.easm_checks.socket.getaddrinfo")
    def test_resolved_domain_yields_info_finding(self, mock_getaddrinfo) -> None:
        mock_getaddrinfo.return_value = [(socket.AF_INET, None, None, "", ("93.184.216.34", 0))]
        findings = easm_checks.check_dns_resolution("example.com", timeout=1.0)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "easm.dns.resolved")
        self.assertEqual(findings[0].severity, "INFO")

    @patch("devsec_platform.plugins.easm_checks.socket.getaddrinfo")
    def test_unresolvable_domain_yields_low_finding(self, mock_getaddrinfo) -> None:
        mock_getaddrinfo.side_effect = socket.gaierror("name or service not known")
        findings = easm_checks.check_dns_resolution("does-not-exist.invalid", timeout=1.0)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "easm.dns.unresolvable")
        self.assertEqual(findings[0].severity, "LOW")


class TlsCertificateTests(unittest.TestCase):
    def _mock_cert_chain(self, not_after: str):
        tls_sock = MagicMock()
        tls_sock.getpeercert.return_value = {"notAfter": not_after}
        tls_sock.__enter__.return_value = tls_sock
        tls_sock.__exit__.return_value = False

        context = MagicMock()
        context.wrap_socket.return_value = tls_sock
        return context

    @patch("devsec_platform.plugins.easm_checks.socket.create_connection")
    @patch("devsec_platform.plugins.easm_checks.ssl.create_default_context")
    def test_expired_certificate_flagged_medium(self, mock_context_factory, mock_create_connection) -> None:
        mock_context_factory.return_value = self._mock_cert_chain("Jan 1 00:00:00 2020 GMT")
        mock_create_connection.return_value.__enter__.return_value = MagicMock()

        findings = easm_checks.check_tls_certificate("example.com", timeout=1.0)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "easm.tls.certificate_expired")
        self.assertEqual(findings[0].severity, "MEDIUM")

    @patch("devsec_platform.plugins.easm_checks.socket.create_connection")
    @patch("devsec_platform.plugins.easm_checks.ssl.create_default_context")
    def test_far_future_certificate_is_informational(self, mock_context_factory, mock_create_connection) -> None:
        mock_context_factory.return_value = self._mock_cert_chain("Jan 1 00:00:00 2099 GMT")
        mock_create_connection.return_value.__enter__.return_value = MagicMock()

        findings = easm_checks.check_tls_certificate("example.com", timeout=1.0)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "easm.tls.certificate_valid")
        self.assertEqual(findings[0].severity, "INFO")

    @patch("devsec_platform.plugins.easm_checks.socket.create_connection")
    @patch("devsec_platform.plugins.easm_checks.ssl.create_default_context")
    def test_verification_failure_flagged_medium(self, mock_context_factory, mock_create_connection) -> None:
        mock_create_connection.return_value.__enter__.return_value = MagicMock()
        context = MagicMock()
        context.wrap_socket.side_effect = ssl.SSLCertVerificationError("self-signed certificate")
        mock_context_factory.return_value = context

        findings = easm_checks.check_tls_certificate("example.com", timeout=1.0)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "easm.tls.verification_failed")
        self.assertEqual(findings[0].severity, "MEDIUM")

    @patch("devsec_platform.plugins.easm_checks.socket.create_connection")
    def test_unreachable_host_is_informational(self, mock_create_connection) -> None:
        mock_create_connection.side_effect = socket.timeout("timed out")
        findings = easm_checks.check_tls_certificate("example.com", timeout=1.0)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "easm.tls.unreachable")
        self.assertEqual(findings[0].severity, "INFO")


class OpenPortsTests(unittest.TestCase):
    @patch("devsec_platform.plugins.easm_checks.socket.socket")
    def test_open_redis_port_flagged_high(self, mock_socket_cls) -> None:
        def factory(*args, **kwargs):
            sock = MagicMock()

            def connect_ex(addr):
                _, port = addr
                return 0 if port == 6379 else 1

            sock.connect_ex.side_effect = connect_ex
            return sock

        mock_socket_cls.side_effect = factory

        findings = easm_checks.check_open_ports("example.com", timeout=1.0)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "easm.port.open.6379")
        self.assertEqual(findings[0].severity, "HIGH")

    @patch("devsec_platform.plugins.easm_checks.socket.socket")
    def test_all_ports_closed_yields_no_findings(self, mock_socket_cls) -> None:
        def factory(*args, **kwargs):
            sock = MagicMock()
            sock.connect_ex.return_value = 1
            return sock

        mock_socket_cls.side_effect = factory
        findings = easm_checks.check_open_ports("example.com", timeout=1.0)
        self.assertEqual(findings, [])


class SecurityHeadersTests(unittest.TestCase):
    @patch("devsec_platform.plugins.easm_checks.urllib.request.urlopen")
    def test_missing_headers_are_flagged(self, mock_urlopen) -> None:
        response = MagicMock()
        response.getheaders.return_value = [("Content-Type", "text/html")]
        response.__enter__.return_value = response
        response.__exit__.return_value = False
        mock_urlopen.return_value = response

        findings = easm_checks.check_security_headers("example.com", timeout=1.0)
        rule_ids = {f.rule_id for f in findings}
        self.assertIn("easm.http.missing_header.strict_transport_security", rule_ids)
        self.assertIn("easm.http.missing_header.x_frame_options", rule_ids)
        self.assertIn("easm.http.missing_header.content_security_policy", rule_ids)

    @patch("devsec_platform.plugins.easm_checks.urllib.request.urlopen")
    def test_all_headers_present_yields_no_findings(self, mock_urlopen) -> None:
        response = MagicMock()
        response.getheaders.return_value = [
            ("Strict-Transport-Security", "max-age=63072000"),
            ("X-Frame-Options", "DENY"),
            ("Content-Security-Policy", "default-src 'self'"),
        ]
        response.__enter__.return_value = response
        response.__exit__.return_value = False
        mock_urlopen.return_value = response

        findings = easm_checks.check_security_headers("example.com", timeout=1.0)
        self.assertEqual(findings, [])

    @patch("devsec_platform.plugins.easm_checks.urllib.request.urlopen")
    def test_unreachable_host_is_informational(self, mock_urlopen) -> None:
        mock_urlopen.side_effect = urllib.error.URLError("no route to host")
        findings = easm_checks.check_security_headers("example.com", timeout=1.0)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "easm.http.unreachable")


class EASMPluginTests(unittest.TestCase):
    def _request(self, easm_domains=None, runtime_url=None) -> ScanRequest:
        context = {}
        if easm_domains is not None:
            context["easm_domains"] = easm_domains
        return ScanRequest(
            event_type="deploy",
            target=ScanTarget(repo_url=".", runtime_url=runtime_url),
            actor="tester",
            roles=["developer"],
            context=context,
        )

    def test_no_domains_and_no_runtime_url_yields_no_findings(self) -> None:
        plugin = EASMPlugin()
        self.assertEqual(plugin.run(self._request()), [])

    @patch("devsec_platform.plugins.builtin.run_easm_checks")
    def test_runtime_url_hostname_is_included(self, mock_run_checks) -> None:
        mock_run_checks.return_value = []
        plugin = EASMPlugin()
        plugin.run(self._request(runtime_url="https://app.example.com/path"))
        mock_run_checks.assert_called_once_with("app.example.com")

    @patch("devsec_platform.plugins.builtin.run_easm_checks")
    def test_domains_beyond_cap_are_truncated(self, mock_run_checks) -> None:
        mock_run_checks.return_value = []
        plugin = EASMPlugin()
        domains = [f"host{i}.example.com" for i in range(10)]
        with patch("devsec_platform.plugins.builtin.max_domains", return_value=3):
            plugin.run(self._request(easm_domains=domains))
        self.assertEqual(mock_run_checks.call_count, 3)
        called_domains = [call.args[0] for call in mock_run_checks.call_args_list]
        self.assertEqual(called_domains, domains[:3])

    @patch("devsec_platform.plugins.builtin.run_easm_checks")
    def test_explicit_domains_never_derived_from_repo_url(self, mock_run_checks) -> None:
        mock_run_checks.return_value = []
        plugin = EASMPlugin()
        plugin.run(self._request(easm_domains=["caller-supplied.example.com"]))
        mock_run_checks.assert_called_once_with("caller-supplied.example.com")


if __name__ == "__main__":
    unittest.main()
