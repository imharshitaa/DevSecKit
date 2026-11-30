from __future__ import annotations

import os
import socket
import ssl
import urllib.error
import urllib.request
from datetime import datetime, timezone

from devsec_platform.schemas import Finding

# Fixed, curated set -- deliberately not derived from any port scan/discovery.
# (port -> (service name, severity if found open)).
CURATED_PORTS = {
    21: ("ftp", "HIGH"),
    22: ("ssh", "INFO"),
    23: ("telnet", "HIGH"),
    25: ("smtp", "MEDIUM"),
    3306: ("mysql", "HIGH"),
    3389: ("rdp", "HIGH"),
    5432: ("postgresql", "HIGH"),
    6379: ("redis", "HIGH"),
    9200: ("elasticsearch", "HIGH"),
    27017: ("mongodb", "HIGH"),
}

SECURITY_HEADERS = {
    "Strict-Transport-Security": "MEDIUM",
    "X-Frame-Options": "LOW",
    "Content-Security-Policy": "MEDIUM",
}


def max_domains() -> int:
    try:
        return max(0, int(os.environ.get("DEVSEC_EASM_MAX_DOMAINS", "5")))
    except ValueError:
        return 5


def _timeout_seconds() -> float:
    try:
        return float(os.environ.get("DEVSEC_EASM_TIMEOUT_SECONDS", "5"))
    except ValueError:
        return 5.0


def _finding(domain: str, rule_id: str, title: str, severity: str, evidence: str, remediation: str) -> Finding:
    return Finding(
        plugin_type="easm",
        tool="devsec-easm",
        rule_id=rule_id,
        title=title,
        severity=severity,
        confidence="HIGH",
        file_path=domain,
        line=None,
        evidence=evidence,
        remediation=remediation,
        tags={"domain": domain},
    )


def check_dns_resolution(domain: str, timeout: float | None = None) -> list[Finding]:
    """Passive: a single DNS lookup, nothing sent to the host itself."""
    timeout = _timeout_seconds() if timeout is None else timeout
    old_timeout = socket.getdefaulttimeout()
    socket.setdefaulttimeout(timeout)
    try:
        infos = socket.getaddrinfo(domain, None)
        addresses = sorted({info[4][0] for info in infos})
        return [
            _finding(
                domain,
                "easm.dns.resolved",
                f"{domain} resolves to {len(addresses)} address(es)",
                "INFO",
                ", ".join(addresses),
                "No action required; informational.",
            )
        ]
    except (socket.gaierror, socket.timeout, OSError) as exc:
        return [
            _finding(
                domain,
                "easm.dns.unresolvable",
                f"{domain} could not be resolved",
                "LOW",
                str(exc),
                "Verify DNS configuration if this domain is expected to be live.",
            )
        ]
    finally:
        socket.setdefaulttimeout(old_timeout)


def check_tls_certificate(domain: str, timeout: float | None = None) -> list[Finding]:
    """Passive: a single TLS handshake to read the certificate, no payload sent."""
    timeout = _timeout_seconds() if timeout is None else timeout
    context = ssl.create_default_context()
    try:
        with socket.create_connection((domain, 443), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as tls_sock:
                cert = tls_sock.getpeercert()
    except ssl.SSLCertVerificationError as exc:
        return [
            _finding(
                domain,
                "easm.tls.verification_failed",
                f"TLS certificate verification failed for {domain}",
                "MEDIUM",
                str(exc),
                "Install a valid, trusted TLS certificate.",
            )
        ]
    except (socket.timeout, socket.gaierror, ConnectionRefusedError, OSError, ssl.SSLError) as exc:
        return [
            _finding(
                domain,
                "easm.tls.unreachable",
                f"Could not establish a TLS connection to {domain}:443",
                "INFO",
                str(exc),
                "Confirm the host serves HTTPS on port 443 if this is expected.",
            )
        ]

    not_after = (cert or {}).get("notAfter")
    if not not_after:
        return []
    try:
        expires_at = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
    except ValueError:
        return []

    days_left = (expires_at - datetime.now(timezone.utc)).total_seconds() / 86400.0
    if days_left < 0:
        return [
            _finding(
                domain,
                "easm.tls.certificate_expired",
                f"TLS certificate for {domain} expired {abs(days_left):.0f} day(s) ago",
                "MEDIUM",
                f"notAfter={not_after}",
                "Renew the TLS certificate immediately.",
            )
        ]
    if days_left <= 30:
        return [
            _finding(
                domain,
                "easm.tls.certificate_expiring_soon",
                f"TLS certificate for {domain} expires in {days_left:.0f} day(s)",
                "MEDIUM",
                f"notAfter={not_after}",
                "Renew the TLS certificate before it expires.",
            )
        ]
    return [
        _finding(
            domain,
            "easm.tls.certificate_valid",
            f"TLS certificate for {domain} is valid for {days_left:.0f} more day(s)",
            "INFO",
            f"notAfter={not_after}",
            "No action required.",
        )
    ]


def check_open_ports(domain: str, timeout: float | None = None) -> list[Finding]:
    """Passive: TCP connect-only probe (connect_ex), no banner grab or payload."""
    base_timeout = _timeout_seconds() if timeout is None else timeout
    per_port_timeout = min(2.0, max(1.0, base_timeout))
    findings: list[Finding] = []
    for port, (service, severity) in sorted(CURATED_PORTS.items()):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(per_port_timeout)
        try:
            result = sock.connect_ex((domain, port))
            if result == 0:
                findings.append(
                    _finding(
                        domain,
                        f"easm.port.open.{port}",
                        f"Port {port} ({service}) is open on {domain}",
                        severity,
                        f"TCP connect to {domain}:{port} succeeded",
                        f"Restrict public access to {service} (port {port}) unless intentionally exposed.",
                    )
                )
        except (socket.gaierror, OSError):
            pass
        finally:
            sock.close()
    return findings


def check_security_headers(domain: str, timeout: float | None = None) -> list[Finding]:
    """Passive: a single GET request, same as a browser would send."""
    timeout = _timeout_seconds() if timeout is None else timeout
    headers: dict[str, str] | None = None
    for scheme in ("https", "http"):
        url = f"{scheme}://{domain}/"
        try:
            req = urllib.request.Request(url, method="GET", headers={"User-Agent": "DevSecKit-EASM/1.0"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                headers = dict(resp.getheaders())
            break
        except (urllib.error.URLError, OSError, ValueError):
            continue

    if headers is None:
        return [
            _finding(
                domain,
                "easm.http.unreachable",
                f"Could not reach {domain} over HTTP(S)",
                "INFO",
                "GET request failed for both https:// and http://",
                "Confirm the host serves HTTP(S) if this is expected.",
            )
        ]

    lower_keys = {k.lower() for k in headers}
    findings: list[Finding] = []
    for header_name, severity in SECURITY_HEADERS.items():
        if header_name.lower() not in lower_keys:
            findings.append(
                _finding(
                    domain,
                    f"easm.http.missing_header.{header_name.lower().replace('-', '_')}",
                    f"{domain} is missing the {header_name} security header",
                    severity,
                    f"Response headers present: {sorted(headers.keys())}",
                    f"Add the {header_name} response header.",
                )
            )
    return findings


CHECKS = (check_dns_resolution, check_tls_certificate, check_open_ports, check_security_headers)


def run_easm_checks(domain: str) -> list[Finding]:
    timeout = _timeout_seconds()
    findings: list[Finding] = []
    for check in CHECKS:
        try:
            findings.extend(check(domain, timeout))
        except Exception as exc:
            findings.append(
                _finding(
                    domain,
                    f"easm.{check.__name__}.error",
                    f"{check.__name__} failed unexpectedly for {domain}",
                    "INFO",
                    str(exc),
                    "No action required; this check could not complete.",
                )
            )
    return findings
