"""Simple vulnerability scanner for basic web and network checks.

Checks included:
- Open TCP ports on a host
- Common HTTP security headers on a web target
- Outdated Python packages in the current environment
- A plain-text and JSON report

This is intentionally lightweight for learning purposes and should not be
treated as a full security assessment tool.
"""

from __future__ import annotations

import argparse
import json
import socket
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable
from urllib.error import URLError, HTTPError
from urllib.request import Request, urlopen


COMMON_PORTS = [
    21,
    22,
    23,
    25,
    53,
    80,
    110,
    143,
    443,
    445,
    3306,
    3389,
    5432,
    5900,
    8080,
]

SECURITY_HEADERS = {
    "strict-transport-security": "HSTS",
    "content-security-policy": "CSP",
    "x-frame-options": "X-Frame-Options",
    "x-content-type-options": "X-Content-Type-Options",
    "referrer-policy": "Referrer-Policy",
    "permissions-policy": "Permissions-Policy",
}


@dataclass
class Finding:
    category: str
    severity: str
    title: str
    details: str


def scan_port(host: str, port: int, timeout: float = 0.5) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        return sock.connect_ex((host, port)) == 0


def scan_open_ports(host: str, ports: Iterable[int]) -> list[int]:
    open_ports: list[int] = []
    with ThreadPoolExecutor(max_workers=32) as executor:
        futures = {executor.submit(scan_port, host, port): port for port in ports}
        for future in as_completed(futures):
            port = futures[future]
            try:
                if future.result():
                    open_ports.append(port)
            except OSError:
                continue
    return sorted(open_ports)


def inspect_http_headers(url: str) -> tuple[dict[str, str], list[Finding]]:
    findings: list[Finding] = []
    request = Request(url, headers={"User-Agent": "SimpleVulnScanner/1.0"})

    try:
        with urlopen(request, timeout=5) as response:
            headers = {key.lower(): value for key, value in response.headers.items()}
    except HTTPError as exc:
        return {}, [
            Finding(
                category="web",
                severity="medium",
                title="HTTP error while checking headers",
                details=f"The target returned HTTP {exc.code}.",
            )
        ]
    except URLError as exc:
        return {}, [
            Finding(
                category="web",
                severity="high",
                title="Unable to reach web target",
                details=str(exc.reason),
            )
        ]

    missing_headers = [label for header, label in SECURITY_HEADERS.items() if header not in headers]
    if missing_headers:
        findings.append(
            Finding(
                category="web",
                severity="medium",
                title="Missing common security headers",
                details=f"Missing: {', '.join(missing_headers)}",
            )
        )

    server_header = headers.get("server")
    if server_header:
        findings.append(
            Finding(
                category="web",
                severity="low",
                title="Server header exposed",
                details=f"The response exposes: {server_header}",
            )
        )

    return headers, findings


def scan_outdated_packages() -> list[Finding]:
    try:
        result = subprocess.run(
            [sys.executable, "-m", "pip", "list", "--outdated", "--format=json"],
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        return [
            Finding(
                category="packages",
                severity="low",
                title="Unable to check package versions",
                details=str(exc),
            )
        ]

    if result.returncode != 0:
        return [
            Finding(
                category="packages",
                severity="low",
                title="pip version check failed",
                details=result.stderr.strip() or result.stdout.strip() or "Unknown pip error",
            )
        ]

    try:
        outdated_packages = json.loads(result.stdout or "[]")
    except json.JSONDecodeError:
        return [
            Finding(
                category="packages",
                severity="low",
                title="Unable to parse pip output",
                details="pip returned an unexpected response.",
            )
        ]

    findings: list[Finding] = []
    for package in outdated_packages[:20]:
        findings.append(
            Finding(
                category="packages",
                severity="medium",
                title=f"Outdated package: {package.get('name', 'unknown')}",
                details=f"Installed {package.get('version', '?')}, latest {package.get('latest_version', '?')}",
            )
        )

    if len(outdated_packages) > 20:
        findings.append(
            Finding(
                category="packages",
                severity="low",
                title="Additional outdated packages omitted",
                details=f"{len(outdated_packages) - 20} more packages were not shown.",
            )
        )

    return findings


def build_report(target: str, open_ports: list[int], headers: dict[str, str], findings: list[Finding]) -> dict:
    severity_counts: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for finding in findings:
        severity_counts[finding.severity] = severity_counts.get(finding.severity, 0) + 1

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "target": target,
        "open_ports": open_ports,
        "response_headers": headers,
        "severity_counts": severity_counts,
        "findings": [asdict(finding) for finding in findings],
    }


def render_text_report(report: dict) -> str:
    lines = [
        "Vulnerability Scan Report",
        f"Generated: {report['generated_at']}",
        f"Target: {report['target']}",
        "",
        f"Open ports: {', '.join(map(str, report['open_ports'])) if report['open_ports'] else 'None found'}",
        "",
        "Severity summary:",
    ]

    for level, count in report["severity_counts"].items():
        lines.append(f"- {level.title()}: {count}")

    lines.append("")
    lines.append("Findings:")
    if not report["findings"]:
        lines.append("- No issues detected by the available checks.")
    else:
        for finding in report["findings"]:
            lines.append(f"- [{finding['severity'].upper()}] {finding['title']} ({finding['category']}): {finding['details']}")

    return "\n".join(lines) + "\n"


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Simple vulnerability scanner for basic web and network checks.")
    parser.add_argument("target", help="Host or URL to scan, for example 127.0.0.1 or https://example.com")
    parser.add_argument("--ports", default=",".join(map(str, COMMON_PORTS)), help="Comma-separated list of ports to scan")
    parser.add_argument("--report", default="vulnerability_report", help="Base name for the output report files")
    return parser.parse_args()


def scan_target(target: str, ports: Iterable[int]) -> dict:
    open_ports: list[int] = []
    headers: dict[str, str] = {}
    findings: list[Finding] = []

    if target.startswith(("http://", "https://")):
        headers, web_findings = inspect_http_headers(target)
        findings.extend(web_findings)
        host = target.split("//", 1)[1].split("/", 1)[0].split(":", 1)[0]
        open_ports = scan_open_ports(host, ports)
    else:
        open_ports = scan_open_ports(target, ports)

    for port in open_ports:
        findings.append(
            Finding(
                category="network",
                severity="low",
                title=f"Open port detected: {port}",
                details="Review whether the service is required and properly configured.",
            )
        )

    findings.extend(scan_outdated_packages())
    return build_report(target, open_ports, headers, findings)


def main() -> int:
    args = parse_args()
    target = args.target.strip()
    ports = [int(value) for value in args.ports.split(",") if value.strip()]

    report = scan_target(target, ports)
    report_base = Path(args.report)
    json_path = report_base.with_suffix(".json")
    txt_path = report_base.with_suffix(".txt")

    json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    txt_path.write_text(render_text_report(report), encoding="utf-8")

    print(render_text_report(report))
    print(f"Saved reports to {json_path} and {txt_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())