#!/usr/bin/env python3
"""Export normalized JSON and SARIF v2.1.0 reports from parrot-recon scan artifacts."""

from __future__ import annotations

import argparse
import csv
import glob
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*[mGKHF]")
NUCLEI_LINE_RE = re.compile(r"^\[([^\]]+)\]\s+\[([^\]]+)\]\s+\[([^\]]+)\]\s+(\S+)(?:\s+(.*))?$")
NMAP_PORT_RE = re.compile(r"^(\d+)/(tcp|udp)\s+open\s+(\S+)(?:\s+(.*))?$")

VALID_SEVERITIES = ("critical", "high", "medium", "low", "info")
SARIF_LEVEL_MAP = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}

NIKTO_META_PREFIXES = (
    "Target IP:",
    "Target Hostname:",
    "Target Port:",
    "SSL Info:",
    "Start Time:",
    "End Time:",
    "1 host(s) tested",
)


def strip_ansi(text: str) -> str:
    """Remove ANSI escape sequences from tool output."""
    return ANSI_ESCAPE_RE.sub("", text)


def normalize_severity(raw: str) -> str:
    """Normalize arbitrary severity strings to standard levels."""
    val = raw.strip().lower()
    if val in VALID_SEVERITIES:
        return val
    if val in ("crit",):
        return "critical"
    if val in ("warn", "warning"):
        return "medium"
    if val in ("informational", "note", "unknown", ""):
        return "info"
    return "info"


def read_lines(path: Path) -> list[str]:
    """Read non-empty stripped lines from a text file, or return [] if missing."""
    if not path.is_file():
        return []
    with path.open("r", encoding="utf-8", errors="replace") as fh:
        return [strip_ansi(line).strip() for line in fh if line.strip()]


def unique_preserve_order(items: list[str]) -> list[str]:
    """Return unique strings while preserving first-seen order."""
    seen: set[str] = set()
    result: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            result.append(item)
    return result


def parse_nuclei(path: Path) -> list[dict[str, str]]:
    """Parse nuclei-<domain>.txt findings."""
    findings: list[dict[str, str]] = []
    for line in read_lines(path):
        match = NUCLEI_LINE_RE.match(line)
        if match:
            template_id, protocol, severity, target, extra = match.groups()
            sev = normalize_severity(severity)
            detail = f"template={template_id} protocol={protocol}"
            if extra:
                detail = f"{detail} {extra.strip()}"
            findings.append(
                {
                    "tool": "nuclei",
                    "severity": sev,
                    "title": f"Nuclei: {template_id}",
                    "target": target,
                    "detail": detail,
                }
            )
    return findings


def parse_takeover(path: Path, domain: str) -> list[dict[str, str]]:
    """Parse takeover-<domain>.txt (subzy output) for vulnerable subdomains."""
    findings: list[dict[str, str]] = []
    for line in read_lines(path):
        upper = line.upper()
        if "VULNERABLE" not in upper or "NOT VULNERABLE" in upper:
            continue
        # Typical subzy format: "[ VULNERABLE ] - sub.example.com [ Provider ]"
        target = domain
        tokens = re.findall(r"[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}", line)
        if tokens:
            target = tokens[0]
        findings.append(
            {
                "tool": "subzy",
                "severity": "high",
                "title": "Potential Subdomain Takeover",
                "target": target,
                "detail": line,
            }
        )
    return findings


def parse_cors_csv(path: Path, domain: str) -> list[dict[str, str]]:
    """Parse <domain>-cors.csv produced by cors_scanner.py."""
    if not path.is_file():
        return []
    findings: list[dict[str, str]] = []
    with path.open("r", encoding="utf-8", errors="replace", newline="") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            url = (row.get("URL") or "").strip() or domain
            origin = (row.get("Origin") or "").strip()
            acao = (row.get("ACAO") or "").strip()
            acac = (row.get("ACAC") or "").strip()
            if not any([origin, acao, acac]):
                continue
            acac_true = acac.lower() == "true"
            reflected_or_wildcard = acao in (origin, "*", "null")
            severity = "high" if (acac_true and reflected_or_wildcard) else "medium"
            detail = f"Origin={origin} ACAO={acao} ACAC={acac}"
            findings.append(
                {
                    "tool": "cors_scanner",
                    "severity": severity,
                    "title": "CORS Misconfiguration",
                    "target": url,
                    "detail": detail,
                }
            )
    return findings


def parse_shcheck(path: Path, domain: str) -> list[dict[str, str]]:
    """Parse <domain>-shcheck.txt for missing security headers."""
    findings: list[dict[str, str]] = []
    current_target = domain
    for line in read_lines(path):
        if "Analyzing headers of" in line:
            parts = line.split("Analyzing headers of", 1)
            candidate = parts[1].strip().rstrip(".")
            if candidate:
                current_target = candidate
            continue
        if "Missing security header:" in line:
            header = line.split("Missing security header:", 1)[1].strip()
            findings.append(
                {
                    "tool": "shcheck",
                    "severity": "low",
                    "title": f"Missing Security Header: {header}",
                    "target": current_target,
                    "detail": f"Security header '{header}' is not set on {current_target}",
                }
            )
    return findings


def parse_api_authcheck(path: Path, domain: str) -> list[dict[str, str]]:
    """Parse <domain>-api-authcheck.txt for unauthenticated HTTP 200 endpoints."""
    findings: list[dict[str, str]] = []
    last_url = domain
    for line in read_lines(path):
        if " - " in line and not line.startswith("[-]"):
            url_part = line.split(" - ", 1)[0].strip()
            if url_part:
                last_url = url_part
        if "unauthenticated 200" in line.lower():
            findings.append(
                {
                    "tool": "api-authcheck",
                    "severity": "high",
                    "title": "Unauthenticated API Endpoint (HTTP 200)",
                    "target": last_url,
                    "detail": line,
                }
            )
    return findings


def parse_nikto_file(path: Path, default_target: str) -> list[dict[str, str]]:
    """Parse a nikto text report file."""
    findings: list[dict[str, str]] = []
    target = default_target
    for line in read_lines(path):
        if not line.startswith("+ "):
            continue
        body = line[2:].strip()
        if body.startswith("Target Hostname:"):
            host = body.split(":", 1)[1].strip()
            if host:
                target = host
            continue
        if any(body.startswith(prefix) for prefix in NIKTO_META_PREFIXES):
            continue
        if body.startswith("No web server found") or body.startswith("0 host(s) tested"):
            continue
        lower = body.lower()
        if "cve-" in lower or "osvdb-" in lower or "remote code" in lower:
            severity = "medium"
        elif "missing" in lower or "header" in lower or "x-frame-options" in lower:
            severity = "low"
        else:
            severity = "info"
        title = body[:80] + ("..." if len(body) > 80 else "")
        findings.append(
            {
                "tool": "nikto",
                "severity": severity,
                "title": f"Nikto: {title}",
                "target": target,
                "detail": body,
            }
        )
    return findings


def parse_open_ports(results_dir: Path, domain: str) -> list[dict[str, Any]]:
    """Parse open ports from <domain>-tcp-scan.nmap and <domain>-naabu.txt."""
    ports: list[dict[str, Any]] = []
    seen: set[tuple[int, str]] = set()

    nmap_path = results_dir / f"{domain}-tcp-scan.nmap"
    for line in read_lines(nmap_path):
        match = NMAP_PORT_RE.match(line)
        if match:
            port_num = int(match.group(1))
            proto = match.group(2)
            service = match.group(3)
            detail = (match.group(4) or "").strip()
            key = (port_num, proto)
            if key not in seen:
                seen.add(key)
                ports.append(
                    {
                        "port": port_num,
                        "protocol": proto,
                        "service": service,
                        "detail": detail,
                        "source": "nmap",
                    }
                )

    naabu_path = results_dir / f"{domain}-naabu.txt"
    for line in read_lines(naabu_path):
        if ":" in line:
            port_str = line.rsplit(":", 1)[1].strip()
        else:
            port_str = line.strip()
        if port_str.isdigit():
            port_num = int(port_str)
            key = (port_num, "tcp")
            if key not in seen:
                seen.add(key)
                ports.append(
                    {
                        "port": port_num,
                        "protocol": "tcp",
                        "service": "",
                        "detail": "",
                        "source": "naabu",
                    }
                )

    return ports


def build_sarif(domain: str, findings: list[dict[str, str]]) -> dict[str, Any]:
    """Build a valid SARIF v2.1.0 document from normalized findings."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for finding in findings:
        tool = finding["tool"]
        severity = finding["severity"]
        title = finding["title"]
        target = finding["target"]
        detail = finding["detail"]

        slug = re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")[:64] or "finding"
        rule_id = f"{tool}/{slug}"
        level = SARIF_LEVEL_MAP.get(severity, "note")

        if rule_id not in rules_by_id:
            rules_by_id[rule_id] = {
                "id": rule_id,
                "name": title,
                "shortDescription": {"text": title},
                "defaultConfiguration": {"level": level},
                "properties": {"tool": tool, "severity": severity},
            }

        results.append(
            {
                "ruleId": rule_id,
                "level": level,
                "message": {"text": f"[{tool}] {title}: {detail}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": target or domain}
                        }
                    }
                ],
                "properties": {
                    "tool": tool,
                    "severity": severity,
                    "target": target,
                },
            }
        )

    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "parrot-recon",
                        "informationUri": "https://github.com/parrotboi/parrot-recon",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def export_reports(domain: str, results_dir: Path) -> tuple[Path, Path]:
    """Aggregate scan artifacts for domain and write JSON and SARIF reports."""
    results_dir.mkdir(parents=True, exist_ok=True)

    subdomains = unique_preserve_order(read_lines(results_dir / f"subdomains-{domain}.txt"))
    httpx_lines = read_lines(results_dir / f"{domain}-httpx.txt")
    live_urls = unique_preserve_order([line.split()[0] for line in httpx_lines if line.split()])
    crawl_urls = unique_preserve_order(read_lines(results_dir / f"{domain}-crawl-urls.txt"))
    open_ports = parse_open_ports(results_dir, domain)

    findings: list[dict[str, str]] = []
    findings.extend(parse_nuclei(results_dir / f"nuclei-{domain}.txt"))
    findings.extend(parse_takeover(results_dir / f"takeover-{domain}.txt", domain))
    findings.extend(parse_cors_csv(results_dir / f"{domain}-cors.csv", domain))
    findings.extend(parse_shcheck(results_dir / f"{domain}-shcheck.txt", domain))
    findings.extend(parse_api_authcheck(results_dir / f"{domain}-api-authcheck.txt", domain))

    nikto_files: list[Path] = []
    main_nikto = results_dir / f"nikto-{domain}.txt"
    if main_nikto.is_file():
        nikto_files.append(main_nikto)
    for api_nikto in sorted(glob.glob(str(results_dir / "nikto-api-*.txt"))):
        nikto_files.append(Path(api_nikto))
    for nikto_path in nikto_files:
        findings.extend(parse_nikto_file(nikto_path, domain))

    by_severity = {sev: 0 for sev in VALID_SEVERITIES}
    for finding in findings:
        sev = finding["severity"]
        by_severity[sev] = by_severity.get(sev, 0) + 1

    json_report = {
        "target": domain,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": {
            "total_findings": len(findings),
            "by_severity": by_severity,
            "subdomains_count": len(subdomains),
            "live_urls_count": len(live_urls),
            "open_ports_count": len(open_ports),
            "crawl_urls_count": len(crawl_urls),
        },
        "assets": {
            "subdomains": subdomains,
            "live_urls": live_urls,
            "open_ports": open_ports,
        },
        "findings": findings,
    }

    sarif_report = build_sarif(domain, findings)

    json_out = results_dir / f"{domain}-findings.json"
    sarif_out = results_dir / f"{domain}-findings.sarif"

    with json_out.open("w", encoding="utf-8") as fh:
        json.dump(json_report, fh, indent=2)
        fh.write("\n")

    with sarif_out.open("w", encoding="utf-8") as fh:
        json.dump(sarif_report, fh, indent=2)
        fh.write("\n")

    return json_out, sarif_out


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Export parrot-recon scan artifacts to JSON and SARIF v2.1.0."
    )
    parser.add_argument("--domain", required=True, help="Target domain name.")
    parser.add_argument(
        "--results-dir",
        default="results/",
        help="Directory containing scan artifacts (default: results/).",
    )
    args = parser.parse_args()

    json_out, sarif_out = export_reports(args.domain, Path(args.results_dir))
    print(f"Wrote JSON report: {json_out}")
    print(f"Wrote SARIF report: {sarif_out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
