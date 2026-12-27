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


def parse_cloud_json(path: Path, domain: str) -> list[dict[str, str]]:
    """Parse <domain>-cloud.json for PUBLIC/LISTABLE cloud storage buckets."""
    if not path.is_file():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError):
        return []
    findings: list[dict[str, str]] = []
    for entry in data.get("buckets", []):
        if not isinstance(entry, dict):
            continue
        classification = str(entry.get("classification") or "").upper()
        if classification != "PUBLIC/LISTABLE":
            continue
        provider = str(entry.get("provider") or "Cloud Storage")
        bucket = str(entry.get("bucket") or "")
        url = str(entry.get("url") or domain)
        status_code = entry.get("status_code", 200)
        findings.append(
            {
                "tool": "cloud_recon",
                "severity": "high",
                "title": f"Publicly Listable {provider} Bucket: {bucket}" if bucket else f"Publicly Listable {provider} Bucket",
                "target": url,
                "detail": f"provider={provider} bucket={bucket} status={status_code} classification={classification}",
            }
        )
    return findings


def parse_secrets_json(path: Path, domain: str) -> list[dict[str, str]]:
    """Parse <domain>-secrets.json for masked JS/endpoint secret findings."""
    if not path.is_file():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError):
        return []
    findings: list[dict[str, str]] = []
    for entry in data.get("findings", []):
        if not isinstance(entry, dict):
            continue
        secret_type = str(entry.get("type") or "Secret")
        url = str(entry.get("url") or domain)
        masked = str(entry.get("masked_value") or "")
        status_code = entry.get("status_code", 200)
        severity = "critical" if secret_type == "Private Key" else "high"
        findings.append(
            {
                "tool": "secrets_and_api",
                "severity": severity,
                "title": f"Exposed {secret_type} in JS/Endpoint",
                "target": url,
                "detail": f"type={secret_type} masked={masked} status={status_code}",
            }
        )
    return findings


def parse_api_ai_json(path: Path, domain: str) -> list[dict[str, str]]:
    """Parse <domain>-api-ai.json for GraphQL, OpenAPI, and AI/LLM/MCP findings."""
    if not path.is_file():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError):
        return []
    category_meta = {
        "graphql_introspection": ("high", "GraphQL Introspection Enabled"),
        "openapi_exposure": ("medium", "Exposed OpenAPI/Swagger Spec"),
        "ai_llm_mcp": ("high", "Exposed AI/LLM/MCP Endpoint"),
    }
    findings: list[dict[str, str]] = []
    for entry in data.get("findings", []):
        if not isinstance(entry, dict):
            continue
        category = str(entry.get("category") or "api_ai")
        severity, label = category_meta.get(category, ("medium", f"API/AI Exposure ({category})"))
        url = str(entry.get("url") or domain)
        req_path = str(entry.get("path") or "")
        detail = str(entry.get("detail") or "")
        findings.append(
            {
                "tool": "secrets_and_api",
                "severity": severity,
                "title": f"{label}: {req_path}" if req_path else label,
                "target": url,
                "detail": detail or f"category={category} path={req_path}",
            }
        )
    return findings


def parse_hacktricks_json(path: Path, domain: str) -> list[dict[str, str]]:
    """Parse <domain>-hacktricks.json produced by hacktricks_checks.py."""
    if not path.is_file():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError):
        return []

    findings: list[dict[str, str]] = []
    for entry in data.get("findings", []):
        if not isinstance(entry, dict):
            continue
        severity = normalize_severity(str(entry.get("severity") or "info"))
        category = str(entry.get("category") or "hacktricks")
        title = str(entry.get("title") or f"HackTricks: {category}")
        target = str(entry.get("target") or domain)
        detail = str(entry.get("detail") or f"category={category}")
        findings.append(
            {
                "tool": "hacktricks_checks",
                "severity": severity,
                "title": title,
                "target": target,
                "detail": detail,
            }
        )
    return findings


def parse_cves_json(path: Path, domain: str) -> list[dict[str, str]]:
    """Parse <domain>-cves.json produced by cve_lookup.py."""
    if not path.is_file():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError):
        return []

    findings: list[dict[str, str]] = []
    for entry in data.get("findings", []):
        if not isinstance(entry, dict):
            continue
        cve_id = str(entry.get("cve_id") or "")
        if not cve_id:
            continue
        severity = normalize_severity(str(entry.get("severity") or "medium"))
        software = str(entry.get("software") or "")
        version = str(entry.get("version") or "")
        target = str(entry.get("target") or domain)
        score = entry.get("cvss_score")
        desc = str(entry.get("description") or "")
        score_str = f"CVSS {score}" if score is not None else "CVSS N/A"
        findings.append(
            {
                "tool": "cve_lookup",
                "severity": severity,
                "title": f"{cve_id}: {software} {version}".strip(),
                "target": target,
                "detail": f"{score_str} - {desc}".strip(" -"),
            }
        )
    return findings


def _parse_standard_findings_json(
    path: Path, domain: str, tool_name: str, default_category: str
) -> list[dict[str, str]]:
    """Parse a standard {findings: [{category, severity, title, target, detail}]} JSON file."""
    if not path.is_file():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError):
        return []

    findings: list[dict[str, str]] = []
    for entry in data.get("findings", []):
        if not isinstance(entry, dict):
            continue
        severity = normalize_severity(str(entry.get("severity") or "info"))
        category = str(entry.get("category") or default_category)
        title = str(entry.get("title") or f"{tool_name}: {category}")
        target = str(entry.get("target") or domain)
        detail = str(entry.get("detail") or f"category={category}")
        findings.append(
            {
                "tool": tool_name,
                "severity": severity,
                "title": title,
                "target": target,
                "detail": detail,
            }
        )
    return findings


def parse_advanced_web_json(path: Path, domain: str) -> list[dict[str, str]]:
    """Parse <domain>-advanced-web.json produced by advanced_web_checks.py."""
    return _parse_standard_findings_json(path, domain, "advanced_web_checks", "advanced_web")


def parse_net_services_json(path: Path, domain: str) -> list[dict[str, str]]:
    """Parse <domain>-net-services.json produced by network_enum.py."""
    return _parse_standard_findings_json(path, domain, "network_enum", "net_services")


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
    findings.extend(parse_cloud_json(results_dir / f"{domain}-cloud.json", domain))
    findings.extend(parse_secrets_json(results_dir / f"{domain}-secrets.json", domain))
    findings.extend(parse_api_ai_json(results_dir / f"{domain}-api-ai.json", domain))
    findings.extend(parse_hacktricks_json(results_dir / f"{domain}-hacktricks.json", domain))
    findings.extend(parse_advanced_web_json(results_dir / f"{domain}-advanced-web.json", domain))
    findings.extend(parse_net_services_json(results_dir / f"{domain}-net-services.json", domain))
    findings.extend(parse_cves_json(results_dir / f"{domain}-cves.json", domain))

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


def aggregate_reports(results_dir: Path) -> tuple[Path, Path]:
    """Merge all *-findings.json (excluding all-findings.json) into all-findings.json + .sarif."""
    results_dir.mkdir(parents=True, exist_ok=True)
    report_paths = sorted(
        p for p in results_dir.glob("*-findings.json")
        if p.is_file() and p.name != "all-findings.json"
    )

    targets: list[str] = []
    all_subdomains: list[str] = []
    all_live_urls: list[str] = []
    all_open_ports: list[dict[str, Any]] = []
    seen_ports: set[tuple[Any, Any, str, str]] = set()
    all_findings: list[dict[str, str]] = []
    seen_findings: set[tuple[str, str, str, str, str]] = set()
    total_crawl_urls_count = 0

    for path in report_paths:
        with path.open("r", encoding="utf-8") as fh:
            data = json.load(fh)
        target = data.get("target")
        if isinstance(target, str) and target and target not in targets:
            targets.append(target)

        assets = data.get("assets", {})
        all_subdomains.extend(assets.get("subdomains", []))
        all_live_urls.extend(assets.get("live_urls", []))
        for port_entry in assets.get("open_ports", []):
            key = (
                port_entry.get("port"),
                port_entry.get("protocol"),
                str(port_entry.get("service", "")),
                str(port_entry.get("detail", "")),
            )
            if key not in seen_ports:
                seen_ports.add(key)
                all_open_ports.append(port_entry)

        total_crawl_urls_count += int(data.get("summary", {}).get("crawl_urls_count", 0) or 0)

        for finding in data.get("findings", []):
            fkey = (
                str(finding.get("tool", "")),
                str(finding.get("severity", "")),
                str(finding.get("title", "")),
                str(finding.get("target", "")),
                str(finding.get("detail", "")),
            )
            if fkey not in seen_findings:
                seen_findings.add(fkey)
                all_findings.append(finding)

    merged_subdomains = unique_preserve_order(all_subdomains)
    merged_live_urls = unique_preserve_order(all_live_urls)

    by_severity = {sev: 0 for sev in VALID_SEVERITIES}
    for finding in all_findings:
        sev = normalize_severity(str(finding.get("severity", "info")))
        by_severity[sev] = by_severity.get(sev, 0) + 1

    all_report = {
        "target": "all",
        "targets": targets,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": {
            "total_findings": len(all_findings),
            "by_severity": by_severity,
            "subdomains_count": len(merged_subdomains),
            "live_urls_count": len(merged_live_urls),
            "open_ports_count": len(all_open_ports),
            "crawl_urls_count": total_crawl_urls_count,
        },
        "assets": {
            "subdomains": merged_subdomains,
            "live_urls": merged_live_urls,
            "open_ports": all_open_ports,
        },
        "findings": all_findings,
    }

    sarif_report = build_sarif("all", all_findings)

    json_out = results_dir / "all-findings.json"
    sarif_out = results_dir / "all-findings.sarif"

    with json_out.open("w", encoding="utf-8") as fh:
        json.dump(all_report, fh, indent=2)
        fh.write("\n")

    with sarif_out.open("w", encoding="utf-8") as fh:
        json.dump(sarif_report, fh, indent=2)
        fh.write("\n")

    return json_out, sarif_out


def diff_reports(domain: str, current_path: Path, prev_path: Path, results_dir: Path) -> tuple[Path, Path]:
    """Compare current <domain>-findings.json against prev_path and write diff JSON + Markdown."""
    with current_path.open("r", encoding="utf-8") as fh:
        current = json.load(fh)
    with prev_path.open("r", encoding="utf-8") as fh:
        prev = json.load(fh)

    curr_assets = current.get("assets", {})
    prev_assets = prev.get("assets", {})

    prev_subs = set(prev_assets.get("subdomains", []))
    new_subdomains = unique_preserve_order(
        [s for s in curr_assets.get("subdomains", []) if s not in prev_subs]
    )

    prev_urls = set(prev_assets.get("live_urls", []))
    new_live_urls = unique_preserve_order(
        [u for u in curr_assets.get("live_urls", []) if u not in prev_urls]
    )

    prev_port_keys = {
        (p.get("port"), p.get("protocol"))
        for p in prev_assets.get("open_ports", [])
    }
    new_open_ports: list[dict[str, Any]] = []
    seen_new_ports: set[tuple[Any, Any]] = set()
    for p in curr_assets.get("open_ports", []):
        key = (p.get("port"), p.get("protocol"))
        if key not in prev_port_keys and key not in seen_new_ports:
            seen_new_ports.add(key)
            new_open_ports.append(p)

    prev_finding_keys = {
        (
            str(f.get("tool", "")),
            str(f.get("severity", "")),
            str(f.get("title", "")),
            str(f.get("target", "")),
            str(f.get("detail", "")),
        )
        for f in prev.get("findings", [])
    }
    new_findings: list[dict[str, Any]] = []
    seen_new_findings: set[tuple[str, str, str, str, str]] = set()
    for f in current.get("findings", []):
        key = (
            str(f.get("tool", "")),
            str(f.get("severity", "")),
            str(f.get("title", "")),
            str(f.get("target", "")),
            str(f.get("detail", "")),
        )
        if key not in prev_finding_keys and key not in seen_new_findings:
            seen_new_findings.add(key)
            new_findings.append(f)

    generated_at = datetime.now(timezone.utc).isoformat()
    diff_data = {
        "target": domain,
        "generated_at": generated_at,
        "previous_report": str(prev_path),
        "current_report": str(current_path),
        "summary": {
            "new_subdomains_count": len(new_subdomains),
            "new_live_urls_count": len(new_live_urls),
            "new_open_ports_count": len(new_open_ports),
            "new_findings_count": len(new_findings),
        },
        "new_subdomains": new_subdomains,
        "new_live_urls": new_live_urls,
        "new_open_ports": new_open_ports,
        "new_findings": new_findings,
    }

    diff_json_out = results_dir / f"{domain}-diff.json"
    diff_md_out = results_dir / f"{domain}-diff.md"

    with diff_json_out.open("w", encoding="utf-8") as fh:
        json.dump(diff_data, fh, indent=2)
        fh.write("\n")

    md_lines = [
        f"# Recon Diff Report: {domain}",
        "",
        f"- **Generated:** {generated_at}",
        f"- **Previous:** `{prev_path}`",
        f"- **Current:** `{current_path}`",
        "",
        "## Summary",
        "",
        f"- New subdomains: **{len(new_subdomains)}**",
        f"- New live URLs: **{len(new_live_urls)}**",
        f"- New open ports: **{len(new_open_ports)}**",
        f"- New findings: **{len(new_findings)}**",
        "",
        f"## New Subdomains ({len(new_subdomains)})",
        "",
    ]
    if new_subdomains:
        md_lines.extend(f"- `{s}`" for s in new_subdomains)
    else:
        md_lines.append("_None_")

    md_lines.extend(["", f"## New Live URLs ({len(new_live_urls)})", ""])
    if new_live_urls:
        md_lines.extend(f"- `{u}`" for u in new_live_urls)
    else:
        md_lines.append("_None_")

    md_lines.extend(["", f"## New Open Ports ({len(new_open_ports)})", ""])
    if new_open_ports:
        for p in new_open_ports:
            svc = p.get("service") or "unknown"
            detail = f" — {p['detail']}" if p.get("detail") else ""
            md_lines.append(f"- `{p.get('port')}/{p.get('protocol', 'tcp')}` ({svc}){detail}")
    else:
        md_lines.append("_None_")

    md_lines.extend(["", f"## New Findings ({len(new_findings)})", ""])
    if new_findings:
        for f in new_findings:
            sev = str(f.get("severity", "info")).upper()
            title = f.get("title", "")
            target = f.get("target", "")
            tool = f.get("tool", "")
            md_lines.append(f"- **[{sev}]** {title} (`{target}`, tool: `{tool}`)")
    else:
        md_lines.append("_None_")

    md_lines.append("")
    diff_md_out.write_text("\n".join(md_lines), encoding="utf-8")

    return diff_json_out, diff_md_out


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Export parrot-recon scan artifacts to JSON and SARIF v2.1.0."
    )
    parser.add_argument("--domain", help="Target domain name.")
    parser.add_argument(
        "--results-dir",
        default="results/",
        help="Directory containing scan artifacts (default: results/).",
    )
    parser.add_argument(
        "--aggregate",
        action="store_true",
        help="Merge all *-findings.json in --results-dir into all-findings.json and all-findings.sarif.",
    )
    parser.add_argument(
        "--diff",
        metavar="PREV_JSON",
        help="Compare current <domain>-findings.json against PREV_JSON and write <domain>-diff.{json,md}.",
    )
    args = parser.parse_args()

    if not args.domain and not args.aggregate:
        parser.error("--domain is required unless --aggregate is specified.")
    if args.diff and not args.domain:
        parser.error("--diff requires --domain.")

    results_dir = Path(args.results_dir)

    if args.domain:
        json_out, sarif_out = export_reports(args.domain, results_dir)
        print(f"Wrote JSON report: {json_out}")
        print(f"Wrote SARIF report: {sarif_out}")

        if args.diff:
            prev_path = Path(args.diff)
            if not prev_path.is_file():
                parser.error(f"Previous report not found: {prev_path}")
            diff_json_out, diff_md_out = diff_reports(args.domain, json_out, prev_path, results_dir)
            print(f"Wrote diff JSON: {diff_json_out}")
            print(f"Wrote diff Markdown: {diff_md_out}")

    if args.aggregate:
        all_json_out, all_sarif_out = aggregate_reports(results_dir)
        print(f"Wrote aggregated JSON report: {all_json_out}")
        print(f"Wrote aggregated SARIF report: {all_sarif_out}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
