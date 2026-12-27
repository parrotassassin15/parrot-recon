#!/usr/bin/env python3
"""Passive software/service version extraction and CVE lookup via NVD API v2.0."""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# Match product/version or product version patterns like "Apache/2.4.49", "OpenSSH 8.2p1", "nginx/1.18.0"
PRODUCT_VERSION_RE = re.compile(
    r"\b([A-Za-z][A-Za-z0-9._-]{1,30})[/\s]+v?([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:[a-zA-Z0-9._-]*)?)\b"
)
# Match nmap port lines: "80/tcp open  http    Apache httpd 2.4.49 ((Ubuntu))"
NMAP_SERVICE_RE = re.compile(
    r"^\d+/(?:tcp|udp)\s+open\s+\S+\s+(.+)$"
)
# Filter out generic/noisy tokens that are not software products
NOISE_PRODUCTS = {
    "http", "https", "tls", "ssl", "tcp", "udp", "ipv4", "ipv6",
    "html", "utf", "iso", "rfc", "gmt", "utc", "linux", "unix",
    "windows", "ubuntu", "debian", "centos", "alpine", "mozilla",
    "applewebkit", "chrome", "safari", "gecko", "trident",
}


def extract_versions_from_httpx(httpx_path: Path) -> list[dict[str, str]]:
    """Extract (software, version, target) tuples from <domain>-httpx.txt."""
    if not httpx_path.is_file():
        return []
    found: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for raw_line in httpx_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        target = line.split()[0]
        for match in PRODUCT_VERSION_RE.finditer(line):
            product = match.group(1).strip("._-")
            version = match.group(2).strip("._-")
            if product.lower() in NOISE_PRODUCTS or len(version) < 3:
                continue
            key = (product.lower(), version.lower())
            if key not in seen:
                seen.add(key)
                found.append({"software": product, "version": version, "target": target, "source": "httpx"})
    return found


def extract_versions_from_nmap(nmap_path: Path, domain: str) -> list[dict[str, str]]:
    """Extract (software, version, target) tuples from <domain>-tcp-scan.nmap."""
    if not nmap_path.is_file():
        return []
    found: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    current_target = domain
    for raw_line in nmap_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if line.startswith("Nmap scan report for "):
            current_target = line.replace("Nmap scan report for ", "", 1).split()[0]
            continue
        svc_match = NMAP_SERVICE_RE.match(line)
        if not svc_match:
            continue
        banner = svc_match.group(1)
        # Clean parenthetical OS notes like "(Ubuntu)" or "(protocol 2.0)"
        cleaned = re.sub(r"\([^)]*\)", " ", banner)
        for match in PRODUCT_VERSION_RE.finditer(cleaned):
            product = match.group(1).strip("._-")
            version = match.group(2).strip("._-")
            if product.lower() in NOISE_PRODUCTS or len(version) < 3:
                continue
            key = (product.lower(), version.lower())
            if key not in seen:
                seen.add(key)
                found.append({"software": product, "version": version, "target": current_target, "source": "nmap"})
    return found


def collect_detected_versions(results_dir: Path, domain: str, limit: int = 15) -> list[dict[str, str]]:
    """Collect deduplicated software/version pairs from httpx and nmap outputs."""
    items: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for entry in extract_versions_from_nmap(results_dir / f"{domain}-tcp-scan.nmap", domain) + extract_versions_from_httpx(results_dir / f"{domain}-httpx.txt"):
        key = (entry["software"].lower(), entry["version"].lower())
        if key not in seen:
            seen.add(key)
            items.append(entry)
        if len(items) >= limit:
            break
    return items


def _map_cvss_severity(score: float | None, raw_sev: str) -> str:
    sev = raw_sev.strip().lower()
    if sev in {"critical", "high", "medium", "low", "info"}:
        return sev
    if score is not None:
        if score >= 9.0:
            return "critical"
        if score >= 7.0:
            return "high"
        if score >= 4.0:
            return "medium"
        if score > 0.0:
            return "low"
    return "medium"


def query_nvd_cves(
    software: str,
    version: str,
    target: str,
    opener: urllib.request.OpenerDirector | None = None,
    api_key: str = "",
    max_results: int = 5,
    timeout: float = 5.0,
) -> list[dict[str, Any]]:
    """Query NIST NVD API v2.0 for CVEs matching software + version."""
    query = urllib.parse.urlencode({"keywordSearch": f"{software} {version}", "resultsPerPage": str(max_results)})
    url = f"{NVD_API_URL}?{query}"
    headers = {"User-Agent": "parrot-recon/2.5"}
    if api_key:
        headers["apiKey"] = api_key
    req = urllib.request.Request(url, headers=headers, method="GET")
    active_opener = opener or urllib.request.build_opener()
    try:
        with active_opener.open(req, timeout=timeout) as resp:
            if getattr(resp, "status", 200) != 200:
                return []
            payload = json.loads(resp.read(2 * 1024 * 1024).decode("utf-8", errors="replace"))
    except (OSError, urllib.error.URLError, urllib.error.HTTPError, json.JSONDecodeError, TimeoutError):
        return []

    findings: list[dict[str, Any]] = []
    for item in payload.get("vulnerabilities", []):
        if not isinstance(item, dict):
            continue
        cve = item.get("cve")
        if not isinstance(cve, dict):
            continue
        cve_id = str(cve.get("id") or "")
        if not cve_id:
            continue

        description = ""
        for desc in cve.get("descriptions", []):
            if isinstance(desc, dict) and desc.get("lang") == "en":
                description = str(desc.get("value") or "")
                break

        cvss_score: float | None = None
        raw_sev = ""
        metrics = cve.get("metrics") or {}
        for metric_key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            metric_list = metrics.get(metric_key)
            if isinstance(metric_list, list) and metric_list:
                cvss_data = metric_list[0].get("cvssData") or {}
                if "baseScore" in cvss_data:
                    try:
                        cvss_score = float(cvss_data["baseScore"])
                    except (TypeError, ValueError):
                        cvss_score = None
                raw_sev = str(cvss_data.get("baseSeverity") or metric_list[0].get("baseSeverity") or "")
                break

        findings.append(
            {
                "cve_id": cve_id,
                "severity": _map_cvss_severity(cvss_score, raw_sev),
                "cvss_score": cvss_score,
                "software": software,
                "version": version,
                "target": target,
                "description": description[:240] + ("..." if len(description) > 240 else ""),
            }
        )
    return findings


def run_cve_lookup(
    domain: str,
    results_dir: Path,
    threads: int = 4,
    api_key: str = "",
    opener: urllib.request.OpenerDirector | None = None,
) -> tuple[list[dict[str, str]], list[dict[str, Any]]]:
    """Extract versions from scan artifacts and query NVD concurrently."""
    detected = collect_detected_versions(results_dir, domain)
    if not detected:
        return [], []

    findings: list[dict[str, Any]] = []
    seen_cves: set[tuple[str, str, str]] = set()
    workers = max(1, min(threads, len(detected), 5))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [
            pool.submit(query_nvd_cves, item["software"], item["version"], item["target"], opener, api_key)
            for item in detected
        ]
        for fut in as_completed(futures):
            for finding in fut.result():
                key = (finding["cve_id"], finding["software"], finding["version"])
                if key not in seen_cves:
                    seen_cves.add(key)
                    findings.append(finding)

    findings.sort(key=lambda f: (-(f.get("cvss_score") or 0.0), f["cve_id"]))
    return detected, findings


def write_outputs(
    domain: str,
    results_dir: Path,
    detected: list[dict[str, str]],
    findings: list[dict[str, Any]],
) -> tuple[Path, Path]:
    """Write <domain>-cves.txt and <domain>-cves.json."""
    results_dir.mkdir(parents=True, exist_ok=True)
    generated_at = datetime.now(timezone.utc).isoformat()

    json_payload = {
        "domain": domain,
        "generated_at": generated_at,
        "detected_versions": detected,
        "findings": findings,
    }
    txt_lines = [
        f"CVE Version Lookup Report for {domain}",
        "=" * 60,
        f"Generated: {generated_at}",
        f"Detected Software Versions: {len(detected)}",
        f"Matched CVEs: {len(findings)}",
        "",
        "[Detected Software]",
    ]
    if detected:
        for item in detected:
            txt_lines.append(f"  - {item['software']} {item['version']} ({item['source']} @ {item['target']})")
    else:
        txt_lines.append("  None detected")

    txt_lines.extend(["", "[Matched CVEs]"])
    if findings:
        for f in findings:
            score = f"CVSS {f['cvss_score']}" if f.get("cvss_score") is not None else "CVSS N/A"
            txt_lines.append(
                f"  - [{f['severity'].upper()}] {f['cve_id']} ({score}) - {f['software']} {f['version']} @ {f['target']}: {f['description']}"
            )
    else:
        txt_lines.append("  None matched")

    txt_path = results_dir / f"{domain}-cves.txt"
    json_path = results_dir / f"{domain}-cves.json"
    txt_path.write_text("\n".join(txt_lines) + "\n", encoding="utf-8")
    json_path.write_text(json.dumps(json_payload, indent=2) + "\n", encoding="utf-8")
    return txt_path, json_path


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Passive software/service version CVE lookup.")
    parser.add_argument("-d", "--domain", required=True, help="Target domain.")
    parser.add_argument("-o", "--results-dir", default="results", help="Results directory (default: results).")
    parser.add_argument("-T", "--threads", type=int, default=4, help="Concurrent query workers (default: 4).")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    api_key = os.environ.get("NVD_API_KEY", "").strip()
    results_dir = Path(args.results_dir)
    detected, findings = run_cve_lookup(args.domain, results_dir, threads=args.threads, api_key=api_key)
    txt_path, json_path = write_outputs(args.domain, results_dir, detected, findings)
    print(f"[+] CVE lookup saved to {txt_path} and {json_path} ({len(findings)} CVEs across {len(detected)} versions)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
