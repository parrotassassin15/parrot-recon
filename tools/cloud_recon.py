#!/usr/bin/env python3
"""Cloud storage bucket enumeration and DNS Cloud/CDN/SaaS fingerprinting."""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import re
import shutil
import socket
import subprocess
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

BUCKET_SUFFIXES = (
    "",
    "-assets",
    "-backup",
    "-backups",
    "-dev",
    "-staging",
    "-prod",
    "-static",
    "-public",
    "-logs",
)

COMMON_SECOND_LEVEL_TLDS = frozenset({"co", "com", "org", "net", "gov", "edu", "ac"})

# Provider substring patterns matched case-insensitively against CNAME/TXT values.
PROVIDER_FINGERPRINTS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("AWS CloudFront", ("cloudfront.net",)),
    ("AWS ELB", ("elb.amazonaws.com", ".elb.")),
    ("AWS S3", ("s3.amazonaws.com", "s3-website")),
    (
        "Azure",
        (
            "azurewebsites.net",
            "cloudapp.azure.com",
            "azureedge.net",
            "trafficmanager.net",
            "blob.core.windows.net",
            "azurefd.net",
        ),
    ),
    (
        "GCP",
        (
            "googleapis.com",
            "appspot.com",
            "cloudfunctions.net",
            "run.app",
            "ghs.googlehosted.com",
            "storage.googleapis.com",
        ),
    ),
    ("Cloudflare", ("cloudflare.net", "cloudflare.com")),
    ("Fastly", ("fastly.net", "fastlylb.net")),
    ("Vercel", ("vercel-dns.com", "vercel.app", "now.sh")),
    ("Netlify", ("netlify.app", "netlify.com")),
    ("GitHub Pages", ("github.io",)),
    (
        "Google Workspace",
        ("google-site-verification=", "_spf.google.com", "aspmx.l.google.com"),
    ),
    (
        "Microsoft 365",
        (
            "spf.protection.outlook.com",
            "outlook.com",
            "sharepoint.com",
            "onmicrosoft.com",
            "ms=ms",
        ),
    ),
    ("Okta", ("okta.com", "oktapreview.com", "okta-emea.com")),
)


def extract_brand(domain: str) -> str:
    """Derive a clean lowercase brand token from a domain name."""
    cleaned = domain.strip().lower().rstrip(".")
    labels = [lbl for lbl in cleaned.split(".") if lbl]
    if not labels:
        return "target"
    if len(labels) >= 3 and labels[-2] in COMMON_SECOND_LEVEL_TLDS:
        raw = labels[-3]
    elif len(labels) >= 2:
        raw = labels[-2]
    else:
        raw = labels[0]
    sanitized = re.sub(r"[^a-z0-9-]", "-", raw).strip("-")
    return sanitized or "target"


def generate_bucket_permutations(brand: str) -> list[str]:
    """Generate cloud storage bucket name permutations for a brand."""
    return [f"{brand}{suffix}" for suffix in BUCKET_SUFFIXES]


def build_bucket_targets(brand: str) -> list[tuple[str, str, str]]:
    """Return (provider, bucket_name, url) tuples for AWS S3, GCP Storage, and Azure Blob."""
    targets: list[tuple[str, str, str]] = []
    for bucket in generate_bucket_permutations(brand):
        targets.append(("AWS S3", bucket, f"https://{bucket}.s3.amazonaws.com/"))
        targets.append(("GCP Storage", bucket, f"https://storage.googleapis.com/{bucket}/"))
        targets.append(
            (
                "Azure Blob",
                bucket,
                f"https://{bucket}.blob.core.windows.net/{bucket}?restype=container&comp=list",
            )
        )
    return targets


def check_bucket(
    provider: str,
    bucket: str,
    url: str,
    timeout: float = 4.0,
    opener: Callable[..., Any] = urllib.request.urlopen,
) -> dict[str, Any] | None:
    """Probe a single cloud storage URL and classify 200 (PUBLIC/LISTABLE) or 403 (EXISTS/PRIVATE)."""
    req = urllib.request.Request(url, method="GET", headers={"User-Agent": "parrot-recon/1.0"})
    status_code: int | None = None
    try:
        resp = opener(req, timeout=timeout)
        try:
            status_code = getattr(resp, "status", None)
            if status_code is None and hasattr(resp, "getcode"):
                status_code = resp.getcode()
        finally:
            if hasattr(resp, "close"):
                resp.close()
    except urllib.error.HTTPError as exc:
        status_code = exc.code
        exc.close()
    except (urllib.error.URLError, TimeoutError, socket.timeout, OSError):
        return None

    if status_code == 200:
        classification = "PUBLIC/LISTABLE"
    elif status_code == 403:
        classification = "EXISTS/PRIVATE"
    else:
        return None

    return {
        "provider": provider,
        "bucket": bucket,
        "url": url,
        "status_code": status_code,
        "classification": classification,
    }


def scan_buckets(
    brand: str,
    threads: int = 10,
    timeout: float = 4.0,
    opener: Callable[..., Any] = urllib.request.urlopen,
) -> list[dict[str, Any]]:
    """Concurrently check all bucket permutations across AWS S3, GCP Storage, and Azure Blob."""
    targets = build_bucket_targets(brand)
    results: list[dict[str, Any]] = []
    workers = max(1, threads)
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
        futures = [
            executor.submit(check_bucket, provider, bucket, url, timeout, opener)
            for provider, bucket, url in targets
        ]
        for fut in concurrent.futures.as_completed(futures):
            item = fut.result()
            if item is not None:
                results.append(item)
    results.sort(key=lambda r: (r["classification"] != "PUBLIC/LISTABLE", r["provider"], r["bucket"]))
    return results


def fingerprint_dns_value(value: str) -> list[str]:
    """Identify Cloud/CDN/SaaS providers from a DNS CNAME or TXT record value."""
    lower = value.lower()
    matched: list[str] = []
    for provider, patterns in PROVIDER_FINGERPRINTS:
        if any(pat in lower for pat in patterns):
            matched.append(provider)
    return matched


def query_dns_records(
    host: str,
    record_type: str,
    dig_bin: str | None,
    host_bin: str | None,
    timeout: float = 4.0,
) -> list[str]:
    """Query CNAME or TXT records for a host using dig or host if available."""
    values: list[str] = []
    try:
        if dig_bin:
            proc = subprocess.run(
                [dig_bin, "+short", record_type, host],
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            if proc.returncode == 0:
                for line in proc.stdout.splitlines():
                    cleaned = line.strip().strip('"')
                    if cleaned:
                        values.append(cleaned)
        elif host_bin:
            proc = subprocess.run(
                [host_bin, "-t", record_type, host],
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            if proc.returncode == 0:
                for line in proc.stdout.splitlines():
                    line = line.strip()
                    if not line:
                        continue
                    if record_type == "CNAME" and "is an alias for" in line:
                        values.append(line.split("is an alias for", 1)[1].strip())
                    elif record_type == "TXT" and "descriptive text" in line:
                        values.append(line.split("descriptive text", 1)[1].strip().strip('"'))
    except (OSError, subprocess.TimeoutExpired):
        return []
    return values


def collect_dns_fingerprints(
    domain: str,
    results_dir: Path,
    threads: int = 10,
) -> list[dict[str, str]]:
    """Query CNAME and TXT records for domain and subdomains-<domain>.txt to fingerprint providers."""
    dig_bin = shutil.which("dig")
    host_bin = shutil.which("host")
    if not dig_bin and not host_bin:
        return []

    hosts: list[str] = [domain]
    sub_file = results_dir / f"subdomains-{domain}.txt"
    if sub_file.is_file():
        seen = {domain}
        for line in sub_file.read_text(encoding="utf-8", errors="replace").splitlines():
            candidate = line.strip()
            if candidate and candidate not in seen:
                seen.add(candidate)
                hosts.append(candidate)

    tasks = [(h, rtype) for h in hosts for rtype in ("CNAME", "TXT")]
    fingerprints: list[dict[str, str]] = []
    workers = max(1, threads)
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
        future_map = {
            executor.submit(query_dns_records, h, rtype, dig_bin, host_bin): (h, rtype)
            for h, rtype in tasks
        }
        for fut in concurrent.futures.as_completed(future_map):
            h, rtype = future_map[fut]
            for val in fut.result():
                for provider in fingerprint_dns_value(val):
                    fingerprints.append(
                        {
                            "host": h,
                            "record_type": rtype,
                            "value": val,
                            "provider": provider,
                        }
                    )

    fingerprints.sort(key=lambda f: (f["provider"], f["host"], f["record_type"], f["value"]))
    return fingerprints


def write_outputs(
    domain: str,
    brand: str,
    results_dir: Path,
    buckets: list[dict[str, Any]],
    dns_fingerprints: list[dict[str, str]],
) -> tuple[Path, Path]:
    """Write <domain>-cloud.txt and <domain>-cloud.json into results_dir."""
    results_dir.mkdir(parents=True, exist_ok=True)
    providers = sorted({fp["provider"] for fp in dns_fingerprints})

    json_payload = {
        "domain": domain,
        "brand": brand,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "buckets": buckets,
        "dns_fingerprints": dns_fingerprints,
        "providers": providers,
    }

    txt_lines = [
        f"Cloud Recon Report for {domain} (brand: {brand})",
        "=" * 60,
        "",
        f"Cloud Storage Buckets ({len(buckets)} found):",
    ]
    if buckets:
        for b in buckets:
            txt_lines.append(
                f"  [{b['classification']}] {b['provider']} - {b['bucket']} ({b['url']}) [HTTP {b['status_code']}]"
            )
    else:
        txt_lines.append("  None detected")

    txt_lines.extend(["", f"DNS Cloud/CDN/SaaS Fingerprints ({len(dns_fingerprints)} matches):"])
    if dns_fingerprints:
        for fp in dns_fingerprints:
            txt_lines.append(
                f"  [{fp['provider']}] {fp['host']} {fp['record_type']} -> {fp['value']}"
            )
    else:
        txt_lines.append("  None detected")

    txt_path = results_dir / f"{domain}-cloud.txt"
    json_path = results_dir / f"{domain}-cloud.json"
    txt_path.write_text("\n".join(txt_lines) + "\n", encoding="utf-8")
    json_path.write_text(json.dumps(json_payload, indent=2) + "\n", encoding="utf-8")
    return txt_path, json_path


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Cloud storage & DNS provider recon")
    parser.add_argument("--domain", required=True, help="Target domain")
    parser.add_argument("--results-dir", default="results", help="Output directory (default: results/)")
    parser.add_argument("--threads", type=int, default=10, help="Concurrent worker threads (default: 10)")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    domain = args.domain.strip()
    results_dir = Path(args.results_dir)
    threads = max(1, args.threads)
    brand = extract_brand(domain)

    buckets = scan_buckets(brand, threads=threads)
    dns_fingerprints = collect_dns_fingerprints(domain, results_dir, threads=threads)
    write_outputs(domain, brand, results_dir, buckets, dns_fingerprints)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
