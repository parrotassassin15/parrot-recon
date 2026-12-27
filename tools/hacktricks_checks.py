#!/usr/bin/env python3
"""HackTricks-inspired security checks: DNS/email audit, gf-style param triage, web/cloud probes, and GitHub search."""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import re
import shutil
import ssl
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qs, urlsplit

REQUEST_TIMEOUT = 4.0
DIG_TIMEOUT = 5.0
MAX_BASE_URLS = 10
MAX_RESPONSE_BYTES = 1024 * 1024
DEFAULT_USER_AGENT = "Mozilla/5.0 (compatible; parrot-recon/1.0)"
CANARY_HOST = "parrot-canary.example"
COMMON_SECOND_LEVEL_TLDS = frozenset({"co", "com", "org", "net", "gov", "edu", "ac"})

CACHE_HEADER_NAMES = ("x-cache", "cf-cache-status", "age")

PARAM_BUCKETS: dict[str, frozenset[str]] = {
    "sqli": frozenset(
        {
            "id", "uid", "pid", "cid", "cat", "category", "sort", "order",
            "orderby", "page", "limit", "offset", "item", "row", "column",
            "table", "filter", "where", "select", "query", "search", "q",
            "keyword", "user", "username", "email", "product", "article",
            "news", "view", "dir", "report",
        }
    ),
    "xss": frozenset(
        {
            "q", "s", "search", "query", "keyword", "keywords", "term", "lang",
            "name", "title", "message", "msg", "comment", "text", "body",
            "input", "value", "error", "err", "callback", "cb", "jsonp",
            "return", "redirect", "next", "url", "page", "view", "type",
            "email", "user", "username",
        }
    ),
    "ssrf": frozenset(
        {
            "url", "uri", "link", "src", "source", "dest", "destination",
            "target", "host", "domain", "site", "endpoint", "webhook",
            "callback", "feed", "proxy", "fetch", "load", "image", "img",
            "path", "redirect", "next", "return", "continue", "go", "out", "ref",
        }
    ),
    "lfi": frozenset(
        {
            "file", "filename", "path", "filepath", "dir", "folder",
            "template", "tpl", "doc", "document", "page", "pg", "include",
            "inc", "require", "layout", "theme", "lang", "locale", "view",
            "read", "download", "load", "content", "root", "cat", "style", "pdf",
        }
    ),
    "redirect": frozenset(
        {
            "next", "redirect", "redirect_url", "redirect_uri", "redir", "url",
            "uri", "dest", "destination", "return", "return_url", "returnto",
            "return_to", "continue", "goto", "go", "out", "target", "to",
            "forward", "callback", "ref", "view", "path",
        }
    ),
    "idor": frozenset(
        {
            "id", "uid", "user", "user_id", "userid", "account", "account_id",
            "accountid", "profile", "profile_id", "member", "member_id",
            "order", "order_id", "invoice", "invoice_id", "doc", "doc_id",
            "file_id", "project", "project_id", "org", "org_id", "team",
            "group", "pid", "cid", "sid",
        }
    ),
}

SPF_PLUS_ALL_RE = re.compile(r"(?:^|\s)\+all(?:\s|$)", re.IGNORECASE)
DMARC_P_NONE_RE = re.compile(r"(?:^|;\s*)p\s*=\s*none(?:\s*;|$)", re.IGNORECASE)
CROSSDOMAIN_WILDCARD_RE = re.compile(
    r"""<allow-access-from\b[^>]*\bdomain\s*=\s*["']\*["']""",
    re.IGNORECASE,
)


def parse_headers(header_args: list[str] | None) -> dict[str, str]:
    """Parse repeatable '-H Name: Value' arguments into a header dict."""
    headers: dict[str, str] = {}
    if not header_args:
        return headers
    for raw in header_args:
        if ":" not in raw:
            continue
        name, value = raw.split(":", 1)
        name = name.strip()
        value = value.strip()
        if name:
            headers[name] = value
    return headers


def build_opener(proxy_url: str | None = None) -> urllib.request.OpenerDirector:
    """Build a urllib opener with unverified TLS context and optional HTTP/HTTPS proxy."""
    ssl_ctx = ssl._create_unverified_context()
    handlers: list[urllib.request.BaseHandler] = [urllib.request.HTTPSHandler(context=ssl_ctx)]
    if proxy_url:
        handlers.append(
            urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url})
        )
    return urllib.request.build_opener(*handlers)


def http_request(
    opener: Any,
    url: str,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    timeout: float = REQUEST_TIMEOUT,
) -> tuple[int | None, dict[str, str], str]:
    """Perform an HTTP request and return (status_code, lowercased_headers, body_text)."""
    req_headers: dict[str, str] = {"User-Agent": DEFAULT_USER_AGENT}
    if headers:
        req_headers.update(headers)

    req = urllib.request.Request(url, headers=req_headers, method=method)
    try:
        with opener.open(req, timeout=timeout) as resp:
            status = getattr(resp, "status", None)
            if status is None and hasattr(resp, "getcode"):
                status = resp.getcode()
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            raw_body = resp.read(MAX_RESPONSE_BYTES)
            return status, resp_headers, raw_body.decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        resp_headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
        try:
            raw_body = exc.read(MAX_RESPONSE_BYTES)
            body = raw_body.decode("utf-8", errors="replace")
        except Exception:
            body = ""
        return exc.code, resp_headers, body
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        return None, {}, ""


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


def _make_finding(
    category: str,
    severity: str,
    title: str,
    target: str,
    detail: str,
) -> dict[str, str]:
    """Create a normalized finding dictionary."""
    return {
        "category": category,
        "severity": severity,
        "title": title,
        "target": target,
        "detail": detail,
    }


def _run_dig(args: list[str], timeout: float = DIG_TIMEOUT) -> tuple[bool, str]:
    """Run dig with given arguments; return (ok, stdout)."""
    if not shutil.which("dig"):
        return False, ""
    try:
        proc = subprocess.run(
            ["dig", *args],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return False, ""
    if proc.returncode != 0:
        return False, proc.stdout
    return True, proc.stdout


def _parse_dig_txt_lines(output: str) -> list[str]:
    """Normalize `dig +short TXT` output lines by stripping surrounding quotes."""
    records: list[str] = []
    for raw in output.splitlines():
        line = raw.strip()
        if not line:
            continue
        # dig +short TXT splits long records into multiple quoted chunks on one line
        joined = "".join(re.findall(r'"([^"]*)"', line))
        records.append(joined if joined else line.strip('"'))
    return records


def audit_spf_records(domain: str, txt_records: list[str]) -> list[dict[str, str]]:
    """Audit SPF TXT records for permissive +all mechanism."""
    findings: list[dict[str, str]] = []
    for rec in txt_records:
        if "v=spf1" in rec.lower() and SPF_PLUS_ALL_RE.search(rec):
            findings.append(
                _make_finding(
                    category="dns_email",
                    severity="medium",
                    title="Permissive SPF Record (+all)",
                    target=domain,
                    detail=f"SPF record allows arbitrary senders: {rec}",
                )
            )
    return findings


def audit_dmarc_records(domain: str, txt_records: list[str]) -> list[dict[str, str]]:
    """Audit DMARC TXT records for missing record or p=none policy."""
    dmarc_target = f"_dmarc.{domain}"
    dmarc_records = [rec for rec in txt_records if "v=dmarc1" in rec.lower()]
    if not dmarc_records:
        return [
            _make_finding(
                category="dns_email",
                severity="medium",
                title="Missing DMARC Record",
                target=dmarc_target,
                detail=f"No v=DMARC1 TXT record found at {dmarc_target}",
            )
        ]

    findings: list[dict[str, str]] = []
    for rec in dmarc_records:
        if DMARC_P_NONE_RE.search(rec):
            findings.append(
                _make_finding(
                    category="dns_email",
                    severity="low",
                    title="Permissive DMARC Policy (p=none)",
                    target=dmarc_target,
                    detail=f"DMARC policy is monitoring-only (p=none): {rec}",
                )
            )
    return findings


def audit_axfr_output(domain: str, nameserver: str, axfr_output: str) -> dict[str, str] | None:
    """Check dig AXFR output for a successful zone transfer."""
    if not axfr_output.strip():
        return None
    lower = axfr_output.lower()
    if any(
        err in lower
        for err in (
            "transfer failed",
            "connection timed out",
            "communications error",
            "no servers could be reached",
            "refused",
        )
    ):
        return None

    record_lines = [
        line.strip()
        for line in axfr_output.splitlines()
        if line.strip() and not line.strip().startswith(";")
    ]
    if any(re.search(r"\bIN\s+(?:SOA|NS|A|AAAA|MX|TXT|CNAME)\b", ln) for ln in record_lines):
        return _make_finding(
            category="dns_axfr",
            severity="high",
            title="DNS Zone Transfer (AXFR) Allowed",
            target=f"{domain}@{nameserver}",
            detail=f"Nameserver {nameserver} returned {len(record_lines)} zone records via AXFR",
        )
    return None


def run_dns_email_audit(domain: str) -> list[dict[str, str]]:
    """Run DNS & Email Security Audit via dig (graceful no-op if dig is missing)."""
    if not shutil.which("dig"):
        return []

    findings: list[dict[str, str]] = []

    ok_txt, txt_out = _run_dig(["+short", "TXT", domain])
    if ok_txt:
        findings.extend(audit_spf_records(domain, _parse_dig_txt_lines(txt_out)))

    ok_dmarc, dmarc_out = _run_dig(["+short", "TXT", f"_dmarc.{domain}"])
    if ok_dmarc:
        findings.extend(audit_dmarc_records(domain, _parse_dig_txt_lines(dmarc_out)))

    ok_ns, ns_out = _run_dig(["+short", "NS", domain])
    if ok_ns:
        nameservers = [line.strip().rstrip(".") for line in ns_out.splitlines() if line.strip()]
        for ns in nameservers[:5]:
            ok_axfr, axfr_out = _run_dig(["AXFR", domain, f"@{ns}"])
            if ok_axfr:
                finding = audit_axfr_output(domain, ns, axfr_out)
                if finding is not None:
                    findings.append(finding)

    return findings


def bucket_urls_by_params(domain: str, results_dir: Path) -> dict[str, int]:
    """Read URL lists and write gf-style parameter bucket files into results_dir."""
    results_dir.mkdir(parents=True, exist_ok=True)
    source_files = (
        results_dir / f"{domain}-crawl-urls.txt",
        results_dir / f"{domain}-dork-urls.txt",
        results_dir / f"{domain}-live-urls.txt",
    )

    seen_urls: set[str] = set()
    all_urls: list[str] = []
    for path in source_files:
        if not path.is_file():
            continue
        for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
            token = raw.strip().split()[0] if raw.strip() else ""
            if token.startswith(("http://", "https://")) and token not in seen_urls:
                seen_urls.add(token)
                all_urls.append(token)

    bucketed: dict[str, list[str]] = {bucket: [] for bucket in PARAM_BUCKETS}
    for url in all_urls:
        query = urlsplit(url).query
        if not query:
            continue
        param_names = {k.lower() for k in parse_qs(query, keep_blank_values=True)}
        for bucket, target_params in PARAM_BUCKETS.items():
            if param_names & target_params:
                bucketed[bucket].append(url)

    param_counts: dict[str, int] = {}
    for bucket, urls in bucketed.items():
        out_path = results_dir / f"{domain}-params-{bucket}.txt"
        out_path.write_text(("\n".join(urls) + "\n") if urls else "", encoding="utf-8")
        param_counts[bucket] = len(urls)

    return param_counts


def collect_base_urls(domain: str, results_dir: Path, limit: int = MAX_BASE_URLS) -> list[str]:
    """Collect unique scheme://netloc base URLs from <domain>-live-urls.txt, capped at limit."""
    live_path = results_dir / f"{domain}-live-urls.txt"
    base_urls: list[str] = []
    seen: set[str] = set()

    if live_path.is_file():
        for raw in live_path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw.strip()
            if not line:
                continue
            token = line.split()[0]
            if not token.startswith(("http://", "https://")):
                continue
            parsed = urlsplit(token)
            if not parsed.netloc:
                continue
            base = f"{parsed.scheme}://{parsed.netloc}"
            if base not in seen:
                seen.add(base)
                base_urls.append(base)
                if len(base_urls) >= limit:
                    break

    if not base_urls:
        base_urls.append(f"https://{domain}")
    return base_urls


def probe_base_url(
    base_url: str,
    opener: Any,
    headers: dict[str, str],
) -> list[dict[str, str]]:
    """Run HackTricks sensitive-file and cache-poisoning probes against a single base URL."""
    findings: list[dict[str, str]] = []
    base = base_url.rstrip("/")

    # 1. /.git/HEAD
    git_url = f"{base}/.git/HEAD"
    status, _, body = http_request(opener, git_url, headers=headers)
    if status == 200 and "ref: refs/" in body:
        findings.append(
            _make_finding(
                category="sensitive_file",
                severity="high",
                title="Exposed .git/HEAD",
                target=git_url,
                detail=f"Git repository metadata exposed ({body.strip().splitlines()[0][:80]})",
            )
        )

    # 2. /.env
    env_url = f"{base}/.env"
    status, _, body = http_request(opener, env_url, headers=headers)
    if status == 200:
        matched_keys = [k for k in ("APP_KEY=", "DB_PASSWORD=", "AWS_") if k in body]
        if matched_keys:
            findings.append(
                _make_finding(
                    category="sensitive_file",
                    severity="critical",
                    title="Exposed .env File",
                    target=env_url,
                    detail=f"Environment file contains sensitive keys: {', '.join(matched_keys)}",
                )
            )

    # 3. /.well-known/openid-configuration
    oidc_url = f"{base}/.well-known/openid-configuration"
    status, _, body = http_request(opener, oidc_url, headers=headers)
    if status == 200 and body:
        try:
            oidc_data = json.loads(body)
        except json.JSONDecodeError:
            oidc_data = None
        if isinstance(oidc_data, dict) and oidc_data.get("issuer"):
            findings.append(
                _make_finding(
                    category="well_known",
                    severity="info",
                    title="OpenID Configuration Exposed",
                    target=oidc_url,
                    detail=f"issuer={oidc_data.get('issuer')}",
                )
            )

    # 4. /robots.txt
    robots_url = f"{base}/robots.txt"
    status, _, body = http_request(opener, robots_url, headers=headers)
    if status == 200 and body:
        disallows: list[str] = []
        for line in body.splitlines():
            stripped = line.strip()
            if stripped.lower().startswith("disallow:"):
                val = stripped.split(":", 1)[1].strip()
                if val:
                    disallows.append(val)
        if disallows:
            sample = ", ".join(disallows[:10])
            findings.append(
                _make_finding(
                    category="well_known",
                    severity="info",
                    title="robots.txt Disallow Entries",
                    target=robots_url,
                    detail=f"{len(disallows)} Disallow entries (sample: {sample})",
                )
            )

    # 5. /crossdomain.xml
    cross_url = f"{base}/crossdomain.xml"
    status, _, body = http_request(opener, cross_url, headers=headers)
    if status == 200 and CROSSDOMAIN_WILDCARD_RE.search(body):
        findings.append(
            _make_finding(
                category="well_known",
                severity="medium",
                title="Permissive crossdomain.xml (Wildcard)",
                target=cross_url,
                detail='crossdomain.xml allows access from domain="*"',
            )
        )

    # 6. Unkeyed Cache Poisoning Canary Probe
    canary_headers = dict(headers)
    canary_headers["X-Forwarded-Host"] = CANARY_HOST
    status, resp_headers, body = http_request(opener, f"{base}/", headers=canary_headers)
    if status is not None:
        reflected_in_body = CANARY_HOST in body
        reflected_headers = [k for k, v in resp_headers.items() if CANARY_HOST in v]
        present_cache_headers = [h for h in CACHE_HEADER_NAMES if h in resp_headers]
        if (reflected_in_body or reflected_headers) and present_cache_headers:
            where = []
            if reflected_in_body:
                where.append("body")
            if reflected_headers:
                where.append(f"headers({', '.join(reflected_headers)})")
            findings.append(
                _make_finding(
                    category="cache_poisoning",
                    severity="medium",
                    title="Potential Unkeyed Cache Poisoning (X-Forwarded-Host)",
                    target=f"{base}/",
                    detail=(
                        f"Canary reflected in {' & '.join(where)} with cache headers: "
                        f"{', '.join(present_cache_headers)}"
                    ),
                )
            )

    return findings


def probe_firebase_rtdb(
    domain: str,
    opener: Any,
    headers: dict[str, str],
) -> dict[str, str] | None:
    """Check if https://<brand>.firebaseio.com/.json is publicly readable."""
    brand = extract_brand(domain)
    fb_url = f"https://{brand}.firebaseio.com/.json"
    status, _, body = http_request(opener, fb_url, headers=headers)
    if status != 200 or not body or "Permission denied" in body:
        return None
    try:
        json.loads(body)
    except json.JSONDecodeError:
        return None

    return _make_finding(
        category="cloud_firebase",
        severity="high",
        title="Publicly Readable Firebase RTDB",
        target=fb_url,
        detail=f"Firebase RTDB returned HTTP 200 JSON without authentication for brand '{brand}'",
    )


def search_github_leaks(
    domain: str,
    opener: Any,
    token: str | None = None,
) -> list[dict[str, str]]:
    """Optional GitHub Code Search for '<domain>' using GITHUB_TOKEN; graceful no-op on 403/429."""
    if token is None:
        token = os.environ.get("GITHUB_TOKEN", "").strip()
    if not token:
        return []

    query = urllib.parse.quote(f'"{domain}"')
    api_url = f"https://api.github.com/search/code?q={query}&per_page=5"
    req_headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "User-Agent": DEFAULT_USER_AGENT,
    }
    status, _, body = http_request(opener, api_url, headers=req_headers)
    if status in (None, 401, 403, 429) or status >= 400:
        return []

    try:
        payload = json.loads(body)
    except json.JSONDecodeError:
        return []

    total_count = int(payload.get("total_count", 0) or 0)
    if total_count <= 0:
        return []

    sample_urls = [
        str(item.get("html_url"))
        for item in payload.get("items", [])[:3]
        if isinstance(item, dict) and item.get("html_url")
    ]
    detail = f"GitHub code search returned {total_count} matches"
    if sample_urls:
        detail = f"{detail} (sample: {', '.join(sample_urls)})"

    return [
        _make_finding(
            category="github_search",
            severity="medium",
            title="Potential GitHub Code Search Matches",
            target=domain,
            detail=detail,
        )
    ]


def write_outputs(
    domain: str,
    results_dir: Path,
    param_counts: dict[str, int],
    findings: list[dict[str, str]],
) -> tuple[Path, Path]:
    """Write <domain>-hacktricks.txt and <domain>-hacktricks.json into results_dir."""
    results_dir.mkdir(parents=True, exist_ok=True)
    generated_at = datetime.now(timezone.utc).isoformat()

    json_payload = {
        "domain": domain,
        "generated_at": generated_at,
        "param_counts": param_counts,
        "findings": findings,
    }

    txt_lines = [
        f"HackTricks Security Checks Report for {domain}",
        "=" * 60,
        "Parameter Buckets:",
    ]
    for bucket, count in param_counts.items():
        txt_lines.append(f"  {bucket}: {count}")
    txt_lines.extend(["", f"Findings ({len(findings)}):"])
    if findings:
        for item in findings:
            txt_lines.append(
                f"  [{item['severity'].upper()}] [{item['category']}] {item['title']} "
                f"({item['target']}) - {item['detail']}"
            )
    else:
        txt_lines.append("  None detected")

    txt_path = results_dir / f"{domain}-hacktricks.txt"
    json_path = results_dir / f"{domain}-hacktricks.json"
    txt_path.write_text("\n".join(txt_lines) + "\n", encoding="utf-8")
    json_path.write_text(json.dumps(json_payload, indent=2) + "\n", encoding="utf-8")
    return txt_path, json_path


def run_checks(
    domain: str,
    results_dir: Path,
    threads: int = 10,
    headers: dict[str, str] | None = None,
    proxy_url: str | None = None,
    passive: bool = False,
    opener: Any = None,
) -> tuple[Path, Path]:
    """Execute all HackTricks checks and write report artifacts."""
    active_opener = opener if opener is not None else build_opener(proxy_url)
    custom_headers = headers or {}
    findings: list[dict[str, str]] = []

    # a) DNS & Email Security Audit
    findings.extend(run_dns_email_audit(domain))

    # b) URL/Parameter Triage (gf-style bucketing)
    param_counts = bucket_urls_by_params(domain, results_dir)

    # c) HackTricks High-Signal Web & Cloud Probes (skipped if --passive)
    if not passive:
        base_urls = collect_base_urls(domain, results_dir, limit=MAX_BASE_URLS)
        workers = max(1, threads)
        with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
            futures = [
                executor.submit(probe_base_url, base, active_opener, custom_headers)
                for base in base_urls
            ]
            fb_future = executor.submit(probe_firebase_rtdb, domain, active_opener, custom_headers)
            for fut in concurrent.futures.as_completed(futures):
                findings.extend(fut.result())
            fb_res = fb_future.result()
            if fb_res is not None:
                findings.append(fb_res)

    # d) GitHub Code Search (optional)
    findings.extend(search_github_leaks(domain, active_opener))

    # e) Write outputs
    return write_outputs(domain, results_dir, param_counts, findings)


def build_arg_parser() -> argparse.ArgumentParser:
    """Build CLI argument parser."""
    parser = argparse.ArgumentParser(
        description="HackTricks-inspired DNS, parameter triage, web/cloud, and GitHub checks."
    )
    parser.add_argument("--domain", required=True, help="Target domain (e.g. example.com)")
    parser.add_argument(
        "--results-dir",
        default="results",
        help="Directory containing scan artifacts and outputs (default: results)",
    )
    parser.add_argument(
        "--threads",
        type=int,
        default=10,
        help="Concurrent worker threads for active probes (default: 10)",
    )
    parser.add_argument(
        "-H",
        "--header",
        action="append",
        dest="headers",
        help="Custom HTTP header in 'Name: Value' format (repeatable)",
    )
    parser.add_argument(
        "-x",
        "--proxy",
        default=None,
        help="HTTP/HTTPS proxy URL (e.g. http://127.0.0.1:8080)",
    )
    parser.add_argument(
        "--passive",
        action="store_true",
        help="Skip active HTTP probes to target; run DNS, GitHub search, and local URL bucketing only",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    args = build_arg_parser().parse_args(argv)
    headers = parse_headers(args.headers)
    txt_path, json_path = run_checks(
        domain=args.domain,
        results_dir=Path(args.results_dir),
        threads=args.threads,
        headers=headers,
        proxy_url=args.proxy,
        passive=args.passive,
    )
    print(f"[+] Wrote {txt_path}")
    print(f"[+] Wrote {json_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
