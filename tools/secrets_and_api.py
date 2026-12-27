#!/usr/bin/env python3
"""JS & endpoint secret scanning plus GraphQL, OpenAPI, and AI/LLM/MCP probing."""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import re
import ssl
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

MAX_JS_URLS = 50
REQUEST_TIMEOUT = 4.0
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
DEFAULT_USER_AGENT = "Mozilla/5.0 (compatible; parrot-recon/1.0)"

SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("AWS Access Key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("GitHub Token", re.compile(r"ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,}")),
    ("Slack Token", re.compile(r"xox[baprs]-[0-9A-Za-z-]{10,}")),
    ("Stripe Live Key", re.compile(r"sk_live_[0-9a-zA-Z]{24,}")),
    ("Google API Key", re.compile(r"AIza[0-9A-Za-z\-_]{35}")),
    ("Private Key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
)

GRAPHQL_PATHS = ("/graphql", "/api/graphql")
GRAPHQL_INTROSPECTION_PAYLOAD = json.dumps({"query": "{__schema{types{name}}}"}).encode("utf-8")

OPENAPI_PATHS = ("/swagger.json", "/openapi.json", "/v3/api-docs")
AI_MCP_PATHS = ("/v1/models", "/api/tags", "/mcp", "/sse")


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
    opener: urllib.request.OpenerDirector,
    url: str,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    data: bytes | None = None,
    timeout: float = REQUEST_TIMEOUT,
) -> tuple[int | None, dict[str, str], str]:
    """Perform an HTTP request and return (status_code, lowercased_headers, body_text)."""
    req_headers: dict[str, str] = {"User-Agent": DEFAULT_USER_AGENT}
    if headers:
        req_headers.update(headers)

    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with opener.open(req, timeout=timeout) as resp:
            status = getattr(resp, "status", None) or resp.getcode()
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


def mask_secret(secret: str) -> str:
    """Mask a matched secret using first 6 + '...' + last 4 characters."""
    if len(secret) <= 10:
        if len(secret) <= 4:
            return "***"
        return f"{secret[:2]}...{secret[-2:]}"
    return f"{secret[:6]}...{secret[-4:]}"


def _read_url_file(path: Path) -> list[str]:
    """Read non-empty lines from a URL list file if it exists."""
    if not path.is_file():
        return []
    lines: list[str] = []
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        candidate = raw.strip()
        if candidate and candidate.startswith(("http://", "https://")):
            lines.append(candidate)
    return lines


def collect_js_urls(
    domain: str,
    results_dir: Path,
    limit: int = MAX_JS_URLS,
) -> list[str]:
    """Collect unique .js URLs from <domain>-crawl-urls.txt and <domain>-live-urls.txt."""
    sources = [
        results_dir / f"{domain}-crawl-urls.txt",
        results_dir / f"{domain}-live-urls.txt",
    ]
    seen: set[str] = set()
    js_urls: list[str] = []

    for src in sources:
        for url in _read_url_file(src):
            if url in seen:
                continue
            parsed = urlsplit(url)
            if parsed.path.lower().endswith(".js"):
                seen.add(url)
                js_urls.append(url)
                if len(js_urls) >= limit:
                    return js_urls
    return js_urls


def scan_js_url(
    url: str,
    opener: urllib.request.OpenerDirector,
    headers: dict[str, str],
) -> list[dict[str, Any]]:
    """Fetch a single JS URL and scan its contents for high-signal secret patterns."""
    status, _, body = http_request(opener, url, method="GET", headers=headers)
    if status is None or not body:
        return []

    findings: list[dict[str, Any]] = []
    seen_matches: set[tuple[str, str]] = set()
    for secret_type, pattern in SECRET_PATTERNS:
        for match in pattern.finditer(body):
            masked = mask_secret(match.group(0))
            key = (secret_type, masked)
            if key in seen_matches:
                continue
            seen_matches.add(key)
            findings.append(
                {
                    "url": url,
                    "status_code": status,
                    "type": secret_type,
                    "masked_value": masked,
                }
            )
    return findings


def scan_js_secrets(
    domain: str,
    results_dir: Path,
    opener: urllib.request.OpenerDirector,
    headers: dict[str, str],
    threads: int = 10,
) -> tuple[list[str], list[dict[str, Any]]]:
    """Scan up to MAX_JS_URLS JavaScript URLs concurrently for secrets."""
    js_urls = collect_js_urls(domain, results_dir, limit=MAX_JS_URLS)
    if not js_urls:
        return [], []

    findings: list[dict[str, Any]] = []
    workers = max(1, threads)
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
        future_map = {
            executor.submit(scan_js_url, url, opener, headers): url
            for url in js_urls
        }
        for fut in concurrent.futures.as_completed(future_map):
            findings.extend(fut.result())

    findings.sort(key=lambda item: (item["type"], item["url"], item["masked_value"]))
    return js_urls, findings


def collect_base_urls(domain: str, results_dir: Path) -> list[str]:
    """Extract unique scheme://netloc base URLs from <domain>-live-urls.txt or fallback."""
    live_file = results_dir / f"{domain}-live-urls.txt"
    seen: set[str] = set()
    base_urls: list[str] = []

    for url in _read_url_file(live_file):
        parsed = urlsplit(url)
        if parsed.scheme in ("http", "https") and parsed.netloc:
            base = f"{parsed.scheme}://{parsed.netloc}"
            if base not in seen:
                seen.add(base)
                base_urls.append(base)

    if not base_urls:
        base_urls.append(f"https://{domain}")
    return base_urls


def _parse_json_dict(body: str) -> dict[str, Any] | None:
    """Safely parse a JSON object from response text."""
    try:
        parsed = json.loads(body)
    except (json.JSONDecodeError, ValueError):
        return None
    return parsed if isinstance(parsed, dict) else None


def _probe_graphql(
    base_url: str,
    path: str,
    opener: urllib.request.OpenerDirector,
    headers: dict[str, str],
) -> dict[str, Any] | None:
    """Probe a GraphQL endpoint for enabled introspection."""
    target = f"{base_url}{path}"
    req_headers = dict(headers)
    req_headers.setdefault("Content-Type", "application/json")
    status, _, body = http_request(
        opener,
        target,
        method="POST",
        headers=req_headers,
        data=GRAPHQL_INTROSPECTION_PAYLOAD,
    )
    if status != 200 or not body:
        return None

    parsed = _parse_json_dict(body)
    if not parsed:
        return None
    data = parsed.get("data")
    if isinstance(data, dict) and "__schema" in data:
        schema = data.get("__schema")
        type_count = len(schema.get("types", [])) if isinstance(schema, dict) else 0
        return {
            "category": "graphql_introspection",
            "base_url": base_url,
            "path": path,
            "url": target,
            "status_code": status,
            "detail": f"Introspection enabled ({type_count} types)",
        }
    return None


def _probe_openapi(
    base_url: str,
    path: str,
    opener: urllib.request.OpenerDirector,
    headers: dict[str, str],
) -> dict[str, Any] | None:
    """Probe for exposed OpenAPI/Swagger specification JSON."""
    target = f"{base_url}{path}"
    status, _, body = http_request(opener, target, method="GET", headers=headers)
    if status != 200 or not body:
        return None

    parsed = _parse_json_dict(body)
    if not parsed:
        return None
    if any(key in parsed for key in ("openapi", "swagger", "paths")):
        spec_version = parsed.get("openapi") or parsed.get("swagger") or "unknown"
        path_count = len(parsed["paths"]) if isinstance(parsed.get("paths"), dict) else 0
        return {
            "category": "openapi_exposure",
            "base_url": base_url,
            "path": path,
            "url": target,
            "status_code": status,
            "detail": f"Exposed spec (version: {spec_version}, paths: {path_count})",
        }
    return None


def _probe_ai_mcp(
    base_url: str,
    path: str,
    opener: urllib.request.OpenerDirector,
    headers: dict[str, str],
) -> dict[str, Any] | None:
    """Probe for exposed AI/LLM/MCP endpoints."""
    target = f"{base_url}{path}"
    status, resp_headers, body = http_request(opener, target, method="GET", headers=headers)
    if status != 200:
        return None

    content_type = resp_headers.get("content-type", "").lower()
    if path == "/v1/models":
        parsed = _parse_json_dict(body)
        if parsed and (isinstance(parsed.get("data"), list) or parsed.get("object") == "list" or "models" in parsed):
            return {
                "category": "ai_llm_mcp",
                "base_url": base_url,
                "path": path,
                "url": target,
                "status_code": status,
                "detail": "Exposed OpenAI-compatible /v1/models endpoint",
            }
    elif path == "/api/tags":
        parsed = _parse_json_dict(body)
        if parsed and isinstance(parsed.get("models"), list):
            return {
                "category": "ai_llm_mcp",
                "base_url": base_url,
                "path": path,
                "url": target,
                "status_code": status,
                "detail": f"Exposed Ollama /api/tags endpoint ({len(parsed['models'])} models)",
            }
    elif path == "/mcp":
        parsed = _parse_json_dict(body)
        body_lower = body.lower()
        is_json_mcp = parsed is not None and any(
            k in parsed for k in ("jsonrpc", "protocolVersion", "capabilities", "serverInfo", "result", "error")
        )
        is_sse = "text/event-stream" in content_type
        if is_json_mcp or is_sse or ("mcp" in body_lower and "text/html" not in content_type):
            return {
                "category": "ai_llm_mcp",
                "base_url": base_url,
                "path": path,
                "url": target,
                "status_code": status,
                "detail": "Exposed MCP endpoint",
            }
    elif path == "/sse":
        is_sse = "text/event-stream" in content_type
        has_sse_frame = "event:" in body or "data:" in body
        if is_sse or (has_sse_frame and "text/html" not in content_type):
            return {
                "category": "ai_llm_mcp",
                "base_url": base_url,
                "path": path,
                "url": target,
                "status_code": status,
                "detail": "Exposed SSE stream endpoint",
            }
    return None


def probe_api_and_ai(
    domain: str,
    results_dir: Path,
    opener: urllib.request.OpenerDirector,
    headers: dict[str, str],
    threads: int = 10,
) -> tuple[list[str], list[dict[str, Any]]]:
    """Probe base URLs concurrently for GraphQL, OpenAPI, and AI/LLM/MCP exposures."""
    base_urls = collect_base_urls(domain, results_dir)
    tasks: list[tuple[str, str, str]] = []
    for base in base_urls:
        for path in GRAPHQL_PATHS:
            tasks.append(("graphql", base, path))
        for path in OPENAPI_PATHS:
            tasks.append(("openapi", base, path))
        for path in AI_MCP_PATHS:
            tasks.append(("ai_mcp", base, path))

    findings: list[dict[str, Any]] = []
    workers = max(1, threads)

    def _run_task(kind: str, base: str, path: str) -> dict[str, Any] | None:
        if kind == "graphql":
            return _probe_graphql(base, path, opener, headers)
        if kind == "openapi":
            return _probe_openapi(base, path, opener, headers)
        return _probe_ai_mcp(base, path, opener, headers)

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
        futures = [
            executor.submit(_run_task, kind, base, path)
            for kind, base, path in tasks
        ]
        for fut in concurrent.futures.as_completed(futures):
            res = fut.result()
            if res is not None:
                findings.append(res)

    findings.sort(key=lambda item: (item["category"], item["url"]))
    return base_urls, findings


def write_secrets_outputs(
    domain: str,
    results_dir: Path,
    js_urls: list[str],
    findings: list[dict[str, Any]],
) -> tuple[Path, Path]:
    """Write <domain>-secrets.txt and <domain>-secrets.json into results_dir."""
    results_dir.mkdir(parents=True, exist_ok=True)
    generated_at = datetime.now(timezone.utc).isoformat()

    json_payload = {
        "domain": domain,
        "generated_at": generated_at,
        "scanned_js_count": len(js_urls),
        "scanned_js_urls": js_urls,
        "findings": findings,
    }

    txt_lines = [
        f"JS & Endpoint Secret Scan Report for {domain}",
        "=" * 60,
        f"JS URLs Scanned: {len(js_urls)}",
        f"Secrets Found:   {len(findings)}",
        "",
    ]
    if findings:
        for item in findings:
            txt_lines.append(
                f"  [{item['type']}] {item['masked_value']} ({item['url']}) [HTTP {item['status_code']}]"
            )
    else:
        txt_lines.append("  None detected")

    txt_path = results_dir / f"{domain}-secrets.txt"
    json_path = results_dir / f"{domain}-secrets.json"
    txt_path.write_text("\n".join(txt_lines) + "\n", encoding="utf-8")
    json_path.write_text(json.dumps(json_payload, indent=2) + "\n", encoding="utf-8")
    return txt_path, json_path


def write_api_ai_outputs(
    domain: str,
    results_dir: Path,
    base_urls: list[str],
    findings: list[dict[str, Any]],
) -> tuple[Path, Path]:
    """Write <domain>-api-ai.txt and <domain>-api-ai.json into results_dir."""
    results_dir.mkdir(parents=True, exist_ok=True)
    generated_at = datetime.now(timezone.utc).isoformat()

    json_payload = {
        "domain": domain,
        "generated_at": generated_at,
        "probed_base_urls": base_urls,
        "findings": findings,
    }

    txt_lines = [
        f"API, GraphQL, OpenAPI & AI/LLM/MCP Probe Report for {domain}",
        "=" * 60,
        f"Base URLs Probed: {len(base_urls)}",
        f"Exposures Found:  {len(findings)}",
        "",
    ]
    if findings:
        for item in findings:
            txt_lines.append(
                f"  [{item['category']}] {item['url']} [HTTP {item['status_code']}] - {item['detail']}"
            )
    else:
        txt_lines.append("  None detected")

    txt_path = results_dir / f"{domain}-api-ai.txt"
    json_path = results_dir / f"{domain}-api-ai.json"
    txt_path.write_text("\n".join(txt_lines) + "\n", encoding="utf-8")
    json_path.write_text(json.dumps(json_payload, indent=2) + "\n", encoding="utf-8")
    return txt_path, json_path


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="JS secret scanning and GraphQL/OpenAPI/AI/MCP endpoint probing"
    )
    parser.add_argument("--domain", required=True, help="Target domain")
    parser.add_argument(
        "--results-dir",
        default="results",
        help="Results directory (default: results)",
    )
    parser.add_argument(
        "--threads",
        type=int,
        default=10,
        help="Concurrent worker threads (default: 10)",
    )
    parser.add_argument(
        "-H",
        "--header",
        action="append",
        default=[],
        help="Custom HTTP header (repeatable, e.g. -H 'Authorization: Bearer ...')",
    )
    parser.add_argument(
        "-x",
        "--proxy",
        default=None,
        help="Proxy URL (e.g. http://127.0.0.1:8080)",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    domain = args.domain.strip()
    results_dir = Path(args.results_dir)
    threads = max(1, args.threads)
    headers = parse_headers(args.header)
    opener = build_opener(args.proxy)

    js_urls, secret_findings = scan_js_secrets(
        domain=domain,
        results_dir=results_dir,
        opener=opener,
        headers=headers,
        threads=threads,
    )
    write_secrets_outputs(domain, results_dir, js_urls, secret_findings)

    base_urls, api_ai_findings = probe_api_and_ai(
        domain=domain,
        results_dir=results_dir,
        opener=opener,
        headers=headers,
        threads=threads,
    )
    write_api_ai_outputs(domain, results_dir, base_urls, api_ai_findings)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
