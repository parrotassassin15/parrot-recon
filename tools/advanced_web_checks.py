#!/usr/bin/env python3
"""Advanced web security checks: OAuth/OIDC audit, HTTP desync differential, SSTI & prototype pollution."""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

REQUEST_TIMEOUT = 4.0
DESYNC_TIMEOUT = 3.0
MAX_BASE_URLS = 10
MAX_PARAM_URLS = 15
MAX_RESPONSE_BYTES = 1024 * 1024
DEFAULT_USER_AGENT = "Mozilla/5.0 (compatible; parrot-recon/1.0)"
OAUTH_CANARY_REDIRECT = "https://evil.parrot-canary.example/cb"
OAUTH_CANARY_HOST = "evil.parrot-canary.example"


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Prevent urllib from automatically following HTTP 3xx redirects."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> None:
        return None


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


def build_opener(
    proxy_url: str | None = None,
    follow_redirects: bool = True,
) -> urllib.request.OpenerDirector:
    """Build a urllib opener with unverified TLS context and optional proxy/redirect control."""
    ssl_ctx = ssl._create_unverified_context()
    handlers: list[urllib.request.BaseHandler] = [urllib.request.HTTPSHandler(context=ssl_ctx)]
    if not follow_redirects:
        handlers.append(_NoRedirectHandler())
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
    timeout: float = REQUEST_TIMEOUT,
) -> tuple[int | None, dict[str, str], str]:
    """Perform an HTTP request and return (status_code, lowercased_headers, body_text)."""
    req_headers: dict[str, str] = {"User-Agent": DEFAULT_USER_AGENT}
    if headers:
        req_headers.update(headers)

    req = urllib.request.Request(url, headers=req_headers, method=method)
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


def read_lines(path: Path) -> list[str]:
    """Read non-empty stripped lines from a file if it exists."""
    if not path.is_file():
        return []
    with path.open("r", encoding="utf-8", errors="replace") as fh:
        return [line.strip() for line in fh if line.strip()]


def load_base_urls(domain: str, results_dir: Path) -> list[str]:
    """Load up to MAX_BASE_URLS base URLs from <domain>-live-urls.txt (fallback https://<domain>)."""
    live_file = results_dir / f"{domain}-live-urls.txt"
    bases: list[str] = []
    seen: set[str] = set()
    for line in read_lines(live_file):
        candidate = line.split()[0]
        parsed = urlsplit(candidate)
        if parsed.scheme in ("http", "https") and parsed.netloc:
            base = f"{parsed.scheme}://{parsed.netloc}"
            if base not in seen:
                seen.add(base)
                bases.append(base)
                if len(bases) >= MAX_BASE_URLS:
                    break
    if not bases:
        bases.append(f"https://{domain}")
    return bases


def load_param_urls(domain: str, results_dir: Path) -> list[str]:
    """Load up to MAX_PARAM_URLS parameterized URLs from params/live files."""
    candidates: list[str] = []
    seen: set[str] = set()
    sources = (
        results_dir / f"{domain}-params-xss.txt",
        results_dir / f"{domain}-params-sqli.txt",
        results_dir / f"{domain}-live-urls.txt",
    )
    for src in sources:
        for line in read_lines(src):
            url = line.split()[0]
            parsed = urlsplit(url)
            if parsed.scheme in ("http", "https") and parsed.netloc and "=" in parsed.query:
                if url not in seen:
                    seen.add(url)
                    candidates.append(url)
                    if len(candidates) >= MAX_PARAM_URLS:
                        return candidates
    return candidates


def audit_oauth_oidc(
    base_url: str,
    opener: urllib.request.OpenerDirector,
    no_redirect_opener: urllib.request.OpenerDirector,
    headers: dict[str, str],
) -> list[dict[str, str]]:
    """Probe OIDC/OAuth well-known metadata and test authorization_endpoint for redirect/state issues."""
    findings: list[dict[str, str]] = []
    well_known_paths = (
        "/.well-known/openid-configuration",
        "/.well-known/oauth-authorization-server",
    )
    tested_endpoints: set[str] = set()

    for wk_path in well_known_paths:
        meta_url = f"{base_url.rstrip('/')}{wk_path}"
        status, _, body = http_request(opener, meta_url, headers=headers)
        if status != 200 or not body:
            continue
        try:
            meta = json.loads(body)
        except json.JSONDecodeError:
            continue
        if not isinstance(meta, dict):
            continue

        auth_endpoint = meta.get("authorization_endpoint")
        if not isinstance(auth_endpoint, str) or not auth_endpoint.startswith(("http://", "https://")):
            continue
        if auth_endpoint in tested_endpoints:
            continue
        tested_endpoints.add(auth_endpoint)

        sep = "&" if "?" in auth_endpoint else "?"
        probe_url = (
            f"{auth_endpoint}{sep}"
            f"response_type=code&client_id=parrot-recon"
            f"&redirect_uri={urllib.parse.quote(OAUTH_CANARY_REDIRECT, safe='')}"
        )
        probe_status, probe_headers, _ = http_request(
            no_redirect_opener, probe_url, headers=headers
        )
        if probe_status is None:
            continue

        location = probe_headers.get("location", "")
        if 300 <= probe_status < 400 and OAUTH_CANARY_HOST in location.lower():
            findings.append(
                {
                    "category": "oauth_oidc",
                    "severity": "high",
                    "title": "OAuth/OIDC Open Redirect via redirect_uri",
                    "target": auth_endpoint,
                    "detail": (
                        f"Metadata {wk_path} authorization_endpoint redirected ({probe_status}) "
                        f"to canary Location: {location}"
                    ),
                }
            )
        elif probe_status == 200:
            findings.append(
                {
                    "category": "oauth_oidc",
                    "severity": "medium",
                    "title": "OAuth/OIDC Authorization Endpoint Accepts Missing state",
                    "target": auth_endpoint,
                    "detail": (
                        f"Metadata {wk_path} authorization_endpoint returned HTTP 200 "
                        f"for unvalidated redirect_uri without state parameter"
                    ),
                }
            )

    return findings


def _raw_http_send(
    host: str,
    port: int,
    use_tls: bool,
    payload: bytes,
    timeout: float = DESYNC_TIMEOUT,
) -> tuple[str, str]:
    """Send a raw HTTP/1.1 payload over TCP/TLS and return (status_kind, first_line)."""
    sock = socket.create_connection((host, port), timeout=timeout)
    try:
        sock.settimeout(timeout)
        if use_tls:
            ctx = ssl._create_unverified_context()
            sock = ctx.wrap_socket(sock, server_hostname=host)
        sock.sendall(payload)
        chunk = sock.recv(1024)
        if not chunk:
            return ("eof", "")
        first_line = chunk.split(b"\r\n", 1)[0].decode("latin-1", errors="replace")
        return ("ok", first_line)
    except (socket.timeout, TimeoutError):
        return ("timeout", "")
    except OSError as exc:
        return ("error", str(exc))
    finally:
        try:
            sock.close()
        except OSError:
            pass


def check_http_desync(
    base_url: str,
    headers: dict[str, str],
    proxy_url: str | None = None,
) -> list[dict[str, str]]:
    """Non-poisoning TE/CL differential check using Connection: close and short timeout."""
    if proxy_url:
        return []

    parsed = urlsplit(base_url)
    host = parsed.hostname
    if not host:
        return []
    use_tls = parsed.scheme == "https"
    port = parsed.port or (443 if use_tls else 80)

    extra_hdrs = "".join(f"{k}: {v}\r\n" for k, v in headers.items())
    baseline_req = (
        f"HEAD / HTTP/1.1\r\n"
        f"Host: {parsed.netloc}\r\n"
        f"User-Agent: {DEFAULT_USER_AGENT}\r\n"
        f"{extra_hdrs}"
        f"Connection: close\r\n\r\n"
    ).encode("latin-1", errors="replace")

    base_kind, base_line = _raw_http_send(host, port, use_tls, baseline_req, timeout=DESYNC_TIMEOUT)
    if base_kind != "ok":
        return []

    # Send conflicting Content-Length: 6 with 5-byte chunk terminator '0\r\n\r\n'
    # and Connection: close so no keep-alive socket can be poisoned.
    desync_req = (
        f"HEAD / HTTP/1.1\r\n"
        f"Host: {parsed.netloc}\r\n"
        f"User-Agent: {DEFAULT_USER_AGENT}\r\n"
        f"{extra_hdrs}"
        f"Content-Length: 6\r\n"
        f"Transfer-Encoding: chunked\r\n"
        f"Connection: close\r\n\r\n"
        f"0\r\n\r\n"
    ).encode("latin-1", errors="replace")

    probe_kind, probe_line = _raw_http_send(host, port, use_tls, desync_req, timeout=DESYNC_TIMEOUT)
    if probe_kind == "timeout":
        return [
            {
                "category": "http_desync",
                "severity": "medium",
                "title": "Potential HTTP Request Smuggling (TE/CL Timing Differential)",
                "target": base_url,
                "detail": (
                    f"Baseline HEAD succeeded ({base_line}), but conflicting CL=6/TE=chunked "
                    f"probe timed out after {DESYNC_TIMEOUT:.1f}s"
                ),
            }
        ]
    if probe_kind == "ok" and "500" in probe_line and "500" not in base_line:
        return [
            {
                "category": "http_desync",
                "severity": "low",
                "title": "Ambiguous TE/CL Header Handling (HTTP 500 Differential)",
                "target": base_url,
                "detail": (
                    f"Baseline HEAD returned ({base_line}), conflicting CL/TE probe returned ({probe_line})"
                ),
            }
        ]
    return []


def _replace_param_values(url: str, payload: str) -> str:
    """Return URL with all query parameter values replaced by payload."""
    parsed = urlsplit(url)
    params = parse_qsl(parsed.query, keep_blank_values=True)
    mutated = [(k, payload) for k, _ in params]
    return urlunsplit(
        (parsed.scheme, parsed.netloc, parsed.path, urlencode(mutated), parsed.fragment)
    )


def _append_query_param(url: str, key: str, value: str) -> str:
    """Append a single query parameter to URL."""
    parsed = urlsplit(url)
    sep = "&" if parsed.query else ""
    new_query = f"{parsed.query}{sep}{urllib.parse.quote(key, safe='[]')}={urllib.parse.quote(value, safe='')}"
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, new_query, parsed.fragment))


def check_ssti_and_proto_pollution(
    url: str,
    opener: urllib.request.OpenerDirector,
    headers: dict[str, str],
) -> list[dict[str, str]]:
    """Run baseline-diffed SSTI ({{7*7}}, ${7*7}) and Prototype Pollution (__proto__[parrotCanary]=1) checks."""
    findings: list[dict[str, str]] = []
    base_status, _, base_body = http_request(opener, url, headers=headers)
    if base_status is None:
        return findings

    baseline_has_49 = "49" in base_body
    baseline_has_canary = "parrotCanary" in base_body

    # SSTI probes
    for expr in ("{{7*7}}", "${7*7}"):
        test_url = _replace_param_values(url, expr)
        status, _, body = http_request(opener, test_url, headers=headers)
        if status is not None and "49" in body and not baseline_has_49:
            findings.append(
                {
                    "category": "ssti",
                    "severity": "high",
                    "title": "Potential Server-Side Template Injection (SSTI)",
                    "target": test_url,
                    "detail": (
                        f"Payload {expr} evaluated to '49' in response (HTTP {status}), "
                        f"absent from baseline (HTTP {base_status})"
                    ),
                }
            )
            break

    # Prototype pollution canary
    pp_url = _append_query_param(url, "__proto__[parrotCanary]", "1")
    pp_status, _, pp_body = http_request(opener, pp_url, headers=headers)
    if pp_status is not None:
        if pp_status == 500 and base_status != 500:
            findings.append(
                {
                    "category": "prototype_pollution",
                    "severity": "medium",
                    "title": "Potential Prototype Pollution (HTTP 500 Anomaly)",
                    "target": pp_url,
                    "detail": (
                        f"__proto__[parrotCanary]=1 triggered HTTP 500 "
                        f"(baseline HTTP {base_status})"
                    ),
                }
            )
        elif "parrotCanary" in pp_body and not baseline_has_canary:
            findings.append(
                {
                    "category": "prototype_pollution",
                    "severity": "medium",
                    "title": "Potential Prototype Pollution Canary Reflected",
                    "target": pp_url,
                    "detail": (
                        f"__proto__[parrotCanary]=1 reflected 'parrotCanary' in body "
                        f"(HTTP {pp_status}), absent from baseline"
                    ),
                }
            )

    return findings


def write_outputs(
    domain: str,
    results_dir: Path,
    findings: list[dict[str, str]],
) -> tuple[Path, Path]:
    """Write <domain>-advanced-web.txt and <domain>-advanced-web.json."""
    results_dir.mkdir(parents=True, exist_ok=True)
    txt_path = results_dir / f"{domain}-advanced-web.txt"
    json_path = results_dir / f"{domain}-advanced-web.json"

    lines = [
        f"# Advanced Web Checks for {domain}",
        f"# Generated: {datetime.now(timezone.utc).isoformat()}",
        f"# Total findings: {len(findings)}",
        "",
    ]
    if findings:
        for f in findings:
            lines.append(
                f"[{f['severity'].upper()}] [{f['category']}] {f['title']} | {f['target']} | {f['detail']}"
            )
    else:
        lines.append("No advanced web findings detected.")

    txt_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    payload = {
        "domain": domain,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "findings": findings,
    }
    json_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return txt_path, json_path


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse CLI arguments."""
    parser = argparse.ArgumentParser(
        description="Run OAuth/OIDC, HTTP desync, SSTI, and prototype pollution checks."
    )
    parser.add_argument("--domain", required=True, help="Target domain")
    parser.add_argument("--results-dir", default="results", help="Results directory (default: results)")
    parser.add_argument("--threads", type=int, default=10, help="Worker thread count (default: 10)")
    parser.add_argument("-H", "--header", action="append", default=[], help="Custom HTTP header (repeatable)")
    parser.add_argument("-x", "--proxy", default=None, help="HTTP/HTTPS proxy URL")
    parser.add_argument("--passive", action="store_true", help="Passive mode: exit 0 without active probes")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    args = parse_args(argv)
    if args.passive:
        return 0

    results_dir = Path(args.results_dir)
    headers = parse_headers(args.header)
    threads = max(1, args.threads)

    base_urls = load_base_urls(args.domain, results_dir)
    param_urls = load_param_urls(args.domain, results_dir)

    opener = build_opener(proxy_url=args.proxy, follow_redirects=True)
    no_redirect_opener = build_opener(proxy_url=args.proxy, follow_redirects=False)

    findings: list[dict[str, str]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as pool:
        futures = []
        for base in base_urls:
            futures.append(pool.submit(audit_oauth_oidc, base, opener, no_redirect_opener, headers))
            futures.append(pool.submit(check_http_desync, base, headers, args.proxy))
        for purl in param_urls:
            futures.append(pool.submit(check_ssti_and_proto_pollution, purl, opener, headers))

        for fut in concurrent.futures.as_completed(futures):
            try:
                findings.extend(fut.result())
            except Exception:
                continue

    write_outputs(args.domain, results_dir, findings)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
