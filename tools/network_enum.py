#!/usr/bin/env python3
"""Network service enumeration for open ports (FTP, SSH, SMTP, SNMP, SMB, LDAP, Redis, Memcached, ES, Docker)."""

from __future__ import annotations

import argparse
import http.client
import json
import re
import shutil
import socket
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SOCKET_TIMEOUT = 3.0
CMD_TIMEOUT = 6.0
SYS_DESCR_OID = (1, 3, 6, 1, 2, 1, 1, 1, 0)

NMAP_REPORT_RE = re.compile(r"^Nmap scan report for\s+(\S+)", re.IGNORECASE)
NMAP_OPEN_PORT_RE = re.compile(r"^(\d+)/(tcp|udp)\s+open\b(?:\s+(\S+))?", re.IGNORECASE)
EXTRA_HTTP_PORTS = {3000, 5000, 8000, 8080, 8443, 8888, 9000, 9090}


def read_lines(path: Path) -> list[str]:
    """Read non-empty stripped lines from a file if it exists."""
    if not path.is_file():
        return []
    with path.open("r", encoding="utf-8", errors="replace") as fh:
        return [line.strip() for line in fh if line.strip()]


def parse_open_services(results_dir: Path, domain: str) -> list[tuple[str, int, str]]:
    """Parse open (host, port, proto) tuples from nmap and naabu outputs."""
    services: list[tuple[str, int, str]] = []
    seen: set[tuple[str, int, str]] = set()

    for nmap_name in (f"{domain}-tcp-scan.nmap", f"{domain}-udp-scan.nmap"):
        nmap_path = results_dir / nmap_name
        current_host = domain
        for line in read_lines(nmap_path):
            rep = NMAP_REPORT_RE.match(line)
            if rep:
                current_host = rep.group(1).strip()
                continue
            match = NMAP_OPEN_PORT_RE.match(line)
            if match:
                port = int(match.group(1))
                proto = match.group(2).lower()
                key = (current_host, port, proto)
                if key not in seen:
                    seen.add(key)
                    services.append(key)

    naabu_path = results_dir / f"{domain}-naabu.txt"
    for line in read_lines(naabu_path):
        if ":" in line:
            host_part, port_str = line.rsplit(":", 1)
            host = host_part.strip() or domain
        else:
            host = domain
            port_str = line.strip()
        if port_str.isdigit():
            key = (host, int(port_str), "tcp")
            if key not in seen:
                seen.add(key)
                services.append(key)

    return services


def parse_open_service_details(results_dir: Path, domain: str) -> dict[tuple[str, int, str], str]:
    """Return mapping of (host, port, proto) -> nmap service name (empty string if unknown)."""
    details: dict[tuple[str, int, str], str] = {}
    for nmap_name in (f"{domain}-tcp-scan.nmap", f"{domain}-udp-scan.nmap"):
        nmap_path = results_dir / nmap_name
        current_host = domain
        for line in read_lines(nmap_path):
            rep = NMAP_REPORT_RE.match(line)
            if rep:
                current_host = rep.group(1).strip()
                continue
            match = NMAP_OPEN_PORT_RE.match(line)
            if match:
                port = int(match.group(1))
                proto = match.group(2).lower()
                svc = (match.group(3) or "").strip().lower()
                key = (current_host, port, proto)
                if key not in details or (svc and not details[key]):
                    details[key] = svc
    return details


def _read_smtp_reply(sock: socket.socket) -> str:
    """Read a single or multi-line SMTP response."""
    chunks: list[bytes] = []
    while True:
        try:
            data = sock.recv(4096)
        except (socket.timeout, TimeoutError, OSError):
            break
        if not data:
            break
        chunks.append(data)
        text = b"".join(chunks).decode("latin-1", errors="replace")
        lines = [ln for ln in text.splitlines() if ln.strip()]
        if lines and len(lines[-1]) >= 4 and lines[-1][3] == " ":
            break
        if len(b"".join(chunks)) > 16384:
            break
    return b"".join(chunks).decode("latin-1", errors="replace").strip()


def probe_smtp(host: str, port: int, timeout: float = SOCKET_TIMEOUT) -> list[dict[str, str]]:
    """Grab SMTP banner, send EHLO parrot-recon, and check VRFY postmaster."""
    findings: list[dict[str, str]] = []
    sock: socket.socket | None = None
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        sock.settimeout(timeout)
        banner = _read_smtp_reply(sock)
        if not banner:
            return findings

        sock.sendall(b"EHLO parrot-recon\r\n")
        ehlo_resp = _read_smtp_reply(sock)

        sock.sendall(b"VRFY postmaster\r\n")
        vrfy_resp = _read_smtp_reply(sock)

        try:
            sock.sendall(b"QUIT\r\n")
        except OSError:
            pass

        findings.append(
            {
                "category": "smtp",
                "severity": "info",
                "title": "SMTP Service Banner",
                "target": f"{host}:{port}/tcp",
                "detail": f"banner={banner.splitlines()[0]} | ehlo={ehlo_resp.splitlines()[0] if ehlo_resp else 'none'}",
            }
        )

        vrfy_first = vrfy_resp.splitlines()[0] if vrfy_resp else ""
        if vrfy_first[:3] in ("250", "251", "252"):
            findings.append(
                {
                    "category": "smtp",
                    "severity": "low",
                    "title": "SMTP VRFY Command Enabled",
                    "target": f"{host}:{port}/tcp",
                    "detail": f"VRFY postmaster returned: {vrfy_first}",
                }
            )
    except OSError:
        return findings
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
    return findings


def _ber_len(length: int) -> bytes:
    """Encode an ASN.1 BER length."""
    if length < 0x80:
        return bytes([length])
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _ber_tlv(tag: int, value: bytes) -> bytes:
    """Wrap value in an ASN.1 BER TLV."""
    return bytes([tag]) + _ber_len(len(value)) + value


def _ber_int(value: int) -> bytes:
    """Encode a non-negative integer as ASN.1 BER INTEGER."""
    if value == 0:
        return _ber_tlv(0x02, b"\x00")
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return _ber_tlv(0x02, raw)


def _ber_oid(oid: tuple[int, ...]) -> bytes:
    """Encode an OID tuple as ASN.1 BER OBJECT IDENTIFIER."""
    if len(oid) < 2:
        raise ValueError("OID must have at least two components")
    encoded = bytearray([oid[0] * 40 + oid[1]])
    for arc in oid[2:]:
        if arc < 0x80:
            encoded.append(arc)
        else:
            parts: list[int] = []
            val = arc
            while val > 0:
                parts.append(val & 0x7F)
                val >>= 7
            parts.reverse()
            for idx, part in enumerate(parts):
                encoded.append(part | (0x80 if idx < len(parts) - 1 else 0))
    return _ber_tlv(0x06, bytes(encoded))


def build_snmp_v1_get_request(
    community: str,
    request_id: int = 1,
    oid: tuple[int, ...] = SYS_DESCR_OID,
) -> bytes:
    """Build an SNMPv1 GetRequest packet for the specified OID."""
    varbind = _ber_tlv(0x30, _ber_oid(oid) + b"\x05\x00")
    varbind_list = _ber_tlv(0x30, varbind)
    pdu = _ber_tlv(
        0xA0,
        _ber_int(request_id) + _ber_int(0) + _ber_int(0) + varbind_list,
    )
    msg = _ber_int(0) + _ber_tlv(0x04, community.encode("ascii", errors="replace")) + pdu
    return _ber_tlv(0x30, msg)


def _read_ber_tlv(data: bytes, offset: int) -> tuple[int, bytes, int]:
    """Read one ASN.1 BER TLV starting at offset, returning (tag, value, next_offset)."""
    if offset >= len(data):
        raise ValueError("Truncated BER TLV")
    tag = data[offset]
    offset += 1
    if offset >= len(data):
        raise ValueError("Truncated BER length")
    first_len = data[offset]
    offset += 1
    if first_len < 0x80:
        length = first_len
    else:
        num_bytes = first_len & 0x7F
        if num_bytes == 0 or offset + num_bytes > len(data):
            raise ValueError("Invalid BER long length")
        length = int.from_bytes(data[offset : offset + num_bytes], "big")
        offset += num_bytes
    if offset + length > len(data):
        raise ValueError("Truncated BER value")
    return tag, data[offset : offset + length], offset + length


def parse_snmp_v1_get_response(data: bytes) -> tuple[str, str] | None:
    """Parse an SNMPv1 GetResponse packet and return (community, sysDescr_value) if valid."""
    try:
        outer_tag, outer_val, _ = _read_ber_tlv(data, 0)
        if outer_tag != 0x30:
            return None
        ver_tag, ver_val, pos = _read_ber_tlv(outer_val, 0)
        if ver_tag != 0x02 or int.from_bytes(ver_val, "big") != 0:
            return None
        comm_tag, comm_val, pos = _read_ber_tlv(outer_val, pos)
        if comm_tag != 0x04:
            return None
        community = comm_val.decode("utf-8", errors="replace")

        pdu_tag, pdu_val, _ = _read_ber_tlv(outer_val, pos)
        if pdu_tag != 0xA2:  # GetResponse-PDU
            return None
        _, _, ppos = _read_ber_tlv(pdu_val, 0)  # request-id
        err_tag, err_val, ppos = _read_ber_tlv(pdu_val, ppos)  # error-status
        if err_tag != 0x02 or int.from_bytes(err_val, "big") != 0:
            return None
        _, _, ppos = _read_ber_tlv(pdu_val, ppos)  # error-index
        vbl_tag, vbl_val, _ = _read_ber_tlv(pdu_val, ppos)
        if vbl_tag != 0x30:
            return None
        vb_tag, vb_val, _ = _read_ber_tlv(vbl_val, 0)
        if vb_tag != 0x30:
            return None
        _, _, vpos = _read_ber_tlv(vb_val, 0)  # OID
        val_tag, val_bytes, _ = _read_ber_tlv(vb_val, vpos)
        if val_tag in (0x04, 0x0C, 0x16):  # OCTET STRING / UTF8String / IA5String
            return community, val_bytes.decode("utf-8", errors="replace").strip()
        return community, val_bytes.hex()
    except ValueError:
        return None


def probe_snmp(host: str, port: int = 161, timeout: float = SOCKET_TIMEOUT) -> list[dict[str, str]]:
    """Send SNMPv1 GetRequest for sysDescr.0 with 'public' and 'private' community strings."""
    findings: list[dict[str, str]] = []
    for idx, community in enumerate(("public", "private"), start=1):
        sock: socket.socket | None = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(timeout)
            packet = build_snmp_v1_get_request(community, request_id=idx)
            sock.sendto(packet, (host, port))
            resp_bytes, _ = sock.recvfrom(4096)
            parsed = parse_snmp_v1_get_response(resp_bytes)
            if parsed is not None:
                resp_comm, sys_descr = parsed
                findings.append(
                    {
                        "category": "snmp",
                        "severity": "high" if community == "private" else "medium",
                        "title": f"SNMPv1 Default Community String ({resp_comm})",
                        "target": f"{host}:{port}/udp",
                        "detail": f"sysDescr.0={sys_descr}",
                    }
                )
        except OSError:
            continue
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
    return findings


def probe_ftp(host: str, port: int = 21, timeout: float = SOCKET_TIMEOUT) -> list[dict[str, str]]:
    """Grab FTP banner and check anonymous login (USER anonymous / PASS anonymous@)."""
    findings: list[dict[str, str]] = []
    sock: socket.socket | None = None
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        sock.settimeout(timeout)
        banner = _read_smtp_reply(sock)
        if not banner:
            return findings

        findings.append(
            {
                "category": "ftp",
                "severity": "info",
                "title": "FTP Service Banner",
                "target": f"{host}:{port}/tcp",
                "detail": f"banner={banner.splitlines()[0]}",
            }
        )

        sock.sendall(b"USER anonymous\r\n")
        user_resp = _read_smtp_reply(sock)
        sock.sendall(b"PASS anonymous@\r\n")
        pass_resp = _read_smtp_reply(sock)
        try:
            sock.sendall(b"QUIT\r\n")
        except OSError:
            pass

        pass_first = pass_resp.splitlines()[0] if pass_resp else ""
        if pass_first.startswith("230"):
            findings.append(
                {
                    "category": "ftp",
                    "severity": "high",
                    "title": "Anonymous FTP Login Allowed",
                    "target": f"{host}:{port}/tcp",
                    "detail": f"USER anonymous -> {user_resp.splitlines()[0] if user_resp else 'none'} | PASS -> {pass_first}",
                }
            )
    except OSError:
        return findings
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
    return findings


def probe_ssh(host: str, port: int = 22, timeout: float = SOCKET_TIMEOUT) -> list[dict[str, str]]:
    """Grab SSH banner with a short timeout."""
    findings: list[dict[str, str]] = []
    sock: socket.socket | None = None
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        sock.settimeout(timeout)
        data = sock.recv(1024)
        banner = data.decode("latin-1", errors="replace").strip()
        if banner:
            findings.append(
                {
                    "category": "ssh",
                    "severity": "info",
                    "title": "SSH Service Banner",
                    "target": f"{host}:{port}/tcp",
                    "detail": f"banner={banner.splitlines()[0]}",
                }
            )
    except OSError:
        return findings
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
    return findings


def _tcp_send_recv(host: str, port: int, payload: bytes, timeout: float = SOCKET_TIMEOUT) -> str:
    """Send a small TCP payload and read the response."""
    sock: socket.socket | None = None
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        sock.settimeout(timeout)
        sock.sendall(payload)
        chunks: list[bytes] = []
        while True:
            try:
                data = sock.recv(4096)
            except (socket.timeout, TimeoutError, OSError):
                break
            if not data:
                break
            chunks.append(data)
            if len(data) < 4096 or sum(len(c) for c in chunks) > 16384:
                break
        return b"".join(chunks).decode("utf-8", errors="replace")
    except OSError:
        return ""
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def probe_redis(host: str, port: int = 6379, timeout: float = SOCKET_TIMEOUT) -> list[dict[str, str]]:
    """Check for unauthenticated Redis via PING."""
    resp = _tcp_send_recv(host, port, b"PING\r\n", timeout=timeout)
    if "+PONG" in resp:
        return [
            {
                "category": "redis",
                "severity": "high",
                "title": "Unauthenticated Redis",
                "target": f"{host}:{port}/tcp",
                "detail": f"PING returned {resp.splitlines()[0].strip()}",
            }
        ]
    return []


def probe_memcached(host: str, port: int = 11211, timeout: float = SOCKET_TIMEOUT) -> list[dict[str, str]]:
    """Check for exposed Memcached via stats command."""
    resp = _tcp_send_recv(host, port, b"stats\r\n", timeout=timeout)
    if "STAT pid" in resp:
        stat_lines = [ln.strip() for ln in resp.splitlines() if ln.startswith("STAT ")]
        return [
            {
                "category": "memcached",
                "severity": "medium",
                "title": "Exposed Memcached",
                "target": f"{host}:{port}/tcp",
                "detail": "; ".join(stat_lines[:5]),
            }
        ]
    return []


def _http_get(host: str, port: int, path: str, timeout: float = SOCKET_TIMEOUT) -> tuple[int, str]:
    """Perform a plain HTTP GET request and return (status_code, body)."""
    conn: http.client.HTTPConnection | None = None
    try:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
        conn.request("GET", path, headers={"Host": f"{host}:{port}", "Connection": "close"})
        resp = conn.getresponse()
        body = resp.read(32768).decode("utf-8", errors="replace")
        return resp.status, body
    except (OSError, http.client.HTTPException):
        return 0, ""
    finally:
        if conn is not None:
            try:
                conn.close()
            except OSError:
                pass


def probe_elasticsearch(host: str, port: int = 9200, timeout: float = SOCKET_TIMEOUT) -> list[dict[str, str]]:
    """Check for unauthenticated Elasticsearch via GET /_cat/indices?v."""
    status, body = _http_get(host, port, "/_cat/indices?v", timeout=timeout)
    if status == 200:
        preview = "; ".join(ln.strip() for ln in body.splitlines()[:5] if ln.strip())
        return [
            {
                "category": "elasticsearch",
                "severity": "high",
                "title": "Unauthenticated Elasticsearch",
                "target": f"http://{host}:{port}/_cat/indices?v",
                "detail": f"HTTP 200: {preview or 'indices endpoint accessible'}",
            }
        ]
    return []


def probe_docker_api(host: str, port: int = 2375, timeout: float = SOCKET_TIMEOUT) -> list[dict[str, str]]:
    """Check for unauthenticated Docker API via GET /version."""
    status, body = _http_get(host, port, "/version", timeout=timeout)
    if status == 200 and body:
        try:
            data = json.loads(body)
        except json.JSONDecodeError:
            return []
        if isinstance(data, dict) and "ApiVersion" in data:
            return [
                {
                    "category": "docker",
                    "severity": "critical",
                    "title": "Unauthenticated Docker API",
                    "target": f"http://{host}:{port}/version",
                    "detail": f"ApiVersion={data.get('ApiVersion')} Version={data.get('Version', 'unknown')}",
                }
            ]
    return []


def _is_https_service(port: int, service_name: str) -> bool:
    """Heuristic for whether a discovered port/service uses TLS."""
    svc = service_name.lower()
    return port in (443, 8443) or "https" in svc or "ssl" in svc


def collect_extra_http_urls(
    services: list[tuple[str, int, str]],
    service_details: dict[tuple[str, int, str], str] | None = None,
) -> list[str]:
    """Return deduplicated http(s)://<host>:<port> URLs for non-standard HTTP/HTTPS ports."""
    details = service_details or {}
    urls: list[str] = []
    seen: set[str] = set()
    for host, port, proto in services:
        if proto != "tcp" or port in (80, 443):
            continue
        svc = details.get((host, port, proto), "")
        if port in EXTRA_HTTP_PORTS or "http" in svc.lower():
            scheme = "https" if _is_https_service(port, svc) else "http"
            url = f"{scheme}://{host}:{port}"
            if url not in seen:
                seen.add(url)
                urls.append(url)
    return urls


def write_extra_http_urls(
    domain: str,
    results_dir: Path,
    services: list[tuple[str, int, str]],
    service_details: dict[tuple[str, int, str], str] | None = None,
) -> Path:
    """Write <results_dir>/<domain>-extra-http-urls.txt."""
    results_dir.mkdir(parents=True, exist_ok=True)
    out_path = results_dir / f"{domain}-extra-http-urls.txt"
    urls = collect_extra_http_urls(services, service_details)
    content = "\n".join(urls) + ("\n" if urls else "")
    out_path.write_text(content, encoding="utf-8")
    return out_path


def build_manual_commands(
    services: list[tuple[str, int, str]],
    service_details: dict[tuple[str, int, str], str] | None = None,
) -> list[str]:
    """Generate ready-to-copy follow-up verification commands for discovered services."""
    details = service_details or {}
    commands: list[str] = []
    seen: set[str] = set()

    def _add(cmd: str) -> None:
        if cmd not in seen:
            seen.add(cmd)
            commands.append(cmd)

    for host, port, proto in services:
        svc = details.get((host, port, proto), "")
        if proto == "tcp" and port == 21:
            _add(f"ftp {host} {port}")
            _add(f"nmap -sV -p {port} --script=ftp-anon,ftp-syst {host}")
        elif proto == "tcp" and port == 22:
            _add(f"ssh -v -p {port} {host}")
            _add(f"nmap -p {port} --script=ssh2-enum-algos,ssh-hostkey {host}")
        elif proto == "tcp" and port in (25, 587):
            _add(f"nc -nv {host} {port}")
            _add(f"nmap -p {port} --script=smtp-commands,smtp-open-relay {host}")
        elif proto == "tcp" and port in (139, 445):
            _add(f"smbclient -N -L //{host}")
        elif proto == "udp" and port == 161:
            _add(f"snmpwalk -v2c -c public {host}:{port}")
        elif proto == "tcp" and port in (389, 636):
            scheme = "ldaps" if port == 636 else "ldap"
            _add(f"ldapsearch -H {scheme}://{host}:{port} -x -s base namingcontexts")
        elif port == 2049:
            _add(f"showmount -e {host}")
        elif proto == "tcp" and port == 3306:
            _add(f"mysql -h {host} -P {port} -u root")
        elif proto == "tcp" and port == 5432:
            _add(f"psql -h {host} -p {port} -U postgres")
        elif proto == "tcp" and port == 6379:
            _add(f"redis-cli -h {host} -p {port} ping")
        elif proto == "tcp" and port == 9200:
            _add(f"curl -sk http://{host}:{port}/_cat/indices?v")
        elif proto == "tcp" and port == 27017:
            _add(f"mongosh --host {host} --port {port}")

        if proto == "tcp" and (port in (80, 443) or port in EXTRA_HTTP_PORTS or "http" in svc.lower()):
            scheme = "https" if _is_https_service(port, svc) else "http"
            _add(f"curl -skI {scheme}://{host}:{port}/")

    return commands


def write_manual_commands(
    domain: str,
    results_dir: Path,
    services: list[tuple[str, int, str]],
    service_details: dict[tuple[str, int, str], str] | None = None,
) -> Path:
    """Write <results_dir>/<domain>-manual-commands.txt."""
    results_dir.mkdir(parents=True, exist_ok=True)
    out_path = results_dir / f"{domain}-manual-commands.txt"
    cmds = build_manual_commands(services, service_details)
    lines = [
        f"# Manual Follow-Up Commands for {domain}",
        f"# Generated: {datetime.now(timezone.utc).isoformat()}",
        "",
    ]
    if cmds:
        lines.extend(cmds)
    else:
        lines.append("# No matching open services discovered.")
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return out_path


def probe_smb(host: str, port: int) -> list[dict[str, str]]:
    """Run smbclient -N -L //<host> if smbclient is installed."""
    if not shutil.which("smbclient"):
        return []
    try:
        proc = subprocess.run(
            ["smbclient", "-N", "-L", f"//{host}"],
            capture_output=True,
            text=True,
            timeout=CMD_TIMEOUT,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    output = (proc.stdout or "") + "\n" + (proc.stderr or "")
    if proc.returncode == 0 and "Sharename" in output:
        shares = [ln.strip() for ln in output.splitlines() if "Disk" in ln or "IPC" in ln]
        return [
            {
                "category": "smb",
                "severity": "medium",
                "title": "SMB Anonymous Share Enumeration",
                "target": f"{host}:{port}/tcp",
                "detail": f"smbclient -N -L //{host} listed shares: {'; '.join(shares[:5])}",
            }
        ]
    return []


def probe_ldap(host: str, port: int) -> list[dict[str, str]]:
    """Run ldapsearch anonymous base namingContexts query if ldapsearch is installed."""
    if not shutil.which("ldapsearch"):
        return []
    scheme = "ldaps" if port == 636 else "ldap"
    try:
        proc = subprocess.run(
            ["ldapsearch", "-H", f"{scheme}://{host}:{port}", "-x", "-s", "base", "namingcontexts"],
            capture_output=True,
            text=True,
            timeout=CMD_TIMEOUT,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    output = proc.stdout or ""
    if proc.returncode == 0 and "namingContexts:" in output:
        contexts = [ln.strip() for ln in output.splitlines() if ln.startswith("namingContexts:")]
        return [
            {
                "category": "ldap",
                "severity": "medium",
                "title": "LDAP Anonymous Base NamingContexts Exposed",
                "target": f"{host}:{port}/tcp",
                "detail": "; ".join(contexts[:5]),
            }
        ]
    return []


def write_outputs(
    domain: str,
    results_dir: Path,
    findings: list[dict[str, str]],
) -> tuple[Path, Path]:
    """Write <domain>-net-services.txt and <domain>-net-services.json."""
    results_dir.mkdir(parents=True, exist_ok=True)
    txt_path = results_dir / f"{domain}-net-services.txt"
    json_path = results_dir / f"{domain}-net-services.json"

    lines = [
        f"# Network Service Enumeration for {domain}",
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
        lines.append("No network service findings detected.")

    txt_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    payload: dict[str, Any] = {
        "domain": domain,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "findings": findings,
    }
    json_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return txt_path, json_path


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse CLI arguments."""
    parser = argparse.ArgumentParser(
        description="Enumerate open network services (SMTP, SNMP, SMB, LDAP)."
    )
    parser.add_argument("--domain", required=True, help="Target domain")
    parser.add_argument("--results-dir", default="results", help="Results directory (default: results)")
    parser.add_argument("--passive", action="store_true", help="Passive mode: exit 0 without active probes")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    args = parse_args(argv)
    if args.passive:
        return 0

    results_dir = Path(args.results_dir)
    services = parse_open_services(results_dir, args.domain)
    service_details = parse_open_service_details(results_dir, args.domain)

    findings: list[dict[str, str]] = []
    seen_smb_hosts: set[str] = set()
    for host, port, proto in services:
        if proto == "tcp" and port == 21:
            findings.extend(probe_ftp(host, port))
        elif proto == "tcp" and port == 22:
            findings.extend(probe_ssh(host, port))
        elif proto == "tcp" and port in (25, 587):
            findings.extend(probe_smtp(host, port))
        elif proto == "udp" and port == 161:
            findings.extend(probe_snmp(host, port))
        elif proto == "tcp" and port in (445, 139):
            if host not in seen_smb_hosts:
                seen_smb_hosts.add(host)
                findings.extend(probe_smb(host, port))
        elif proto == "tcp" and port in (389, 636):
            findings.extend(probe_ldap(host, port))
        elif proto == "tcp" and port == 2375:
            findings.extend(probe_docker_api(host, port))
        elif proto == "tcp" and port == 6379:
            findings.extend(probe_redis(host, port))
        elif proto == "tcp" and port == 9200:
            findings.extend(probe_elasticsearch(host, port))
        elif proto == "tcp" and port == 11211:
            findings.extend(probe_memcached(host, port))

    write_outputs(args.domain, results_dir, findings)
    write_manual_commands(args.domain, results_dir, services, service_details)
    write_extra_http_urls(args.domain, results_dir, services, service_details)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
