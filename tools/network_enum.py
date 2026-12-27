#!/usr/bin/env python3
"""Network service enumeration for open ports (SMTP, SNMP, SMB, LDAP)."""

from __future__ import annotations

import argparse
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
NMAP_OPEN_PORT_RE = re.compile(r"^(\d+)/(tcp|udp)\s+open\b", re.IGNORECASE)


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

    findings: list[dict[str, str]] = []
    seen_smb_hosts: set[str] = set()
    for host, port, proto in services:
        if proto == "tcp" and port in (25, 587):
            findings.extend(probe_smtp(host, port))
        elif proto == "udp" and port == 161:
            findings.extend(probe_snmp(host, port))
        elif proto == "tcp" and port in (445, 139):
            if host not in seen_smb_hosts:
                seen_smb_hosts.add(host)
                findings.extend(probe_smb(host, port))
        elif proto == "tcp" and port in (389, 636):
            findings.extend(probe_ldap(host, port))

    write_outputs(args.domain, results_dir, findings)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
