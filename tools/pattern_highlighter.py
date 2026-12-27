#!/usr/bin/env python3
"""Scan recon text/log/json outputs for high-signal security patterns."""

from __future__ import annotations

import argparse
import re
from datetime import datetime, timezone
from pathlib import Path

MAX_MATCHES = 200
TEXT_EXTENSIONS = {".txt", ".log", ".json", ".csv", ".nmap", ".xml", ".md", ".yaml", ".yml"}

HIGH_SIGNAL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("CVE", re.compile(r"CVE-\d{4}-\d+", re.IGNORECASE)),
    ("PUBLIC/LISTABLE", re.compile(r"PUBLIC/LISTABLE")),
    ("Anonymous FTP", re.compile(r"Anonymous FTP", re.IGNORECASE)),
    ("Unauthenticated", re.compile(r"Unauthenticated", re.IGNORECASE)),
    ("Wildcard CORS", re.compile(r"Access-Control-Allow-Origin:\s*\*", re.IGNORECASE)),
    ("Introspection enabled", re.compile(r"Introspection enabled", re.IGNORECASE)),
    ("PONG", re.compile(r"\bPONG\b")),
    ("exposed", re.compile(r"\bexposed\b", re.IGNORECASE)),
    ("CRITICAL", re.compile(r"\bCRITICAL\b")),
    ("HIGH", re.compile(r"\bHIGH\b")),
    ("VRFY 250", re.compile(r"VRFY.*250", re.IGNORECASE)),
    ("SNMPv1", re.compile(r"SNMPv1")),
)


def _is_candidate_file(path: Path, domain: str) -> bool:
    """Return True if path is a scannable domain output file."""
    if not path.is_file():
        return False
    name = path.name
    if domain.lower() not in name.lower():
        return False
    if name.endswith("-patterns.txt"):
        return False
    if "-findings." in name:
        return False
    if path.suffix.lower() not in TEXT_EXTENSIONS:
        return False
    return True


def scan_patterns(
    results_dir: Path,
    domain: str,
    max_matches: int = MAX_MATCHES,
) -> dict[str, list[str]]:
    """Scan domain output files and return {filename: [deduped_matching_lines]} capped at max_matches."""
    grouped: dict[str, list[str]] = {}
    if not results_dir.is_dir():
        return grouped

    total = 0
    for path in sorted(results_dir.iterdir(), key=lambda p: p.name):
        if not _is_candidate_file(path, domain):
            continue
        seen_in_file: set[str] = set()
        matches: list[str] = []
        try:
            with path.open("r", encoding="utf-8", errors="replace") as fh:
                for raw_line in fh:
                    line = raw_line.strip()
                    if not line or line in seen_in_file:
                        continue
                    if any(pat.search(line) for _, pat in HIGH_SIGNAL_PATTERNS):
                        seen_in_file.add(line)
                        matches.append(line)
                        total += 1
                        if total >= max_matches:
                            break
        except OSError:
            continue
        if matches:
            grouped[path.name] = matches
        if total >= max_matches:
            break
    return grouped


def write_patterns_report(
    results_dir: Path,
    domain: str,
    grouped: dict[str, list[str]],
) -> Path:
    """Write grouped pattern matches to <results_dir>/<domain>-patterns.txt."""
    results_dir.mkdir(parents=True, exist_ok=True)
    out_path = results_dir / f"{domain}-patterns.txt"
    total = sum(len(lines) for lines in grouped.values())

    out_lines = [
        f"# High-Signal Pattern Highlights for {domain}",
        f"# Generated: {datetime.now(timezone.utc).isoformat()}",
        f"# Total matches: {total} (cap: {MAX_MATCHES})",
        "",
    ]
    if grouped:
        for filename, lines in grouped.items():
            out_lines.append(f"## {filename} ({len(lines)})")
            out_lines.extend(lines)
            out_lines.append("")
    else:
        out_lines.append("No high-signal patterns matched.")

    out_path.write_text("\n".join(out_lines).rstrip() + "\n", encoding="utf-8")
    return out_path


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse CLI arguments."""
    parser = argparse.ArgumentParser(
        description="Highlight high-signal patterns across recon output files."
    )
    parser.add_argument("--domain", required=True, help="Target domain")
    parser.add_argument(
        "--results-dir",
        default="results",
        help="Results directory (default: results)",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    args = parse_args(argv)
    results_dir = Path(args.results_dir)
    grouped = scan_patterns(results_dir, args.domain)
    write_patterns_report(results_dir, args.domain, grouped)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
