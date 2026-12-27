<h1 align="center">Parrot Recon</h1>

<p align="center">
  <strong>Automated Reconnaissance, Attack Surface Enumeration &amp; Vulnerability Scanning Pipeline</strong>
</p>

<p align="center">
  <em>Chain passive OSINT, subdomain &amp; takeover discovery, Nmap port scanning, Nuclei CVE/misconfig templates, SSL/TLS auditing, CORS/header checks, and API enumeration into a single reproducible run with an HTML dashboard and WebDAV explorer.</em>
</p>

<p align="center">
  <a href="https://github.com/parrotassassin15/parrot-recon"><img src="https://img.shields.io/badge/Bash-4.0+-4EAA25?style=for-the-badge&logo=gnubash&logoColor=white" alt="Bash"></a>
  <a href="https://github.com/parrotassassin15/parrot-recon"><img src="https://img.shields.io/badge/Go-1.22+-00ADD8?style=for-the-badge&logo=go&logoColor=white" alt="Go"></a>
  <a href="https://github.com/parrotassassin15/parrot-recon"><img src="https://img.shields.io/badge/Python-3.10+-3776AB?style=for-the-badge&logo=python&logoColor=white" alt="Python"></a>
  <a href="#install"><img src="https://img.shields.io/badge/Linux-Arch%20%7C%20Debian%20%7C%20Kali-1793D1?style=for-the-badge&logo=linux&logoColor=white" alt="Arch | Debian | Kali"></a>
  <a href="https://github.com/parrotassassin15/parrot-recon/issues"><img src="https://img.shields.io/badge/PRs-Welcome-db6574?style=for-the-badge" alt="PRs Welcome"></a>
</p>

<p align="center">
  <img src="docs/demo-usage.gif" alt="Parrot Recon CLI banner, scan types, flags, and environment variables" width="820" />
</p>

> [!WARNING]
> **Authorized Testing Only.** Parrot Recon is intentionally loud and designed for bug bounty programs and authorized attack-surface assessments—not stealthy red-team engagements. Only run it against targets where you have explicit permission.

---

## Table of Contents

- [Quickstart](#quickstart)
- [Pipeline Architecture](#pipeline-architecture)
- [Scan Modes & Tool Matrix](#scan-modes--tool-matrix)
- [Install](#install)
- [Command-Line Flags](#command-line-flags)
- [Environment Variables](#environment-variables)
- [Results Dashboard & WebDAV](#results-dashboard--webdav)
- [Roadmap & Next Phases](#roadmap--next-phases)
- [Contributing](#contributing)

---

## Quickstart

```bash
git clone https://github.com/parrotassassin15/parrot-recon.git && cd parrot-recon
sudo chmod +x install-archlinux.sh install-debian.sh parrot-recon.sh
sudo ./install-archlinux.sh   # or sudo ./install-debian.sh on Debian/Ubuntu/Kali
sudo ./parrot-recon.sh -d example.com -t WEB -s
```

---

## Pipeline Architecture

```mermaid
flowchart LR
    T["Target Domain / OpenAPI / Postman"] --> M{"Scan Mode (-t)"}
    M -->|API| A["URL Extraction -> Nmap Vuln -> Nikto -> Unauth 200 Probe"]
    M -->|WEB| W1["OSINT: Subenum + Dorking + SQL Probe"]
    W1 --> W2["Infra: Nmap TCP/UDP + WAF + Subzy Takeover"]
    W2 --> W3["App & TLS: Nuclei + Nikto + SSLyze + Headers + CORS + Headi + ffuf"]
    M -->|ALL| A
    A --> R["results/<domain>/ + Summary MD & HTML"]
    W3 --> R
    R --> S["serve_results.py (Dashboard + WebDAV :8098)"]
    R --> E["Mailgun Completion Alert"]
```

---

## Scan Modes & Tool Matrix

| Mode | Stage | Tool / Module | Purpose |
| :--- | :--- | :--- | :--- |
| **WEB** | Subdomain Enum | `tools/subenum.sh` (`crt.sh`, Certspotter, HackerTarget, RapidDNS, `subfinder`, `sublist3r`) | Passive subdomain discovery |
| **WEB** | DNS & Takeover | `dnsx` + `subzy` | DNS resolution, wildcard filtering, and dangling CNAME takeover checks |
| **WEB** | Live HTTP & Crawl | `httpx` + `katana` + `gau` | Live URL probing, tech detection, JS endpoint & archive crawling |
| **WEB** | Port & Service Scan | `naabu` + `nmap` (TCP `-sV -sC`, optional UDP `-u`) | Fast port sweep feeding targeted Nmap service/NSE scans |
| **WEB** | WAF Detection | `wafw00f` | Identify Cloudflare, AWS WAF, Akamai, etc. |
| **WEB** | Vulnerability Scan | `nuclei` + `nikto` + `cmsmap` | CVEs, misconfigurations, exposures, CMS checks |
| **WEB** | TLS & HTTP Security | `sslyze` + `shcheck.py` + `cors_scanner.py` + `headi` | Heartbleed/ROBOT, security headers, CORS, header injection |
| **WEB** | SQL Error Probe | `tools/main.go` | Automated SQL error pattern probing |
| **WEB** | Content Discovery | `ffuf` / `dirsearch` (with `-w`) | Directory and endpoint brute-forcing |
| **API** | Spec Parsing | Python OpenAPI / Postman parser | Extract absolute API endpoints from `-c` |
| **API** | Host & Auth Checks | `nmap --script=vuln` + `nikto` + HTTP 200 probe | TLS/host vulns and unauthenticated endpoint exposure |
| **ALL** | Full Pipeline | `API` + `WEB` | Runs API checks (when `-c` is provided) followed by full WEB recon |

---

## Install

### Arch Linux / BlackArch

```bash
sudo ./install-archlinux.sh
```

### Debian / Ubuntu / Kali

```bash
sudo ./install-debian.sh
```

The installer pulls system packages (`nmap`, `nikto`, `ffuf`, `sslyze`, `wafw00f`, `amass`, `go`, `curl`), installs Go binaries (`nuclei`, `subzy`), and builds the bundled helpers in `tools/`.

---

## Command-Line Flags

```bash
sudo ./parrot-recon.sh -d <domain> -t <WEB|API|ALL> [options]
```

| Flag | Description | Default |
| :--- | :--- | :--- |
| `-d` | Target domain (valid hostname). Required unless `-l` is given. | — |
| `-l` | Target list file (one domain per line). | — |
| `-t` | Scan type: `WEB`, `API`, or `ALL` (case-insensitive). **Required.** | — |
| `-w` | Wordlist path for content discovery (`ffuf` / `dirsearch`). | — |
| `-c` | API collection file (`.json` Postman or `.yaml`/`.yml` OpenAPI). **Required for `API`.** | — |
| `-m` | Recipient email address for SMTP completion notification. | `$MAIL_TO` |
| `-s` | Start the local results web dashboard & WebDAV server on completion. | Off |
| `-p` | Listening port for the results server. | `8098` |
| `-u` | Enable Nmap UDP top-100 port scan. | Off |
| `-O`, `--owasp` | Enable OWASP active suite (`Injectus`, `XSRFProbe`, `FDsploit`, `jwt_tool`). | Off |
| `-o` | Custom output directory. | `results/` |
| `-e` | Out-of-scope exclusion file (domains/hosts/IPs). | — |
| `-H` | Custom HTTP header (repeatable) for `httpx`/`katana`/`nuclei`/`ffuf`. | — |
| `-x` | HTTP/SOCKS5 proxy URL for web scanners. | — |
| `-R`, `-rl` | Global rate limit (requests/sec for `naabu`/`httpx`/`katana`/`nuclei`/`ffuf`). | — |
| `-T`, `--threads <n>` | Concurrency / thread count for scanners. | `10` (or `$RECON_THREADS`) |
| `-D`, `--diff` | Compare current scan results against a previous baseline (`--diff` in `export_reports.py`). | — |
| `-r` | Resume mode (skip steps with existing non-empty output). | Off |
| `-h` | Show help and exit. | — |

---

## Environment Variables

| Variable | Description |
| :--- | :--- |
| `SMTP_HOST` | SMTP server hostname (any standard SMTP server). |
| `SMTP_PORT` | SMTP server port (default: `587`). |
| `SMTP_USER` | SMTP username (optional, for authenticated relays). |
| `SMTP_PASS` | SMTP password (optional). |
| `SMTP_FROM` | Custom `From` header (default: `Parrot Recon <recon@<domain>>`). |
| `SMTP_TLS` | TLS mode: `starttls` (default), `ssl`, `none`, or `auto`. |
| `MAIL_TO` | Default recipient email address if `-m` is omitted. |
| `RECON_PORT` | Default listening port for `serve_results.py` (default: `8098`). |
| `RECON_THREADS` | Default concurrency / thread count if `-T` / `--threads` is omitted (default: `10`). |
| `RECON_SERVER_TOKEN` | Optional authentication token for `serve_results.py` (`Authorization: Bearer <token>` or `?token=`). |
| `SLACK_WEBHOOK_URL` | Slack incoming webhook URL for scan completion alerts. |
| `DISCORD_WEBHOOK_URL` | Discord webhook URL for scan completion alerts. |
| `CMSMAP_FULL` | Set to `1` to enable `cmsmap` full scan mode (`-F`). |
| `OWASP_ENABLED` | Set to `1` to enable the OWASP active suite (`-O`/`--owasp`). |
| `RECON_JWT` | JWT token for `jwt_tool.py` when `-O`/`--owasp` is enabled. |
| `DORK_DELAY` | Delay in seconds between OSINT dorking requests. |

---

## Results Dashboard & WebDAV

Every run writes raw tool outputs plus an executive report (`<domain>-summary.md` and `<domain>-summary.html`) into `results/`. Passing `-s` launches `webdav/serve_results.py`:

```bash
python3 webdav/serve_results.py --dir results --port 8098
```

- Binds to `127.0.0.1` by default for local-only access (override with `--host` / `RECON_HOST`). Set `RECON_SERVER_TOKEN` (or `--token`) to require token authentication.
- Browse and search all scan artifacts in a dark-mode web UI.
- Mount `results/` remotely over WebDAV for collaborative triage.

---

## Output

Everything lands in `results/`, named after the target:

```
results/
├── <domain>-summary.md                  Executive Markdown summary report
├── <domain>-summary.html                Executive HTML summary dashboard
├── <domain>-tcp-scan.{nmap,gnmap,xml}   Nmap TCP scan
├── <domain>-udp-scan.{nmap,gnmap,xml}   Nmap UDP scan (when -u is passed)
├── <domain>-dork.txt                    Dork report
├── <domain>-dork-urls.txt               Bare URL list from the dork
├── <domain>-sqlerror-probe.txt          SQL error probe
├── <domain>-sslyze-{regular,heartbleed,robot}.txt
├── <domain>-shcheck.txt                 Security headers
├── <domain>-cors.csv                    CORS findings
├── <domain>-content-discovery.json      ffuf (only with -w)
├── <domain>-api-urls.txt                URLs pulled from the collection
├── <domain>-api-authcheck.txt           Unauthenticated-access results
├── nikto-<domain>.txt
├── nikto-api-<host>.txt
├── nmap-api-vuln-<host>.{nmap,gnmap,xml}
├── nuclei-<domain>.txt
├── subdomains-<domain>.txt
├── takeover-<domain>.txt                Subdomain takeover findings (subzy)
├── wafw00f-<domain>.txt
├── cmsenum-<domain>.txt
└── headi-<domain>.txt
```

---

## Behaviour & Requirements

- **Automatic permission fix:** When run via `sudo`, Parrot Recon automatically reassigns ownership of `results/` to `$SUDO_USER`.
- **Resilient execution:** A missing tool skips its step; a failing tool is reported under Failed/Skipped in the closing summary without aborting the rest of the run.
- **Scheme resolved once:** Resolves `https://` (falling back to `http://`) once and reuses it across all steps.
- **Dorking & Subdomains:** `tools/dork.sh` queries Mojeek and DuckDuckGo (`DORK_DELAY=<seconds>`); `tools/subenum.sh` aggregates `crt.sh`, Certspotter, HackerTarget, RapidDNS, `subfinder`, and `sublist3r`.
- **Gotchas:** `nikto` requires `XML::Writer` (`perl-xml-writer` / `libxml-writer-perl`); `cmsmap` writes to its `site-packages` data dir (requiring root) and skips `-F` unless `CMSMAP_FULL=1`.

---

## Roadmap

Tracked in [GitHub Issues](https://github.com/parrotassassin15/parrot-recon/issues):

### Phase 1: Completed & Integrated
- [x] **Completion email via any SMTP server** (`-m <email>` or `MAIL_TO`, with executive stats & report attachments; optional Mailgun fallback).
- [x] **Local web server & WebDAV explorer** (`-s` flag, `webdav/serve_results.py` with dark-mode web preview & JSON API).
- [x] **Consolidated executive summary generation** (`<domain>-summary.md` and HTML dashboard).
- [x] **UDP Port Scanning option** (`-u` flag for top 100 UDP services).
- [x] **Subdomain takeover detection** (`subzy` integrated against enumerated subdomains).
- [x] **Automatic `$SUDO_USER` file ownership fixing** & **domain format sanitizer**.

### Phase 2: Live Host Pipeline & Vulnerability Engine Expansion ([#2](https://github.com/parrotassassin15/parrot-recon/issues/2), [#3](https://github.com/parrotassassin15/parrot-recon/issues/3))
- [x] **Live host & fast port pipeline**: `dnsx` (resolution + wildcard filtering), `httpx` (live web probing & tech stack), and `naabu` (fast port sweep before targeted `nmap -sV`).
- [x] **JS & endpoint crawling**: `katana` / `gau` for JavaScript route and parameter harvesting.
- [x] **Custom HTTP options**: Custom `-H` headers and `-x` SOCKS5/HTTP proxy support.
- [x] **OWASP automated attack suite toggles**: `tools/Injectus.py` (Open Redirect/CRLF), `tools/XSRFProbe` (CSRF), `tools/FDsploit` (LFI/traversal), and `tools/jwt_tool.py` (JWT checks) via `-O` / `--owasp`.
- [x] **Multi-channel alerting webhooks**: Slack (`SLACK_WEBHOOK_URL`) and Discord (`DISCORD_WEBHOOK_URL`) completion alerts (Microsoft Teams and Telegram planned).
- [x] **Parallel stage execution** across independent OSINT / DNS and HTTP/TLS stages.

### Phase 3: Scale, CI/CD & Continuous Recon ([#4](https://github.com/parrotassassin15/parrot-recon/issues/4), [#5](https://github.com/parrotassassin15/parrot-recon/issues/5))
- [x] **Scope, resume & CI/CD output**: Out-of-scope exclusions (`-e`), `--resume` (`-r`) checkpointing, and **JSON / SARIF v2.1.0** (`<domain>-findings.{json,sarif}`).
- [x] **Containerization & CI**: Official `Dockerfile` and GitHub Actions CI (`bash -n`, `shellcheck`, `py_compile`, `go vet`, `unittest`).
- [x] **Multi-target, rate-limiting & rootless mode**: Multi-target list (`-l`), global rate limit (`-R`/`-rl`), and rootless execution (TCP connect fallback when non-root; UDP `-u` requires root).
- [x] **Continuous Recon & Diff Engine**: Historical scan comparison (`-D`/`--diff`) alerting on newly opened ports, subdomains, or findings.

---

## Contributing

1. Fork the repository and create a feature branch.
2. Run `bash -n` / `shellcheck` on shell scripts and `python3 -m py_compile` on Python files.
3. Open a pull request against `main`—see open issues for good first targets!
