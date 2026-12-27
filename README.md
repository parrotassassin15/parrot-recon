<p align="center">
  <img src="docs/logo.png" alt="Parrot Recon - Bug Bounty Recon Automation" width="520" />
</p>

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
> **Authorized Testing Only.** Parrot Recon is intentionally loud and designed for bug bounty programs and authorized attack-surface assessments, not stealthy red-team engagements. Only run it against targets where you have explicit permission.

---

## Table of Contents

- [Quickstart](#quickstart)
- [Pipeline Architecture](#pipeline-architecture)
- [Scan Modes & Tool Matrix](#scan-modes--tool-matrix)
- [Install](#install)
- [Command-Line Flags](#command-line-flags)
- [Environment Variables](#environment-variables)
- [Results Dashboard & WebDAV](#results-dashboard--webdav)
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
    M -->|CLOUD| C["cloud_recon.py: S3/Azure/GCP Buckets + SaaS DNS Fingerprinting"]
    M -->|WEB| W1["OSINT & DNS: Subenum + alterx/dnsx + ASNMap + Dorking"]
    W1 --> W2["Infra & NET: Naabu + Nmap TCP/UDP + network_enum.py (SMTP/SNMP/SMB/LDAP) + WAF + Subzy"]
    W2 --> W3["App, Params & AI: httpx/katana/gau + Param Triage + Nuclei (interactsh) + Secrets/API/AI + OAuth/Desync/SSTI + SQL Probe + gowitness"]
    M -->|ALL| A
    A --> R["results/<domain>/ + JSON/SARIF + Summary MD & HTML"]
    W3 --> R
    R --> S["serve_results.py (Dashboard + Screenshots + WebDAV :8098)"]
    R --> E["SMTP / Slack / Discord Alerts"]
```

---

## Scan Modes & Tool Matrix

| Mode | Stage | Tool / Module | Purpose |
| :--- | :--- | :--- | :--- |
| **WEB** | Subdomain Enum | `tools/subenum.sh` (`crt.sh`, Certspotter, HackerTarget, RapidDNS, `subfinder`, `sublist3r`, `alterx` + `dnsx`) | Passive discovery plus active subdomain permutations & resolution (skipped with `--passive`) |
| **WEB** | ASN & CIDR Mapping | `asnmap` + `mapcidr` | Map target domains to ASNs, orgs, and IP/CIDR ranges |
| **WEB** | DNS & Takeover | `dnsx` + `subzy` | DNS resolution, wildcard filtering, and dangling CNAME takeover checks |
| **WEB** | Live HTTP & Crawl | `httpx` + `katana` + `gau` | Live URL probing, tech detection, JS endpoint & archive crawling |
| **WEB** | Visual Recon | `gowitness` | Capture headless browser screenshots of live HTTP/HTTPS targets |
| **WEB** | Port & Service Scan | `naabu` + `nmap` (TCP `-sV -sC`, optional UDP `-u`) | Fast port sweep feeding targeted Nmap service/NSE scans |
| **NET** | External IP Service Enum | `tools/network_enum.py` | Port-triggered SMTP banner/`VRFY`, pure-Python SNMPv1 (`public`/`private`), SMB null-session, and LDAP anon-bind checks |
| **WEB** | WAF Detection | `wafw00f` | Identify Cloudflare, AWS WAF, Akamai, etc. |
| **WEB** | Vulnerability Scan | `nuclei` + `nikto` + `cmsmap` | CVEs, misconfigurations, exposures, CMS checks (supports `INTERACTSH_SERVER` OOB) |
| **WEB** | TLS & HTTP Security | `sslyze` + `shcheck.py` + `cors_scanner.py` + `headi` | Heartbleed/ROBOT, security headers, CORS, header injection |
| **WEB** | JS Secrets & API/AI | `tools/secrets_and_api.py` | Scan JS/crawl assets for masked secrets, GraphQL introspection, Swagger/OpenAPI, and AI/LLM/MCP endpoints |
| **WEB** | DNS, Param Triage & Web Probes | `tools/hacktricks_checks.py` | SPF/DMARC/AXFR audit, `gf`-style param bucketing (`sqli`/`xss`/`ssrf`/`lfi`/`redirect`/`idor`), `.git`/`.env`/OIDC/Firebase, cache canary & GitHub leaks |
| **WEB** | Advanced Web Probes | `tools/advanced_web_checks.py` | OAuth/OIDC `redirect_uri` & `state` audit, non-poisoning HTTP desync check, baseline-diffed SSTI & prototype pollution canaries |
| **WEB** | SQL Error Probe | `tools/main.go` | Post-crawl error-based SQLi probing on parameterized URLs with baseline diffing & DB error signatures |
| **WEB** | Content Discovery | `ffuf` / `dirsearch` (with `-w`) | Directory and endpoint brute-forcing |
| **CLOUD** | Cloud & SaaS Recon | `tools/cloud_recon.py` | Enumerate AWS S3, Azure Blob, GCP Storage buckets and SaaS DNS fingerprints |
| **API** | Spec Parsing | Python OpenAPI / Postman parser | Extract absolute API endpoints from `-c` |
| **API** | Host & Auth Checks | `nmap --script=vuln` + `nikto` + HTTP 200 probe | TLS/host vulns and unauthenticated endpoint exposure |
| **ALL** | Full Pipeline | `API` + `WEB` + `CLOUD` | Runs API checks (when `-c` is provided), full WEB recon, and CLOUD recon |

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

### Docker (Recommended for Isolated Runs)

```bash
cp parrot-recon.cfg.example parrot-recon.cfg   # optional
docker compose run --rm parrot-recon -d example.com -t WEB
```

The installers pull system packages (`nmap`, `nikto`, `ffuf`, `sslyze`, `wafw00f`, `curl`), install Go binaries (`subfinder`, `nuclei`, `subzy`, `dnsx`, `alterx`, `httpx`, `naabu`, `katana`, `asnmap`, `mapcidr`, `gau`, `gowitness`), and build the bundled helpers in `tools/`.

---

## Command-Line Flags

```bash
sudo ./parrot-recon.sh -d <domain> -t <WEB|API|CLOUD|ALL> [options]
```

| Flag | Description | Default |
| :--- | :--- | :--- |
| `-d` | Target domain (valid hostname). Required unless `-l` is given. | - |
| `-l` | Target list file (one domain per line). | - |
| `-t` | Scan type: `WEB`, `API`, `CLOUD`, or `ALL` (case-insensitive). **Required.** | - |
| `-w` | Wordlist path for content discovery (`ffuf` / `dirsearch`). | - |
| `-c` | API collection file (`.json` Postman or `.yaml`/`.yml` OpenAPI). **Required for `API`.** | - |
| `-m` | Recipient email address for SMTP completion notification. | `$MAIL_TO` |
| `-s` | Start the local results web dashboard & WebDAV server on completion. | Off |
| `-p` | Listening port for the results server. | `8098` |
| `-u` | Enable Nmap UDP top-100 port scan. | Off |
| `-O`, `--owasp` | Enable OWASP active suite (`Injectus`, `XSRFProbe`, `FDsploit`, `jwt_tool`). | Off |
| `-o` | Custom output directory. | `results/` |
| `-e` | Out-of-scope exclusion file (domains/hosts/IPs). | - |
| `-H` | Custom HTTP header (repeatable) for `httpx`/`katana`/`nuclei`/`ffuf`. | - |
| `-x` | HTTP/SOCKS5 proxy URL for web scanners. | - |
| `-R`, `-rl` | Global rate limit (requests/sec for `naabu`/`httpx`/`katana`/`nuclei`/`ffuf`). | - |
| `-T`, `--threads <n>` | Concurrency / thread count for scanners. | `10` (or `$RECON_THREADS`) |
| `--config <file>` | Load environment/settings from a custom config file. | `parrot-recon.cfg` (if present) |
| `--passive` | Passive OSINT mode only (zero active probes sent to the target). | Off |
| `-D`, `--diff` | Compare current scan results against a previous baseline (`--diff` in `export_reports.py`). | - |
| `-r` | Resume mode (skip steps with existing non-empty output). | Off |
| `-h` | Show help and exit. | - |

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
| `PASSIVE_ONLY` | Set to `1` to enable `--passive` mode by default. |
| `INTERACTSH_SERVER` | Out-of-band `interactsh` server URL passed to `nuclei -is`. |
| `GITHUB_TOKEN` | GitHub PAT for optional public code leak search in `tools/hacktricks_checks.py`. |
| `RECON_HEADERS` | Newline/semicolon-separated default HTTP headers for probes. |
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
├── <domain>-asnmap.txt                  ASN/CIDR mapping (asnmap)
├── <domain>-cloud.{txt,json}            Cloud bucket & SaaS DNS findings (-t CLOUD / ALL)
├── <domain>-secrets.{txt,json}          Masked JS/HTML secret findings
├── <domain>-api-ai.{txt,json}           GraphQL, OpenAPI/Swagger & AI/LLM/MCP probes
├── <domain>-hacktricks.{txt,json}       DNS/SPF/DMARC/AXFR, sensitive files, cache canary & GitHub leaks
├── <domain>-params-{sqli,xss,ssrf,lfi,redirect,idor}.txt
├── <domain>-advanced-web.{txt,json}     OAuth/OIDC, HTTP desync, SSTI & prototype pollution probes
├── <domain>-net-services.{txt,json}     External IP service enum (SMTP, SNMP, SMB, LDAP)
├── <domain>-findings.{json,sarif}       Normalized JSON & SARIF v2.1.0 reports
├── <domain>-diff.{json,md}              Delta report when --diff is used
├── screenshots-<domain>/                Web screenshots (gowitness)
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

## Contributing

Contributions are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md) for local setup, test commands, and pull request guidelines.

---

## License

Licensed under the [MIT License](LICENSE).
