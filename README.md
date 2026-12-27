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
- [How It Works](#how-it-works)
- [Scan Modes & Modules](#scan-modes--modules)
- [Usage & Configuration](#usage--configuration)
- [Dashboard & Outputs](#dashboard--outputs)
- [Contributing & License](#contributing--license)

---

## Quickstart

### Local Install (Arch / Debian / Ubuntu / Kali)

```bash
git clone https://github.com/parrotassassin15/parrot-recon.git && cd parrot-recon
chmod +x install-archlinux.sh install-debian.sh parrot-recon.sh
sudo ./install-archlinux.sh   # or: sudo ./install-debian.sh
```

### Docker

```bash
cp parrot-recon.cfg.example parrot-recon.cfg   # optional
docker compose run --rm parrot-recon -d example.com -t WEB
```

### Common Runs

```bash
sudo ./parrot-recon.sh -d example.com -t WEB -s           # Full web + infra + dashboard
sudo ./parrot-recon.sh -d example.com -t WEB --passive    # Zero-touch passive OSINT only
sudo ./parrot-recon.sh -d example.com -t API -c spec.yaml # OpenAPI / Postman audit
sudo ./parrot-recon.sh -d example.com -t CLOUD            # S3, Azure Blob & GCP buckets
sudo ./parrot-recon.sh -d example.com -t ALL -u -O -s     # Everything + UDP + OWASP suite
```

---

## How It Works

```mermaid
flowchart LR
    T["Target (-d / -l / -c)"] --> M{"Mode (-t)"}
    M -->|WEB| P1["1. OSINT & DNS<br/>subenum, alterx/dnsx, asnmap"]
    P1 --> P2["2. Infra & NET<br/>naabu, nmap, network_enum.py, subzy, wafw00f"]
    P2 --> P3["3. Web, API & AI<br/>httpx, katana, gau, nuclei, secrets, OAuth/SSTI, gowitness"]
    M -->|API| A["OpenAPI/Postman -> Nmap Vuln -> Nikto -> Unauth Probe"]
    M -->|CLOUD| C["cloud_recon.py -> Buckets + SaaS DNS"]
    M -->|ALL| A
    P3 --> R["JSON / SARIF / MD / HTML + WebDAV Dashboard (:8098)"]
    A --> R
    C --> R
```

1. **Discovery & DNS:** Passive OSINT (`crt.sh`, `subfinder`, `sublist3r`), active permutations (`alterx` + `dnsx`), ASN/CIDR mapping (`asnmap`, `mapcidr`), and DNS/SPF/DMARC/AXFR checks.
2. **Infra & External IPs (`NET`):** Fast port sweeps (`naabu` -> `nmap`), port-triggered service checks (`SMTP`, `SNMP`, `SMB`, `LDAP`, `FTP`, `SSH`, `Redis`, `Memcached`, `Elasticsearch`, `Docker`), WAF detection, and subdomain takeover checks (`subzy`).
3. **Web, API, AI & Cloud:** Live probing (`httpx`), crawling (`katana`, `gau`), param bucketing, `nuclei` (with optional `interactsh`), JS secret scanning, GraphQL/OpenAPI/AI/MCP probes, OAuth/desync/SSTI checks, SQL error probing, pattern highlighting, and `gowitness` screenshots.
4. **Reporting & Triage:** Exports normalized JSON, SARIF v2.1.0, delta diffs (`--diff`), Markdown/HTML summaries, optional SMTP/Slack/Discord alerts, and a local WebDAV dashboard.

---

## Scan Modes & Modules

| Mode | Focus | Key Modules |
| :--- | :--- | :--- |
| `WEB` | Full attack-surface & web recon | Subdomains, ASN/CIDR, `naabu`/`nmap`, `network_enum.py`, `httpx`/`katana`/`gau`, `nuclei`, `nikto`, `sslyze`, `shcheck`, `cors_scanner`, `secrets_and_api.py`, `hacktricks_checks.py`, `advanced_web_checks.py`, `main.go`, `gowitness` |
| `NET` | External IP service enum (auto-run in `WEB`) | `tools/network_enum.py` (SMTP banner/`VRFY`, SNMPv1 `public`/`private`, SMB null-session, LDAP anon-bind, FTP, SSH, Redis, Memcached, Elasticsearch, Docker) |
| `API` | OpenAPI / Postman security audit | Endpoint extraction (`-c`), `nmap --script=vuln`, `nikto`, unauthenticated `200` probe |
| `CLOUD` | Cloud storage & SaaS exposure | `tools/cloud_recon.py` (AWS S3, Azure Blob, GCP Storage buckets + SaaS CNAME fingerprinting) |
| `ALL` | Complete pipeline | Runs `API` (when `-c` is set), `WEB`, and `CLOUD` |

<details>
<summary><strong>View detailed module & tool breakdown</strong></summary>

#### 1. Discovery, DNS & Infra
- **Subdomains:** `tools/subenum.sh` (`crt.sh`, Certspotter, HackerTarget, RapidDNS, `subfinder`, `sublist3r`, plus `alterx` + `dnsx` when not `--passive`).
- **Network & Takeovers:** `asnmap`, `mapcidr`, `naabu`, `nmap` (TCP `-sV -sC`, optional UDP `-u`), `wafw00f`, `subzy`.
- **External IP Services:** `tools/network_enum.py` runs automatically on open ports for SMTP (`25`/`587`), SNMP (`161/udp`), SMB (`139`/`445`), LDAP (`389`/`636`), FTP (`21`), SSH (`22`), Redis (`6379`), Memcached (`11211`), Elasticsearch (`9200`), and Docker (`2375`/`2376`), and generates `<domain>-manual-commands.txt` for follow-up testing.

#### 2. Web, API, AI & Active Probes
- **Crawl & Triage:** `httpx`, `katana`, `gau`, plus `gf`-style parameter bucketing (`sqli`, `xss`, `ssrf`, `lfi`, `redirect`, `idor`).
- **Vulns & Config:** `nuclei` (supports `INTERACTSH_SERVER`), `nikto`, `cmsmap`, `sslyze`, `shcheck.py`, `cors_scanner.py`, `headi`, `ffuf`/`dirsearch` (`-w`).
- **CVE Version Lookup:** `tools/cve_lookup.py` extracts software/service versions from `httpx` and `nmap -sV` and queries NIST NVD API v2.0 (works in `--passive` mode too).
- **Secrets & Modern Endpoints:** `tools/secrets_and_api.py` scans JS files for masked secrets and probes GraphQL, OpenAPI/Swagger, `/v1/models`, `/api/tags`, `/mcp`, and `/sse`.
- **Deep Web & Mail Checks:** `tools/hacktricks_checks.py` (SPF/DMARC/AXFR, `.git`/`.env`/OIDC/Firebase, `X-Forwarded-Host` cache canary, GitHub leaks) and `tools/advanced_web_checks.py` (OAuth `redirect_uri`/`state`, HTTP desync, SSTI & prototype pollution).
- **SQL Error Probe:** `tools/main.go` tests parameterized URLs with baseline diffing and DB error signatures.
- **Pattern Highlighter:** `tools/pattern_highlighter.py` summarizes high-signal patterns across scan artifacts into `<domain>-patterns.txt`.
- **Visual Triage:** `gowitness` captures screenshots of live URLs into `screenshots-<domain>/`.

</details>

---

## Usage & Configuration

```bash
sudo ./parrot-recon.sh -d <domain> -t <WEB|API|CLOUD|ALL> [options]
```

### Core Flags

| Flag | Description | Default |
| :--- | :--- | :--- |
| `-d <target>` / `-l <file>` | Target domain, IPv4 address, or IPv4 CIDR (e.g. `192.0.2.0/24`), or file of targets | - |
| `-t <mode>` | `WEB`, `API`, `CLOUD`, or `ALL` (**required**) | - |
| `-w <wordlist>` | Wordlist for `ffuf` / `dirsearch` | - |
| `-c <collection>` | OpenAPI (`.yaml`/`.yml`) or Postman (`.json`) file for `API` | - |
| `-s` / `-p <port>` | Launch results dashboard & WebDAV server | Off / `8098` |
| `-T, --threads <n>` | Concurrent threads/workers | `10` |
| `--step-timeout <sec>` | Per-step timeout in seconds for external commands | - |
| `--passive` | Passive OSINT only (zero active target traffic) | Off |
| `--config <file>` | Load settings from a config file | `parrot-recon.cfg` |
| `-D, --diff <file>` | Diff findings against a previous `*-findings.json` | - |
| `-r` | Resume mode (skip steps with existing output) | Off |

<details>
<summary><strong>All flags & environment variables (<code>parrot-recon.cfg.example</code>)</strong></summary>

#### Additional Flags
| Flag | Description |
| :--- | :--- |
| `-u` | Enable Nmap UDP top-100 port scan |
| `-O`, `--owasp` | Enable OWASP active suite (`Injectus`, `XSRFProbe`, `FDsploit`, `jwt_tool`) |
| `-o <dir>` | Custom output directory (default: `results/`) |
| `-e <file>` | Out-of-scope exclusion file (domains/hosts/IPs) |
| `-H <header>` | Custom HTTP header (repeatable) |
| `-x <proxy>` | HTTP/SOCKS5 proxy URL |
| `-R, -rl <n>` | Global rate limit (requests/sec) |
| `-m <email>` | Recipient email for SMTP completion alert |
| `-h` | Show help and exit |

#### Environment / Config Variables
Copy `parrot-recon.cfg.example` to `parrot-recon.cfg` (auto-loaded on startup) or export:

| Variable | Description |
| :--- | :--- |
| `RECON_THREADS` / `PASSIVE_ONLY` / `STEP_TIMEOUT` | Default thread count (`10`), passive mode (`1`), and per-step timeout in seconds |
| `INTERACTSH_SERVER` | Out-of-band `interactsh` URL passed to `nuclei -is` |
| `GITHUB_TOKEN` | GitHub PAT for optional public code leak search |
| `NVD_API_KEY` | Optional NIST NVD API v2.0 key for higher-rate CVE version lookups |
| `RECON_HEADERS` / `RECON_JWT` | Default headers and JWT for `jwt_tool.py` |
| `RECON_PORT` / `RECON_SERVER_TOKEN` | Dashboard port (`8098`) and optional Bearer/`?token=` auth |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS`, `SMTP_FROM`, `SMTP_TLS`, `MAIL_TO` | SMTP alert configuration |
| `SLACK_WEBHOOK_URL` / `DISCORD_WEBHOOK_URL` | Webhook notifications on scan completion |
| `CMSMAP_FULL` / `OWASP_ENABLED` / `DORK_DELAY` | Tool toggles and OSINT dork delay |

</details>

---

## Dashboard & Outputs

Every scan writes raw artifacts, normalized `<domain>-findings.{json,sarif}`, and executive `<domain>-summary.{md,html}` reports into `results/`.

Launch the local dashboard & WebDAV explorer manually anytime (or pass `-s`):

```bash
python3 webdav/serve_results.py --dir results --port 8098
```

- Binds to `127.0.0.1` by default (`--host` to override; set `RECON_SERVER_TOKEN` to require auth).
- Includes a dark-mode artifact browser, screenshot gallery (`screenshots-<domain>/`), and WebDAV mount support.

<details>
<summary><strong>View full <code>results/</code> output tree</strong></summary>

```
results/
├── <domain>-summary.{md,html}                        Executive reports
├── <domain>-findings.{json,sarif}                    Normalized JSON & SARIF v2.1.0
├── <domain>-diff.{json,md}                           Delta report (--diff)
├── subdomains-<domain>.txt                           Discovered & permuted subdomains
├── <domain>-asnmap.txt                               ASN/CIDR mapping
├── <domain>-tcp-scan.{nmap,gnmap,xml}                Nmap TCP scan
├── <domain>-udp-scan.{nmap,gnmap,xml}                Nmap UDP scan (-u)
├── <domain>-net-services.{txt,json}                  SMTP/SNMP/SMB/LDAP/FTP/SSH/Redis/Memcached/ES/Docker findings
├── <domain>-manual-commands.txt                      Suggested manual follow-up commands for open services
├── <domain>-patterns.txt                             Highlighted high-signal patterns across scan outputs
├── <domain>-cves.{txt,json}                          Software/service version CVE matches (NVD API v2.0)
├── <domain>-httpx.txt                                Live HTTP probe results
├── <domain>-crawl-urls.txt                           Crawled URLs (katana + gau)
├── <domain>-params-{sqli,xss,ssrf,lfi,redirect,idor}.txt
├── <domain>-secrets.{txt,json}                       Masked JS/HTML secret findings
├── <domain>-api-ai.{txt,json}                        GraphQL, OpenAPI & AI/LLM/MCP probes
├── <domain>-hacktricks.{txt,json}                    DNS/SPF/DMARC/AXFR, sensitive files & cache probes
├── <domain>-advanced-web.{txt,json}                  OAuth/OIDC, desync, SSTI & proto pollution
├── <domain>-sqlerror-probe.txt                       SQL error probe results
├── screenshots-<domain>/                             gowitness screenshots
├── <domain>-cloud.{txt,json}                         Cloud bucket & SaaS DNS findings
├── <domain>-sslyze-{regular,heartbleed,robot}.txt    TLS audit
├── <domain>-shcheck.txt / <domain>-cors.csv          Security headers & CORS
├── nuclei-<domain>.txt / nikto-<domain>.txt          Vulnerability scan outputs
├── takeover-<domain>.txt / wafw00f-<domain>.txt      Subdomain takeover & WAF
└── <domain>-api-urls.txt / <domain>-api-authcheck.txt
```

</details>

---

## Contributing & License

Contributions are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md) for setup, test commands (`python3 -m unittest discover -s tests -v`), and PR guidelines.

Licensed under the [MIT License](LICENSE).
