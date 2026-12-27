<p align="center">
  <img src="parrot-recon.png" alt="Parrot Recon — Automated Reconnaissance & Attack Surface Enumeration" width="380" />
</p>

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
  <img src="docs/demo.gif" alt="Parrot Recon terminal demo running a full WEB + API reconnaissance pipeline" width="820" />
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
| **WEB** | Takeover Check | `subzy` | Dangling CNAME / subdomain takeover detection |
| **WEB** | OSINT Dorking | `tools/dork.sh` (`lynx`) | Search-engine dorking for exposed paths & files |
| **WEB** | Port & Service Scan | `nmap` (TCP `-sV -sC`, optional UDP `-u`) | Open ports, service versions, NSE scripts |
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
| `-d` | Target domain (valid hostname). **Required.** | — |
| `-t` | Scan type: `WEB`, `API`, or `ALL` (case-insensitive). **Required.** | — |
| `-w` | Wordlist path for content discovery (`ffuf` / `dirsearch`). | — |
| `-c` | API collection file (`.json` Postman or `.yaml`/`.yml` OpenAPI). **Required for `API`.** | — |
| `-m` | Recipient email address for Mailgun completion notification. | `$MAILGUN_TO` |
| `-s` | Start the local results web dashboard & WebDAV server on completion. | Off |
| `-p` | Listening port for the results server. | `8098` |
| `-u` | Enable Nmap UDP top-100 port scan. | Off |
| `-o` | Custom output directory. | `results/` |
| `-h` | Show help and exit. | — |

---

## Environment Variables

| Variable | Description |
| :--- | :--- |
| `MAILGUN_API_KEY` | Mailgun Private API Key for completion notifications. |
| `MAILGUN_DOMAIN` | Mailgun sending domain (e.g. `mg.yourdomain.com`). |
| `MAILGUN_TO` | Default recipient email address if `-m` is omitted. |
| `MAILGUN_FROM` | Custom `From` header (default: `Parrot Recon <recon@<domain>>`). |
| `MAILGUN_REGION` | Mailgun API region: `us` (default) or `eu`. |
| `RECON_PORT` | Default listening port for `serve_results.py` (default: `8098`). |
| `CMSMAP_FULL` | Set to `1` to enable `cmsmap` full scan mode (`-F`). |
| `DORK_DELAY` | Delay in seconds between OSINT dorking requests. |

---

## Results Dashboard & WebDAV

Every run writes raw tool outputs plus an executive report (`<domain>-summary.md` and `<domain>-summary.html`) into `results/`. Passing `-s` launches `webdav/serve_results.py`:

```bash
python3 webdav/serve_results.py --dir results --port 8098
```

- Browse and search all scan artifacts in a dark-mode web UI.
- Mount `results/` remotely over WebDAV for collaborative triage.

---

## Roadmap & Next Phases

Tracked in [GitHub Issues](https://github.com/parrotassassin15/parrot-recon/issues):

- **Phase 1 — Live Host & Fast Port Pipeline**: Integrate `dnsx` (DNS resolution + wildcard filtering), `httpx` (live web probing, titles, tech fingerprinting), and `naabu` (fast port sweep before targeted `nmap -sV`).
- **Phase 2 — Deep Web & JS Surface**: Add `katana` / `gau` for JavaScript endpoint & parameter harvesting.
- **Phase 3 — Scope, Scale & CI/CD Output**: Support multi-target lists (`-l`), out-of-scope exclusions (`-e`), rate limiting (`-rl`), `--resume` checkpointing, and unified **JSON / SARIF v2.1.0** output.
- **Phase 4 — Containerization & Rootless Execution**: Official `Dockerfile` + rootless mode (requiring `CAP_NET_RAW` / `sudo` only for raw-socket Nmap steps) and GitHub Actions (`shellcheck` + `ruff` + `go vet`).

---

## Contributing

1. Fork the repository and create a feature branch.
2. Run `bash -n` / `shellcheck` on shell scripts and `python3 -m py_compile` on Python files.
3. Open a pull request against `main`—see open issues for good first targets!
