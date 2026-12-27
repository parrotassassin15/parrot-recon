#!/bin/bash

# banner
cat << "EOF"
    ____  ____ _______________  / /______   ________  _________  ____
   / __ \/ __ `/ ___/ ___/ __ \/ __/ ___/  / ___/ _ \/ ___/ __ \/ __ \
  / /_/ / /_/ / /  / /  / /_/ / /_(__  )  / /  /  __/ /__/ /_/ / / / /
 / .___/\__,_/_/  /_/   \____/\__/____/  /_/   \___/\___/\____/_/ /_/
/_/
    _            __        ____
   (_)___  _____/ /_____ _/ / /__  _____
  / / __ \/ ___/ __/ __ `/ / / _ \/ ___/
 / / / / (__  ) /_/ /_/ / / /  __/ /
/_/_/ /_/____/\__/\__,_/_/_/\___/_/



   /.\
   |  \
   /   \
  //  /
  |/ /\__________________________________________________
 / /
/ /
\/
EOF

# sets up environment variables and terminal colors
red=$(tput setaf 1 2>/dev/null || true)
green=$(tput setaf 2 2>/dev/null || true)
white=$(tput setaf 7 2>/dev/null || true)
working_dir=$(cd -P -- "$(dirname -- "$0")" && pwd -P)
tools_dir=$working_dir/tools

DRY_RUN=0

declare -a SUMMARY_ALREADY=()
declare -a SUMMARY_INSTALLED=()
declare -a SUMMARY_FAILED=()

print_install_usage() {
  local script_name="${1:-$0}"
  cat <<EOF
Usage: sudo $script_name [OPTIONS]

Auto-detects Arch Linux (pacman + BlackArch) or Debian/Ubuntu/Kali (apt)
and installs only missing dependencies for Parrot-Recon.

Options:
  -n, --dry-run   Check what is already installed vs missing without making changes
  -h, --help      Show this help message and exit
EOF
}

parse_install_args() {
  local script_name="$1"
  shift
  while [ $# -gt 0 ]; do
    case "$1" in
      -n|--dry-run)
        DRY_RUN=1
        ;;
      -h|--help)
        print_install_usage "$script_name"
        exit 0
        ;;
      *)
        echo "[!] Unknown option: $1"
        print_install_usage "$script_name"
        exit 1
        ;;
    esac
    shift
  done
}

require_root_unless_dry_run() {
  if [ "$DRY_RUN" -eq 0 ] && [ "$(id -u)" -ne 0 ]; then
    echo "[!] This Script Needs To Be Run As Root User (or pass --dry-run to preview)"
    exit 1
  fi
}

record_already() {
  SUMMARY_ALREADY+=("$1")
  echo "$green[SKIP] $1 (already installed)$white"
}

record_installed() {
  SUMMARY_INSTALLED+=("$1")
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "$red[DRY-RUN] Would install: $1$white"
  else
    echo "$green[+] Installed: $1$white"
  fi
}

record_failed() {
  SUMMARY_FAILED+=("$1")
  echo "$red[!] Failed: $1$white"
}

detect_distro_family() {
  if command -v pacman >/dev/null 2>&1; then
    echo "arch"
  elif command -v apt-get >/dev/null 2>&1; then
    echo "debian"
  else
    echo "unsupported"
  fi
}

install_system_packages() {
  local pkg_manager="$1"
  shift
  local pkgs=("$@")
  local missing=()
  local pkg

  for pkg in "${pkgs[@]}"; do
    local is_installed=0
    if [ "$pkg_manager" = "pacman" ]; then
      pacman -Qi "$pkg" >/dev/null 2>&1 && is_installed=1
    elif [ "$pkg_manager" = "apt" ]; then
      dpkg-query -W -f='${Status}' "$pkg" 2>/dev/null | grep -q "install ok installed" && is_installed=1
    fi

    if [ "$is_installed" -eq 1 ]; then
      record_already "pkg:$pkg"
    else
      missing+=("$pkg")
    fi
  done

  if [ "${#missing[@]}" -eq 0 ]; then
    echo "$green[+] All system packages are already installed.$white"
    return 0
  fi

  if [ "$DRY_RUN" -eq 1 ]; then
    for pkg in "${missing[@]}"; do
      record_installed "pkg:$pkg"
    done
    return 0
  fi

  if [ "$pkg_manager" = "pacman" ]; then
    if pacman -S --noconfirm --needed "${missing[@]}"; then
      for pkg in "${missing[@]}"; do
        record_installed "pkg:$pkg"
      done
    else
      for pkg in "${missing[@]}"; do
        record_failed "pkg:$pkg"
      done
    fi
  elif [ "$pkg_manager" = "apt" ]; then
    if apt-get update && apt-get install -y "${missing[@]}"; then
      for pkg in "${missing[@]}"; do
        record_installed "pkg:$pkg"
      done
    else
      for pkg in "${missing[@]}"; do
        record_failed "pkg:$pkg"
      done
    fi
  fi
}

is_go_tool_installed() {
  local bin="$1"
  local go_bin_dir=""
  local sudo_go_bin_dir=""
  command -v go >/dev/null 2>&1 && go_bin_dir="$(go env GOPATH 2>/dev/null)/bin"
  if [ -n "${SUDO_USER:-}" ]; then
    local sudo_home
    sudo_home="$(getent passwd "$SUDO_USER" 2>/dev/null | cut -d: -f6)"
    [ -n "$sudo_home" ] && sudo_go_bin_dir="$sudo_home/go/bin"
  fi

  # httpx: avoid false positive from Python's /usr/bin/httpx CLI
  if [ "$bin" = "httpx" ]; then
    if [ -x "/usr/local/bin/httpx" ] && "/usr/local/bin/httpx" -version 2>&1 | grep -qi "projectdiscovery"; then
      return 0
    fi
    if [ -n "$go_bin_dir" ] && [ -x "$go_bin_dir/httpx" ]; then
      return 0
    fi
    if [ -n "$sudo_go_bin_dir" ] && [ -x "$sudo_go_bin_dir/httpx" ]; then
      return 0
    fi
    return 1
  fi

  command -v "$bin" >/dev/null 2>&1 \
    || [ -x "/usr/local/bin/$bin" ] \
    || { [ -n "$go_bin_dir" ] && [ -x "$go_bin_dir/$bin" ]; } \
    || { [ -n "$sudo_go_bin_dir" ] && [ -x "$sudo_go_bin_dir/$bin" ]; }
}

install_go_tools() {
  local specs=(
    "subfinder|github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
    "subzy|github.com/PentestPad/subzy@latest"
    "nuclei|github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
    "dnsx|github.com/projectdiscovery/dnsx/cmd/dnsx@latest"
    "alterx|github.com/projectdiscovery/alterx/cmd/alterx@latest"
    "httpx|github.com/projectdiscovery/httpx/cmd/httpx@latest"
    "naabu|github.com/projectdiscovery/naabu/v2/cmd/naabu@latest"
    "katana|github.com/projectdiscovery/katana/cmd/katana@latest"
    "asnmap|github.com/projectdiscovery/asnmap/cmd/asnmap@latest"
    "mapcidr|github.com/projectdiscovery/mapcidr/cmd/mapcidr@latest"
    "gau|github.com/lc/gau/v2/cmd/gau@latest"
    "gowitness|github.com/sensepost/gowitness@latest"
  )

  local spec bin mod
  local installed_any=0
  for spec in "${specs[@]}"; do
    bin="${spec%%|*}"
    mod="${spec#*|}"
    if is_go_tool_installed "$bin"; then
      record_already "go:$bin"
      continue
    fi

    if [ "$DRY_RUN" -eq 1 ]; then
      record_installed "go:$bin"
      continue
    fi

    if go install "$mod"; then
      record_installed "go:$bin"
      installed_any=1
    else
      record_failed "go:$bin"
    fi
  done

  # Copy Go binaries to /usr/local/bin so they work under sudo and override Python /usr/bin/httpx
  if [ "$DRY_RUN" -eq 0 ] && [ "$installed_any" -eq 1 ]; then
    local go_bin_dir
    go_bin_dir="$(go env GOPATH)/bin"
    if [ -d "$go_bin_dir" ]; then
      install -m 0755 "$go_bin_dir/"* /usr/local/bin/
    fi
  fi

  # tools/ already ships its own go.mod - verify/fetch its deps from inside it
  if [ "$DRY_RUN" -eq 1 ]; then
    if [ -f "$tools_dir/go.mod" ]; then
      echo "$green[DRY-RUN] Would verify tools/ Go module dependencies$white"
    fi
  else
    ( cd "$tools_dir" && go mod download && go build -o /dev/null . ) || record_failed "go-mod:tools"
  fi
}

clone_or_check_repo() {
  local name="$1"
  local url="$2"
  local dest="$3"

  if [ -d "$dest/.git" ]; then
    record_already "repo:$name"
    return 0
  fi

  if [ "$DRY_RUN" -eq 1 ]; then
    record_installed "repo:$name"
    return 0
  fi

  if [ ! -d "$dest" ]; then
    if git clone "$url" "$dest"; then
      record_installed "repo:$name"
    else
      record_failed "repo:$name"
    fi
  else
    record_already "repo:$name"
  fi
}

ensure_python_venv() {
  local venv_dir="$tools_dir/.venv"
  if [ -x "$venv_dir/bin/python" ] && [ -x "$venv_dir/bin/pip" ]; then
    record_already "python:venv"
    return 0
  fi

  if [ "$DRY_RUN" -eq 1 ]; then
    record_installed "python:venv"
    return 0
  fi

  if python3 -m venv "$venv_dir" && "$venv_dir/bin/pip" install --upgrade pip; then
    record_installed "python:venv"
  else
    record_failed "python:venv"
  fi
}

venv_has_pip_pkg() {
  local pkg="$1"
  local venv_pip="$tools_dir/.venv/bin/pip"
  [ -x "$venv_pip" ] && "$venv_pip" show "$pkg" >/dev/null 2>&1
}

install_pip_pkg_if_missing() {
  local pkg_name="$1"
  local install_target="${2:-$1}"
  local venv_pip="$tools_dir/.venv/bin/pip"

  if venv_has_pip_pkg "$pkg_name"; then
    record_already "pip:$pkg_name"
    return 0
  fi

  if [ "$DRY_RUN" -eq 1 ]; then
    record_installed "pip:$pkg_name"
    return 0
  fi

  if "$venv_pip" install "$install_target"; then
    record_installed "pip:$pkg_name"
  else
    record_failed "pip:$pkg_name"
  fi
}

install_requirements_if_missing() {
  local label="$1"
  local req_file="$2"
  local venv_pip="$tools_dir/.venv/bin/pip"

  if [ ! -f "$req_file" ]; then
    if [ "$DRY_RUN" -eq 1 ]; then
      record_installed "pip-reqs:$label"
    else
      record_failed "pip-reqs:$label (missing $req_file)"
    fi
    return 0
  fi

  local missing_count=0
  local raw_line pkg_name
  while IFS= read -r raw_line || [ -n "$raw_line" ]; do
    raw_line="${raw_line%%#*}"
    raw_line="$(printf '%s' "$raw_line" | tr -d '\r' | xargs)"
    [ -z "$raw_line" ] && continue
    pkg_name="$(printf '%s' "$raw_line" | sed -E 's/\[[^]]*\]//g; s/[=<>!~].*//; s/[[:space:]]+//g')"
    [ -z "$pkg_name" ] && continue
    if ! venv_has_pip_pkg "$pkg_name"; then
      missing_count=$((missing_count + 1))
    fi
  done < "$req_file"

  if [ "$missing_count" -eq 0 ]; then
    record_already "pip-reqs:$label"
    return 0
  fi

  if [ "$DRY_RUN" -eq 1 ]; then
    record_installed "pip-reqs:$label ($missing_count missing)"
    return 0
  fi

  if "$venv_pip" install -r "$req_file"; then
    record_installed "pip-reqs:$label"
  else
    record_failed "pip-reqs:$label"
  fi
}

install_trufflehog_if_missing() {
  if is_go_tool_installed "trufflehog"; then
    record_already "go:trufflehog"
    return 0
  fi

  if [ "$DRY_RUN" -eq 1 ]; then
    record_installed "go:trufflehog"
    return 0
  fi

  local tmp_dir
  tmp_dir="$(mktemp -d)"
  if git clone --depth 1 https://github.com/trufflesecurity/trufflehog.git "$tmp_dir/trufflehog" \
    && (cd "$tmp_dir/trufflehog" && go build -o /usr/local/bin/trufflehog .); then
    record_installed "go:trufflehog"
  else
    record_failed "go:trufflehog"
  fi
  rm -rf "$tmp_dir"
}

install_cloud_enum_if_missing() {
  clone_or_check_repo "cloud_enum" "https://github.com/initstring/cloud_enum.git" "$tools_dir/cloud_enum"
  if [ -f "$tools_dir/cloud_enum/pyproject.toml" ] || [ -f "$tools_dir/cloud_enum/setup.py" ]; then
    install_pip_pkg_if_missing "cloud_enum" "$tools_dir/cloud_enum"
  else
    install_requirements_if_missing "cloud_enum" "$tools_dir/cloud_enum/requirements.txt"
  fi

  if command -v cloud_enum >/dev/null 2>&1 || [ -x /usr/local/bin/cloud_enum ]; then
    record_already "tool:cloud_enum"
    return 0
  fi

  if [ "$DRY_RUN" -eq 1 ]; then
    record_installed "tool:cloud_enum"
    return 0
  fi

  if printf '#!/bin/bash\nexec "%s/.venv/bin/python" "%s/cloud_enum/cloud_enum.py" "$@"\n' "$tools_dir" "$tools_dir" > /usr/local/bin/cloud_enum \
    && chmod 0755 /usr/local/bin/cloud_enum; then
    record_installed "tool:cloud_enum"
  else
    record_failed "tool:cloud_enum"
  fi
}

install_headi_if_missing() {
  if command -v headi >/dev/null 2>&1 || [ -x /bin/headi ] || [ -x /usr/local/bin/headi ]; then
    record_already "tool:headi"
    return 0
  fi

  if [ "$DRY_RUN" -eq 1 ]; then
    record_installed "tool:headi"
    return 0
  fi

  if (
    cd "$tools_dir/headi" || exit 1
    [ -f go.mod ] || go mod init headi
    go mod tidy
    go build -o headi main.go
    install -m 0755 headi /usr/local/bin/headi
  ); then
    record_installed "tool:headi"
  else
    record_failed "tool:headi"
  fi
}

install_injectus_if_missing() {
  install_requirements_if_missing "Injectus" "$tools_dir/Injectus/requirements.txt"
  if [ -f "$tools_dir/Injectus.py" ]; then
    record_already "tool:Injectus.py"
    return 0
  fi

  if [ "$DRY_RUN" -eq 1 ]; then
    record_installed "tool:Injectus.py"
    return 0
  fi

  if cp "$tools_dir/Injectus/"*.py "$tools_dir/"; then
    record_installed "tool:Injectus.py"
  else
    record_failed "tool:Injectus.py"
  fi
}

install_jwt_tool_if_missing() {
  install_requirements_if_missing "jwt_tool" "$tools_dir/jwt_tool/requirements.txt"
  if [ -f "$tools_dir/jwt_tool.py" ]; then
    record_already "tool:jwt_tool.py"
    return 0
  fi

  if [ "$DRY_RUN" -eq 1 ]; then
    record_installed "tool:jwt_tool.py"
    return 0
  fi

  if cp "$tools_dir/jwt_tool/jwt_tool.py" "$tools_dir/"; then
    record_installed "tool:jwt_tool.py"
  else
    record_failed "tool:jwt_tool.py"
  fi
}

print_install_summary() {
  echo ""
  echo "$green================ Install Summary ================$white"
  echo "$green  Already installed : ${#SUMMARY_ALREADY[@]}$white"
  if [ "$DRY_RUN" -eq 1 ]; then
    echo "$red  To install        : ${#SUMMARY_INSTALLED[@]}$white"
  else
    echo "$green  Installed         : ${#SUMMARY_INSTALLED[@]}$white"
  fi
  echo "$red  Failed            : ${#SUMMARY_FAILED[@]}$white"
  if [ "${#SUMMARY_INSTALLED[@]}" -gt 0 ]; then
    if [ "$DRY_RUN" -eq 1 ]; then
      echo "$red  Pending items     : ${SUMMARY_INSTALLED[*]}$white"
    else
      echo "$green  Newly installed   : ${SUMMARY_INSTALLED[*]}$white"
    fi
  fi
  if [ "${#SUMMARY_FAILED[@]}" -gt 0 ]; then
    echo "$red  Failed items      : ${SUMMARY_FAILED[*]}$white"
  fi
  echo "$green=================================================$white"
}

parse_install_args "$0" "$@"
require_root_unless_dry_run

distro_family="$(detect_distro_family)"
echo "$green[+] Detected platform: $distro_family$white"
echo "$green[+] Installing Tools Required For Parrot-Recon$white"

case "$distro_family" in
  arch)
    if [ -f /etc/pacman.d/blackarch-mirrorlist ]; then
      record_already "repo:blackarch"
    elif [ "$DRY_RUN" -eq 1 ]; then
      record_installed "repo:blackarch"
    else
      curl -O https://blackarch.org/strap.sh && chmod +x strap.sh && ./strap.sh \
        && record_installed "repo:blackarch" \
        || record_failed "repo:blackarch"
    fi

    echo "$red[+] Installing Pacman Packages For Parrot-Recon$white"
    install_system_packages pacman \
      nmap hydra nikto amass dirsearch ffuf sslyze sublist3r wpscan wafw00f \
      perl-xml-writer go lynx git curl bind libpcap seclists python python-pip
    ;;
  debian)
    echo "$red[+] Installing Apt Packages For Parrot-Recon$white"
    install_system_packages apt \
      nmap hydra nikto amass dirsearch ffuf sslyze sublist3r wpscan wafw00f \
      libxml-writer-perl golang-go lynx git curl dnsutils libpcap-dev seclists python3-venv python3-pip
    ;;
  *)
    echo "$red[!] Unsupported distribution: neither pacman nor apt-get found.$white"
    exit 1
    ;;
esac

echo "$red[+] Installing Golang Tools For Parrot-Recon$white"
install_go_tools
install_trufflehog_if_missing

echo "$red[+] Checking/Cloning Git Repos For Parrot-Recon$white"
clone_or_check_repo "CMSmap"    "https://github.com/Dionach/CMSmap"        "$tools_dir/CMSmap"
clone_or_check_repo "headi"     "https://github.com/mlcsec/headi"          "$tools_dir/headi"
clone_or_check_repo "Injectus"  "https://github.com/BountyStrike/Injectus" "$tools_dir/Injectus"
clone_or_check_repo "FDsploit"  "https://github.com/chrispetrou/FDsploit"  "$tools_dir/FDsploit"
clone_or_check_repo "XSRFProbe" "https://github.com/0xInfection/XSRFProbe" "$tools_dir/XSRFProbe"
clone_or_check_repo "jwt_tool"  "https://github.com/ticarpi/jwt_tool.git"  "$tools_dir/jwt_tool"

echo "$red[+] Setting up Python venv at $tools_dir/.venv$white"
ensure_python_venv

echo "$red[+] Checking/Installing Python & Custom Tools$white"
install_cloud_enum_if_missing
install_pip_pkg_if_missing "cmsmap" "$tools_dir/CMSmap"
install_headi_if_missing
install_injectus_if_missing
install_requirements_if_missing "FDsploit" "$tools_dir/FDsploit/requirements.txt"
install_pip_pkg_if_missing "XSRFProbe" "$tools_dir/XSRFProbe"
install_jwt_tool_if_missing

echo "$green[+] WebDAV/results server ready: python3 $working_dir/webdav/serve_results.py$white"
print_install_summary

echo "$green[+] Script Done!"
echo "$green[+] You are Ready To Use Parrot-Recon!$white"
