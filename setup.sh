#!/usr/bin/env bash
# =============================================================================
# Pen Test Environment Setup
# Target: k8s web app with OAuth/Keycloak/PostgreSQL
# =============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TOOLS_DIR="$SCRIPT_DIR/tools"
VENV_DIR="$SCRIPT_DIR/.venv"

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'
info()  { echo -e "${GREEN}[*]${NC} $*"; }
warn()  { echo -e "${YELLOW}[!]${NC} $*"; }
error() { echo -e "${RED}[✗]${NC} $*"; }
ok()    { echo -e "${GREEN}[✓]${NC} $*"; }

check_root() {
  if [[ $EUID -ne 0 ]]; then
    warn "Not running as root — some apt installs may fail. Run with sudo if needed."
  fi
}

install_apt_tools() {
  info "Installing apt packages..."
  apt-get update -qq
  apt-get install -y --no-install-recommends \
    nmap \
    nikto \
    gobuster \
    dirb \
    hydra \
    sqlmap \
    wfuzz \
    whatweb \
    curl \
    wget \
    jq \
    git \
    netcat-openbsd \
    dnsutils \
    whois \
    postgresql-client \
    openssl \
    python3-pip \
    python3-venv \
    unzip \
    2>/dev/null || warn "Some apt packages failed — continuing."
  ok "apt packages done"
}

install_go_tools() {
  info "Installing Go-based tools..."
  if ! command -v go &>/dev/null; then
    warn "Go not found — skipping Go tools (ffuf, nuclei, subfinder, httpx, katana)"
    warn "Install Go from https://go.dev/dl/ and re-run."
    return
  fi
  local go_tools=(
    "github.com/ffuf/ffuf/v2@latest"
    "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
    "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest"
    "github.com/projectdiscovery/httpx/cmd/httpx@latest"
    "github.com/projectdiscovery/katana/cmd/katana@latest"
    "github.com/projectdiscovery/naabu/v2/cmd/naabu@latest"
    "github.com/tomnomnom/waybackurls@latest"
    "github.com/tomnomnom/gau/v2/cmd/gau@latest"
    "github.com/tomnomnom/anew@latest"
    "github.com/tomnomnom/qsreplace@latest"
  )
  for tool in "${go_tools[@]}"; do
    name=$(basename "${tool%%@*}")
    info "  Installing $name..."
    go install "$tool" 2>/dev/null && ok "  $name installed" || warn "  $name failed"
  done
}

install_python_tools() {
  info "Setting up Python virtual environment..."
  python3 -m venv "$VENV_DIR"
  # shellcheck source=/dev/null
  source "$VENV_DIR/bin/activate"

  pip install --upgrade pip -q

  info "Installing Python pen test packages..."
  pip install -q \
    requests \
    httpx \
    pyjwt[crypto] \
    cryptography \
    python-keycloak \
    sqlalchemy \
    psycopg2-binary \
    beautifulsoup4 \
    lxml \
    paramiko \
    scapy \
    impacket \
    certipy-ad \
    oauthlib \
    requests-oauthlib \
    jwt_tool 2>/dev/null || true

  # jwt_tool installed via pip alias differs — try direct
  pip install -q termcolor 2>/dev/null || true

  ok "Python packages installed into $VENV_DIR"
}

install_jwt_tool() {
  info "Installing jwt_tool..."
  if [[ -d "$TOOLS_DIR/jwt_tool" ]]; then
    ok "jwt_tool already cloned"
  else
    git clone --depth 1 https://github.com/ticarpi/jwt_tool.git "$TOOLS_DIR/jwt_tool" 2>/dev/null
    ok "jwt_tool cloned to $TOOLS_DIR/jwt_tool"
  fi
  # Create wrapper
  cat > "$SCRIPT_DIR/jwt_tool" <<'EOF'
#!/usr/bin/env bash
source "$(dirname "$0")/.venv/bin/activate"
python "$(dirname "$0")/tools/jwt_tool/jwt_tool.py" "$@"
EOF
  chmod +x "$SCRIPT_DIR/jwt_tool"
}

install_kube_hunter() {
  info "Installing kube-hunter..."
  source "$VENV_DIR/bin/activate"
  pip install -q kube-hunter || warn "kube-hunter pip install failed"
  ok "kube-hunter installed"
}

install_kube_bench() {
  info "Installing kube-bench..."
  local version="0.8.0"
  local bin="$TOOLS_DIR/kube-bench"
  if [[ -f "$bin" ]]; then
    ok "kube-bench already present"
    return
  fi
  local arch
  arch=$(uname -m)
  [[ "$arch" == "x86_64" ]] && arch="amd64"
  local url="https://github.com/aquasecurity/kube-bench/releases/download/v${version}/kube-bench_${version}_linux_${arch}.tar.gz"
  wget -qO- "$url" | tar -xz -C "$TOOLS_DIR" kube-bench 2>/dev/null \
    && chmod +x "$bin" && ok "kube-bench installed" \
    || warn "kube-bench download failed"
}

install_trivy() {
  info "Installing trivy..."
  if command -v trivy &>/dev/null; then
    ok "trivy already installed: $(trivy --version 2>&1 | head -1)"
    return
  fi
  local version="0.59.1"
  local arch
  arch=$(uname -m)
  [[ "$arch" == "x86_64" ]] && arch="64bit"
  local url="https://github.com/aquasecurity/trivy/releases/download/v${version}/trivy_${version}_Linux-${arch}.tar.gz"
  wget -qO- "$url" | tar -xz -C "$TOOLS_DIR" trivy 2>/dev/null \
    && chmod +x "$TOOLS_DIR/trivy" && ok "trivy installed" \
    || warn "trivy download failed — try: apt-get install trivy"
}

install_nuclei_templates() {
  info "Updating Nuclei templates..."
  if command -v nuclei &>/dev/null; then
    nuclei -update-templates -silent 2>/dev/null && ok "Nuclei templates updated" || warn "nuclei template update failed"
  else
    warn "nuclei not found — skipping template update"
  fi
}

install_oauth_tools() {
  info "Installing OAuth-specific tools..."
  # oauthdebugger alternative: o-auth.io style testing via custom scripts
  # Install oauthscan wrapper dependencies
  source "$VENV_DIR/bin/activate"
  pip install -q \
    authlib \
    jose \
    python-jose[cryptography] \
    2>/dev/null || true
  ok "OAuth Python libs installed"
}

download_wordlists() {
  info "Downloading wordlists..."
  local wl_dir="$SCRIPT_DIR/wordlists"

  # SecLists subset (small common lists)
  local lists=(
    "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/common.txt"
    "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/api/api-endpoints.txt"
    "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Passwords/Common-Credentials/10-million-password-list-top-10000.txt"
    "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Usernames/top-usernames-shortlist.txt"
    "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/Web-Content/swagger.txt"
  )
  for url in "${lists[@]}"; do
    fname=$(basename "$url")
    if [[ -f "$wl_dir/$fname" ]]; then
      ok "  $fname already present"
    else
      wget -qO "$wl_dir/$fname" "$url" && ok "  $fname downloaded" || warn "  $fname failed"
    fi
  done
}

print_summary() {
  echo ""
  echo "================================================================"
  echo " Setup complete. Activate the venv before running Python tools:"
  echo "   source .venv/bin/activate"
  echo ""
  echo " Tool locations:"
  echo "   jwt_tool      → ./jwt_tool (wrapper script)"
  echo "   kube-bench    → ./tools/kube-bench"
  echo "   trivy         → ./tools/trivy"
  echo "   kube-hunter   → kube-hunter (in venv)"
  echo ""
  echo " Next steps:"
  echo "   1. cp config.env.example config.env && edit config.env"
  echo "   2. source .venv/bin/activate"
  echo "   3. Run: ./scripts/recon.sh"
  echo "================================================================"
}

main() {
  check_root
  install_apt_tools
  install_python_tools
  install_jwt_tool
  install_kube_hunter
  install_kube_bench
  install_trivy
  install_go_tools
  install_oauth_tools
  install_nuclei_templates
  download_wordlists
  print_summary
}

main "$@"
