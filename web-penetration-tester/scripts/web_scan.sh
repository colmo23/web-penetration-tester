#!/usr/bin/env bash
# Phase 5: Web Application Vulnerability Scanning
# Usage: ./scripts/web_scan.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$SCRIPT_DIR/config.env" 2>/dev/null || { echo "Copy config.env.example to config.env first"; exit 1; }
OUT="$SCRIPT_DIR/scanning"
LOOT="$SCRIPT_DIR/loot"

info() { echo "[*] $*"; }
ok()   { echo "[✓] $*"; }
warn() { echo "[!] $*"; }

# ── Nikto ─────────────────────────────────────────────────────────────────────
nikto_scan() {
  info "Running nikto..."
  local token
  token=$(cat "$LOOT/access_token.txt" 2>/dev/null || echo "")
  local auth_hdr=""
  [[ -n "$token" && "$token" != "null" ]] && auth_hdr="-useragent 'Bearer $token'"

  nikto -h "$TARGET_URL" \
    -output "$OUT/nikto.txt" \
    -Format txt \
    -Tuning 123457890 \
    $auth_hdr \
    2>/dev/null || true
  ok "nikto → $OUT/nikto.txt"
}

# ── Nuclei ────────────────────────────────────────────────────────────────────
nuclei_scan() {
  info "Running nuclei..."
  if ! command -v nuclei &>/dev/null; then
    warn "nuclei not found — install via Go or run ./setup.sh"
    return
  fi

  local token
  token=$(cat "$LOOT/access_token.txt" 2>/dev/null || echo "")

  local header_opt=""
  [[ -n "$token" && "$token" != "null" ]] \
    && header_opt="-H 'Authorization: Bearer $token'"

  # Targeted template categories for this environment
  eval nuclei -u "$TARGET_URL" \
    -t cves/ \
    -t exposures/ \
    -t misconfiguration/ \
    -t authentication/ \
    -t oauth/ \
    -t keycloak/ \
    -t kubernetes/ \
    -o "$OUT/nuclei.txt" \
    -je "$OUT/nuclei.json" \
    -severity medium,high,critical \
    -silent \
    $header_opt \
    2>/dev/null || true
  ok "nuclei → $OUT/nuclei.txt"
}

# ── ffuf API Fuzzing ───────────────────────────────────────────────────────────
ffuf_fuzz() {
  info "Fuzzing API endpoints with ffuf..."
  if ! command -v ffuf &>/dev/null; then
    warn "ffuf not found — install via Go or run ./setup.sh"
    return
  fi

  local token
  token=$(cat "$LOOT/access_token.txt" 2>/dev/null || echo "")
  local auth_hdr=""
  [[ -n "$token" && "$token" != "null" ]] && auth_hdr="-H 'Authorization: Bearer $token'"

  # REST API fuzzing
  eval ffuf -u "${TARGET_URL}/api/FUZZ" \
    -w "$SCRIPT_DIR/wordlists/api-endpoints.txt" \
    $auth_hdr \
    -mc 200,201,301,302,400,403,405 \
    -o "$OUT/ffuf_api.json" \
    -of json \
    -t 20 -c 2>/dev/null || true
  ok "ffuf API → $OUT/ffuf_api.json"
}

# ── CORS Check ────────────────────────────────────────────────────────────────
cors_check() {
  info "CORS misconfiguration check..."
  local origins=("https://evil.com" "null" "https://${TARGET_DOMAIN}.evil.com" "https://evil.${TARGET_DOMAIN}")
  local token
  token=$(cat "$LOOT/access_token.txt" 2>/dev/null || echo "")

  echo "# CORS Test $(date)" > "$OUT/cors.txt"
  for origin in "${origins[@]}"; do
    resp=$(curl -sk -I \
      -H "Origin: $origin" \
      -H "Authorization: Bearer $token" \
      "$TARGET_URL/api/" 2>/dev/null | grep -i "access-control")
    if echo "$resp" | grep -qi "access-control-allow-origin: \*\|access-control-allow-origin: $origin"; then
      echo "[VULN] Reflected origin: $origin → $resp" | tee -a "$OUT/cors.txt"
    else
      echo "[OK]   $origin" >> "$OUT/cors.txt"
    fi
  done
  ok "CORS → $OUT/cors.txt"
}

# ── Security Headers ──────────────────────────────────────────────────────────
security_headers() {
  info "Security header audit..."
  local resp
  resp=$(curl -sk -I "$TARGET_URL" 2>/dev/null)
  echo "$resp" > "$OUT/headers_full.txt"

  local missing=()
  echo "$resp" | grep -qi "Strict-Transport-Security"   || missing+=("HSTS")
  echo "$resp" | grep -qi "Content-Security-Policy"     || missing+=("CSP")
  echo "$resp" | grep -qi "X-Frame-Options"             || missing+=("X-Frame-Options")
  echo "$resp" | grep -qi "X-Content-Type-Options"      || missing+=("X-Content-Type-Options")
  echo "$resp" | grep -qi "Referrer-Policy"             || missing+=("Referrer-Policy")
  echo "$resp" | grep -qi "Permissions-Policy"          || missing+=("Permissions-Policy")

  if [[ ${#missing[@]} -gt 0 ]]; then
    echo "[VULN] Missing security headers: ${missing[*]}" | tee "$OUT/security_headers.txt"
  else
    echo "[OK] All key security headers present" | tee "$OUT/security_headers.txt"
  fi
  ok "Headers → $OUT/security_headers.txt"
}

# ── SSRF Checks ───────────────────────────────────────────────────────────────
ssrf_check() {
  info "SSRF probe (Kubernetes metadata + internal services)..."
  local token
  token=$(cat "$LOOT/access_token.txt" 2>/dev/null || echo "")

  local targets=(
    "http://169.254.169.254/latest/meta-data/"
    "http://metadata.google.internal/computeMetadata/v1/"
    "http://kubernetes.default.svc/api/v1/namespaces"
    "http://10.0.0.1:6443/api"
  )

  echo "# SSRF Probe $(date)" > "$OUT/ssrf.txt"
  for target in "${targets[@]}"; do
    # Using url parameter as common SSRF vector
    status=$(curl -sk -o /tmp/ssrf_resp -w "%{http_code}" \
      -H "Authorization: Bearer $token" \
      "${TARGET_URL}/api/fetch?url=${target}" 2>/dev/null || echo "000")
    echo "$status → $target" | tee -a "$OUT/ssrf.txt"
    [[ "$status" == "200" ]] && echo "[VULN] SSRF possible via $target" | tee -a "$OUT/ssrf.txt"
  done
  ok "SSRF → $OUT/ssrf.txt"
}

main() {
  mkdir -p "$OUT" "$LOOT"
  security_headers
  cors_check
  ssrf_check
  nikto_scan
  nuclei_scan
  ffuf_fuzz
  echo ""
  echo "Scan outputs → $OUT/"
}

if [[ $# -gt 0 ]]; then
  "$@"
else
  main
fi
