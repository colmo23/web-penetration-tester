#!/usr/bin/env bash
# Phase 1: Reconnaissance
# Usage: ./scripts/recon.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$SCRIPT_DIR/config.env" 2>/dev/null || { echo "Copy config.env.example to config.env first"; exit 1; }
OUT="$SCRIPT_DIR/recon"

info() { echo "[*] $*"; }
ok()   { echo "[✓] $*"; }

# ── Port & Service Scan ─────────────────────────────────────────────────────
nmap_scan() {
  info "Running nmap scan against $TARGET_IP / $TARGET_DOMAIN..."
  nmap -sV -sC -p 80,443,8080,8443,5432,6443 \
    --script=http-title,http-headers,ssl-cert,ssl-enum-ciphers \
    -oA "$OUT/nmap_${TARGET_DOMAIN}" \
    "${TARGET_IP:-$TARGET_DOMAIN}" 2>/dev/null
  ok "nmap → $OUT/nmap_${TARGET_DOMAIN}.*"
}

# ── Technology Fingerprinting ────────────────────────────────────────────────
fingerprint() {
  info "Fingerprinting $TARGET_URL..."
  whatweb --color=never -a 3 "$TARGET_URL" 2>/dev/null | tee "$OUT/whatweb.txt"

  info "Checking HTTP headers..."
  curl -sk -I "$TARGET_URL" | tee "$OUT/headers.txt"

  info "Checking Keycloak version/endpoints..."
  curl -sk "${KEYCLOAK_URL}/realms/${KEYCLOAK_REALM}/.well-known/openid-configuration" \
    | jq . 2>/dev/null | tee "$OUT/keycloak_oidc_config.json"
  ok "OIDC discovery document saved"
}

# ── Directory/Endpoint Discovery ─────────────────────────────────────────────
dir_enum() {
  info "Directory enumeration on $TARGET_URL..."
  gobuster dir -u "$TARGET_URL" \
    -w "$SCRIPT_DIR/wordlists/common.txt" \
    -o "$OUT/gobuster.txt" \
    -t 20 --no-error -q 2>/dev/null || true

  if [[ -f "$SCRIPT_DIR/wordlists/api-endpoints.txt" ]]; then
    info "API endpoint enumeration..."
    gobuster dir -u "$TARGET_URL" \
      -w "$SCRIPT_DIR/wordlists/api-endpoints.txt" \
      -o "$OUT/gobuster_api.txt" \
      -t 20 --no-error -q 2>/dev/null || true
  fi

  if [[ -f "$SCRIPT_DIR/wordlists/swagger.txt" ]]; then
    info "Looking for OpenAPI/Swagger docs..."
    gobuster dir -u "$TARGET_URL" \
      -w "$SCRIPT_DIR/wordlists/swagger.txt" \
      -o "$OUT/gobuster_swagger.txt" \
      -t 10 --no-error -q 2>/dev/null || true
  fi
  ok "Directory enum complete"
}

# ── Keycloak Endpoint Discovery ───────────────────────────────────────────────
keycloak_recon() {
  info "Keycloak recon..."
  local kc="$KEYCLOAK_URL"
  local realm="$KEYCLOAK_REALM"

  # Standard endpoints
  endpoints=(
    "/realms/${realm}"
    "/realms/${realm}/.well-known/openid-configuration"
    "/realms/${realm}/.well-known/uma2-configuration"
    "/realms/${realm}/protocol/openid-connect/certs"
    "/realms/${realm}/protocol/openid-connect/userinfo"
    "/realms/${realm}/account"
    "/auth/admin/"
    "/admin/master/console/"
  )

  echo "# Keycloak Endpoint Probe $(date)" > "$OUT/keycloak_endpoints.txt"
  for ep in "${endpoints[@]}"; do
    status=$(curl -sk -o /dev/null -w "%{http_code}" "${kc}${ep}")
    echo "${status} ${kc}${ep}" | tee -a "$OUT/keycloak_endpoints.txt"
  done
  ok "Keycloak endpoints → $OUT/keycloak_endpoints.txt"
}

# ── TLS / Certificate Check ───────────────────────────────────────────────────
tls_check() {
  info "TLS certificate and cipher check..."
  echo | openssl s_client -connect "${TARGET_DOMAIN}:443" 2>/dev/null \
    | openssl x509 -noout -text 2>/dev/null | tee "$OUT/tls_cert.txt" || true
  ok "TLS cert → $OUT/tls_cert.txt"
}

main() {
  mkdir -p "$OUT"
  nmap_scan
  fingerprint
  keycloak_recon
  dir_enum
  tls_check
  echo ""
  echo "Recon outputs in: $OUT/"
}

main "$@"
