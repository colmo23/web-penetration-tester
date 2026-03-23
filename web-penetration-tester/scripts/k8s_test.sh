#!/usr/bin/env bash
# Phase 3: Kubernetes Security Assessment
# Usage: ./scripts/k8s_test.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$SCRIPT_DIR/config.env" 2>/dev/null || { echo "Copy config.env.example to config.env first"; exit 1; }
OUT="$SCRIPT_DIR/k8s"
LOOT="$SCRIPT_DIR/loot"

info() { echo "[*] $*"; }
ok()   { echo "[✓] $*"; }
warn() { echo "[!] $*"; }
vuln() { echo "[VULN] $*" | tee -a "$OUT/findings.txt"; }

KCT="kubectl ${K8S_CONTEXT:+--context=$K8S_CONTEXT} ${K8S_NAMESPACE:+--namespace=$K8S_NAMESPACE}"

# ── Cluster Access & Info ─────────────────────────────────────────────────────
cluster_info() {
  info "Cluster info..."
  $KCT cluster-info 2>/dev/null | tee "$OUT/cluster_info.txt" || warn "kubectl not configured"
  kubectl version 2>/dev/null | tee -a "$OUT/cluster_info.txt" || true
}

# ── RBAC Analysis ──────────────────────────────────────────────────────────────
rbac_audit() {
  info "RBAC audit..."
  # Who can do what
  kubectl auth can-i --list 2>/dev/null | tee "$OUT/rbac_can_i.txt" || true

  # Service accounts
  $KCT get serviceaccounts -o json 2>/dev/null | jq . > "$OUT/service_accounts.json" || true

  # ClusterRoleBindings — look for wildcard permissions
  kubectl get clusterrolebindings -o json 2>/dev/null \
    | jq '.items[] | select(.roleRef.name == "cluster-admin") | .subjects' \
    > "$OUT/cluster_admin_bindings.json" 2>/dev/null || true

  # Roles with * verbs
  kubectl get clusterroles -o json 2>/dev/null \
    | jq '[.items[] | select(.rules[]?.verbs[]? == "*") | .metadata.name]' \
    > "$OUT/wildcard_roles.json" 2>/dev/null || true

  ok "RBAC audit → $OUT/"
}

# ── Secret Enumeration ─────────────────────────────────────────────────────────
secret_enum() {
  info "Enumerating secrets..."
  $KCT get secrets -o json 2>/dev/null \
    | jq '[.items[] | {name:.metadata.name, type:.type, keys:(.data//{}|keys)}]' \
    > "$OUT/secrets_index.json" || true

  # Try to dump postgres secret
  $KCT get secret -l app=postgresql -o json 2>/dev/null \
    | jq -r '.items[]?.data | to_entries[] | "\(.key): \(.value | @base64d)"' \
    > "$LOOT/pg_secret.txt" 2>/dev/null || true

  # Keycloak secrets
  $KCT get secret -l app=keycloak -o json 2>/dev/null \
    | jq -r '.items[]?.data | to_entries[] | "\(.key): \(.value | @base64d)"' \
    > "$LOOT/keycloak_secret.txt" 2>/dev/null || true

  ok "Secrets → $OUT/secrets_index.json, $LOOT/"
}

# ── Network Policy Audit ───────────────────────────────────────────────────────
network_policies() {
  info "Network policy audit..."
  $KCT get networkpolicies -o yaml 2>/dev/null | tee "$OUT/network_policies.yaml" || true
  $KCT get networkpolicies 2>/dev/null | tee -a "$OUT/network_policies.yaml" || true

  # Check if default-deny exists
  if ! grep -q "default-deny" "$OUT/network_policies.yaml" 2>/dev/null; then
    vuln "No default-deny NetworkPolicy found — pods may communicate freely"
  fi
}

# ── Pod Security ───────────────────────────────────────────────────────────────
pod_security() {
  info "Pod security checks..."
  local findings="$OUT/pod_security.txt"
  echo "# Pod Security Findings $(date)" > "$findings"

  # Privileged containers
  $KCT get pods -o json 2>/dev/null \
    | jq '[.items[] | {pod:.metadata.name, containers:[.spec.containers[] | select(.securityContext.privileged==true) | .name]}] | .[] | select(.containers|length>0)' \
    | tee -a "$findings"

  # Pods running as root
  $KCT get pods -o json 2>/dev/null \
    | jq '[.items[] | {pod:.metadata.name, runAsUser:.spec.securityContext.runAsUser}] | .[] | select(.runAsUser==0 or .runAsUser==null)' \
    | tee -a "$findings"

  # hostPID / hostNetwork
  $KCT get pods -o json 2>/dev/null \
    | jq '[.items[] | select(.spec.hostPID==true or .spec.hostNetwork==true) | .metadata.name]' \
    | tee -a "$findings"

  ok "Pod security → $findings"
}

# ── kube-bench CIS Benchmark ───────────────────────────────────────────────────
cis_benchmark() {
  info "Running CIS benchmark (kube-bench)..."
  local kb="$SCRIPT_DIR/tools/kube-bench"
  if [[ -x "$kb" ]]; then
    "$kb" --json 2>/dev/null | tee "$OUT/kube_bench.json" || warn "kube-bench failed (may need cluster node access)"
  else
    warn "kube-bench not installed — run ./setup.sh"
  fi
}

# ── kube-hunter ───────────────────────────────────────────────────────────────
kube_hunter() {
  info "Running kube-hunter..."
  source "$SCRIPT_DIR/.venv/bin/activate" 2>/dev/null || true
  if command -v kube-hunter &>/dev/null; then
    kube-hunter --report json --log none 2>/dev/null | tee "$OUT/kube_hunter.json" || warn "kube-hunter failed"
  else
    warn "kube-hunter not installed — run ./setup.sh"
  fi
}

# ── Exposed Services ──────────────────────────────────────────────────────────
exposed_services() {
  info "Checking exposed services..."
  kubectl get services --all-namespaces 2>/dev/null \
    | grep -E "LoadBalancer|NodePort" \
    | tee "$OUT/exposed_services.txt" || true

  kubectl get ingress --all-namespaces -o wide 2>/dev/null \
    | tee "$OUT/ingress.txt" || true
  ok "Services → $OUT/exposed_services.txt"
}

# ── Kubernetes API Server Exposure ─────────────────────────────────────────────
api_server_check() {
  info "Checking API server exposure..."
  local api_url
  api_url=$(kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}' 2>/dev/null)
  if [[ -n "$api_url" ]]; then
    status=$(curl -sk -o /dev/null -w "%{http_code}" "$api_url/api/v1/namespaces")
    [[ "$status" == "200" ]] && vuln "API server returns 200 without auth: $api_url"
    info "API server $api_url: HTTP $status"
  fi
}

main() {
  mkdir -p "$OUT" "$LOOT"
  echo "# K8s Findings $(date)" > "$OUT/findings.txt"
  cluster_info
  rbac_audit
  secret_enum
  network_policies
  pod_security
  exposed_services
  api_server_check
  cis_benchmark
  kube_hunter
  echo ""
  echo "K8s findings → $OUT/findings.txt"
}

if [[ $# -gt 0 ]]; then
  "$@"
else
  main
fi
