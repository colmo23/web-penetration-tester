# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working in this repository.

## Project Overview

Kubernetes-focused web application penetration testing toolkit targeting OAuth 2.0/Keycloak authentication, PostgreSQL backends, and RESTful APIs. Testing follows a 5-phase methodology aligned to OWASP Top 10.

## Setup

```bash
sudo ./setup.sh          # installs system tools, Go tools, Python venv, wordlists
source .venv/bin/activate
cp config.env.example config.env  # then populate with target details
```

`setup.sh` creates a `.venv/` Python virtual environment; Python tools require it to be active.

## Running Phases

Each script accepts an optional function name to run a single check. Without an argument, it runs all functions in sequence.

```bash
./scripts/recon.sh [nmap_scan|fingerprint|keycloak_recon|dir_enum|tls_check]
./scripts/auth_test.sh [get_token|analyze_jwt|jwt_attacks|keycloak_misconfigs|oauth_checks|brute_admin]
./scripts/web_scan.sh [security_headers|cors_check|ssrf_check|nikto_scan|nuclei_scan|nuclei_keycloak|ffuf_fuzz]
./scripts/k8s_test.sh [cluster_info|rbac_audit|secret_enum|network_policies|pod_security|exposed_services|api_server_check|cis_benchmark|kube_hunter_scan|trivy_scan]
./scripts/db_test.sh [pg_connect|default_creds|enum_privs|enum_schema|sensitive_data|privesc_checks|hba_check|sqlmap_scan]
```

## Standalone Python Modules

```bash
# OAuth 2.0 vulnerability scanner — outputs auth/oauth_findings.json
python auth/oauth_checks.py

# Replay captured Burp Suite requests (requires XML export from Burp)
python3 burp/burp_replay.py -i export.xml \
  -H "Authorization: Bearer $TOKEN" \
  --flag-codes 403,500,502,503 \
  --csv -k
```

## Architecture

**Configuration:** All scripts source `config.env` at startup. This file defines target URLs, credentials, Kubernetes context, PostgreSQL connection details, and proxy settings. Never commit it (already in `.gitignore`).

**Output layout:**
- `recon/`, `auth/`, `scanning/`, `k8s/`, `db/` — per-phase scan outputs
- `loot/` — captured tokens and credentials (access_token.txt, refresh_token.txt, etc.)
- `wordlists/` — SecLists wordlists downloaded by setup.sh
- `reports/` — report template and generated reports

**Phase flow:** Each phase builds on the previous. Phase 2 (auth) acquires tokens saved to `loot/` that are referenced by later phases. Phase 3 (web scanning) uses nuclei templates including Keycloak-specific CVE checks.

**Python modules:** `auth/oauth_checks.py` is a standalone OAuth scanner (254 lines) that tests PKCE enforcement, open redirects, algorithm confusion, JWKS exposure, and more. `burp/burp_replay.py` (419 lines) parses Burp XML exports and replays requests concurrently to detect access control regressions, outputting markdown/CSV reports.

**Reference material in `notes/`:**
- `methodology.md` — OWASP Top 10 checklist per phase
- `keycloak_cves.md` — Keycloak CVE table (2018–2023) and manual attack scenarios
- `k8s_attack_vectors.md` — Kubernetes attack patterns (RBAC escalation, ServiceAccount abuse, etcd, container escape)
