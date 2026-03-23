# Web Application Penetration Test

## Target Environment
- **Platform**: Kubernetes (k8s)
- **Auth**: OAuth 2.0 / OpenID Connect via Keycloak
- **Database**: PostgreSQL

## Directory Structure

```
.
├── scripts/          # Phase scripts (run in order)
├── auth/             # OAuth/Keycloak tests and findings
├── recon/            # Recon outputs
├── scanning/         # Vulnerability scan outputs
├── k8s/              # Kubernetes assessment outputs
├── db/               # Database test outputs
├── loot/             # Captured tokens, credentials, data
├── reports/          # Final and interim reports
├── wordlists/        # Downloaded by setup.sh
├── tools/            # Binaries downloaded by setup.sh
└── notes/            # Reference: CVEs, attack vectors, methodology
```

---

## Setup

```bash
# 1. Install all tools (run as root on the engagement machine)
sudo ./setup.sh

# 2. Activate the Python venv (required for Python-based tools)
source .venv/bin/activate

# 3. Configure the target
cp config.env.example config.env
vim config.env
```

`setup.sh` installs:

| Tool | Type | Purpose |
|------|------|---------|
| nmap | apt | Port/service scanning |
| nikto | apt | Web server misconfig |
| gobuster | apt | Dir/endpoint brute force |
| sqlmap | apt | SQL injection |
| hydra | apt | Credential brute force |
| wfuzz | apt | Web fuzzer |
| whatweb | apt | Tech fingerprinting |
| postgresql-client | apt | Direct DB access |
| ffuf | Go | Fast API fuzzing |
| nuclei | Go | Template-based vuln scanning |
| subfinder | Go | Subdomain enumeration |
| httpx | Go | HTTP probing |
| katana | Go | Web crawler |
| waybackurls | Go | Historical URL discovery |
| jwt_tool | Python/git | JWT attack suite |
| kube-hunter | Python pip | K8s vulnerability hunting |
| kube-bench | binary | CIS K8s benchmark |
| trivy | binary | Container/cluster scanning |

---

## Running the Tests

All scripts source `config.env` automatically. Run them in phase order, or call individual functions within a script.

### Phase 1 — Recon
```bash
./scripts/recon.sh
```

Individual functions:
```bash
./scripts/recon.sh nmap_scan        # Port and service scan
./scripts/recon.sh fingerprint      # Tech stack + OIDC discovery doc
./scripts/recon.sh keycloak_recon   # Probe all Keycloak endpoints
./scripts/recon.sh dir_enum         # gobuster against common, API, and Swagger wordlists
./scripts/recon.sh tls_check        # TLS certificate details
```

Outputs: `recon/`

---

### Phase 2 — Auth / OAuth / Keycloak
```bash
./scripts/auth_test.sh
```

Individual functions:
```bash
./scripts/auth_test.sh get_token           # Obtain access + refresh tokens
./scripts/auth_test.sh analyze_jwt         # Decode JWT, check algorithm
./scripts/auth_test.sh jwt_attacks         # jwt_tool: none alg, alg confusion, crack
./scripts/auth_test.sh keycloak_misconfigs # Default creds, implicit flow, admin console
./scripts/auth_test.sh oauth_checks        # Python OAuth checks (see below)
./scripts/auth_test.sh brute_admin         # Hydra brute force on admin account
```

Python OAuth checks (`auth/oauth_checks.py`) — run standalone or via `auth_test.sh oauth_checks`:
```bash
source .venv/bin/activate
python auth/oauth_checks.py
```

Checks: implicit flow, open redirect, PKCE enforcement, token endpoint weaknesses,
JWKS private key exposure, unauthenticated admin API, refresh token reuse, account enumeration.

Outputs: `auth/`, `loot/access_token.txt`, `loot/refresh_token.txt`

---

### Phase 3 — Web Scanning
```bash
./scripts/web_scan.sh
```

Individual functions:
```bash
./scripts/web_scan.sh security_headers  # Missing HSTS, CSP, X-Frame-Options, etc.
./scripts/web_scan.sh cors_check        # CORS origin reflection
./scripts/web_scan.sh ssrf_check        # SSRF probe: k8s metadata, internal services
./scripts/web_scan.sh nikto_scan        # Nikto web server scan
./scripts/web_scan.sh nuclei_scan       # Nuclei CVE/misconfiguration templates
./scripts/web_scan.sh nuclei_keycloak   # Nuclei keycloak/oauth/jwt specific templates
./scripts/web_scan.sh ffuf_fuzz         # API endpoint fuzzing
```

Outputs: `scanning/`

---

### Phase 4 — Kubernetes
```bash
./scripts/k8s_test.sh
```

Individual functions:
```bash
./scripts/k8s_test.sh cluster_info       # kubectl cluster-info + version
./scripts/k8s_test.sh rbac_audit         # can-i, service accounts, wildcard roles, cluster-admin bindings
./scripts/k8s_test.sh secret_enum        # List secrets; extract postgres + keycloak secrets
./scripts/k8s_test.sh network_policies   # Check for default-deny policies
./scripts/k8s_test.sh pod_security       # Privileged containers, hostPID, hostNetwork
./scripts/k8s_test.sh exposed_services   # LoadBalancer/NodePort services, ingress
./scripts/k8s_test.sh api_server_check   # Anonymous API server access
./scripts/k8s_test.sh cis_benchmark      # kube-bench CIS benchmark
./scripts/k8s_test.sh kube_hunter_scan   # kube-hunter active scan
./scripts/k8s_test.sh trivy_scan         # Trivy k8s cluster scan
```

Outputs: `k8s/`

---

### Phase 5 — Database
```bash
./scripts/db_test.sh
```

Individual functions:
```bash
./scripts/db_test.sh pg_connect       # Test connection with config.env credentials
./scripts/db_test.sh default_creds    # Try postgres:postgres, keycloak:keycloak, etc.
./scripts/db_test.sh enum_privs       # Current user, roles, databases
./scripts/db_test.sh enum_schema      # Tables and schemas
./scripts/db_test.sh sensitive_data   # Find password/secret/token columns
./scripts/db_test.sh privesc_checks   # COPY TO/FROM filesystem, pg_read_file, SECURITY DEFINER
./scripts/db_test.sh hba_check        # pg_hba.conf trust entries
./scripts/db_test.sh sqlmap_scan      # sqlmap via web layer
```

Outputs: `db/`

---

## Manual Tool Reference

### jwt_tool
```bash
./jwt_tool <token> -t                                    # Decode and check
./jwt_tool <token> -X a                                  # None algorithm attack
./jwt_tool <token> -X k -pk public_key.pem               # RS256→HS256 confusion
./jwt_tool <token> -C -d wordlists/10-million-*.txt      # Crack HMAC secret
./jwt_tool <token> -T                                    # Tamper (interactive)
```

### nuclei
```bash
nuclei -u $TARGET_URL -tags keycloak,oauth,jwt -severity high,critical
nuclei -u $TARGET_URL -t cves/ -severity medium,high,critical
nuclei -u $TARGET_URL -t misconfiguration/ -t exposures/
```

### ffuf
```bash
# Directory brute force
ffuf -u $TARGET_URL/FUZZ -w wordlists/common.txt -mc 200,301,302,403

# API with auth token
ffuf -u $TARGET_URL/api/FUZZ -w wordlists/api-endpoints.txt \
  -H "Authorization: Bearer $(cat loot/access_token.txt)" -mc 200,201,400,403

# Parameter fuzzing
ffuf -u "$TARGET_URL/api/users?FUZZ=1" -w wordlists/common.txt
```

### kube-bench
```bash
./tools/kube-bench                          # Auto-detect node type
./tools/kube-bench --check 1.2.1,1.2.2     # Specific checks
./tools/kube-bench --json > k8s/bench.json
```

### kube-hunter
```bash
source .venv/bin/activate
kube-hunter --remote <target-ip>    # From outside cluster
kube-hunter --pod                   # From inside a pod
kube-hunter --report json
```

### trivy
```bash
./tools/trivy k8s --report summary              # Cluster summary
./tools/trivy k8s --report all                  # Full findings
./tools/trivy image <image-name>                # Scan specific image
./tools/trivy k8s --namespace <ns>              # Specific namespace
```

### sqlmap
```bash
sqlmap -u "$TARGET_URL/api/users?id=1" --dbms=postgresql --level=3 --risk=2
sqlmap -u "$TARGET_URL/api/" --crawl=3 --forms --dbms=postgresql --batch \
  --header="Authorization: Bearer $(cat loot/access_token.txt)"
```

### hydra
```bash
# Keycloak admin brute force
hydra -l admin -P wordlists/10-million-password-list-top-10000.txt \
  -s 443 -S <keycloak-host> http-post-form \
  "/realms/master/protocol/openid-connect/token:grant_type=password&client_id=admin-cli&username=^USER^&password=^PASS^:error"
```

---

## Reference Notes

- `notes/methodology.md` — Full phase checklist
- `notes/keycloak_cves.md` — Keycloak CVEs and manual attack commands
- `notes/k8s_attack_vectors.md` — K8s attack patterns and kubectl commands
- `reports/template.md` — Report template with CVSS fields

---

## OWASP Top 10 Checklist

- [ ] A01 Broken Access Control
- [ ] A02 Cryptographic Failures
- [ ] A03 Injection (SQL, LDAP, etc.)
- [ ] A04 Insecure Design
- [ ] A05 Security Misconfiguration
- [ ] A06 Vulnerable and Outdated Components
- [ ] A07 Identification and Authentication Failures
- [ ] A08 Software and Data Integrity Failures
- [ ] A09 Security Logging and Monitoring Failures
- [ ] A10 Server-Side Request Forgery (SSRF)
