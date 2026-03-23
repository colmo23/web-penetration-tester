# Web Application Penetration Test

## Target Environment
- **Platform**: Kubernetes (k8s)
- **Auth**: OAuth 2.0 / OpenID Connect via Keycloak
- **Database**: PostgreSQL

## Directory Structure

```
.
├── recon/          # Passive and active reconnaissance
├── scanning/       # Vulnerability scanning outputs
├── exploitation/   # Exploit scripts and PoCs
├── auth/           # OAuth/OIDC/Keycloak specific tests
├── k8s/            # Kubernetes attack surface
├── db/             # PostgreSQL testing
├── reports/        # Final and interim reports
├── wordlists/      # Custom wordlists and payloads
├── tools/          # Tool configs and wrappers
├── loot/           # Captured credentials, tokens, data
└── notes/          # Freeform notes per test phase
```

## Setup

```bash
# Install all tools
./setup.sh

# Activate Python venv
source .venv/bin/activate

# Configure your target
cp config.env.example config.env
vim config.env
```

## Test Phases

1. **Recon** — subdomain enum, tech fingerprint, port scan
2. **Auth** — OAuth flow analysis, Keycloak misconfigs, token testing
3. **Web** — OWASP Top 10, API fuzzing, injection
4. **K8s** — cluster exposure, RBAC, network policies, secrets
5. **Database** — SQLi, direct access, privilege escalation
6. **Reporting** — findings, CVSS scoring, remediation

## OWASP Top 10 Checklist

- [ ] A01 Broken Access Control
- [ ] A02 Cryptographic Failures
- [ ] A03 Injection (SQLi, NoSQLi, LDAP, etc.)
- [ ] A04 Insecure Design
- [ ] A05 Security Misconfiguration
- [ ] A06 Vulnerable and Outdated Components
- [ ] A07 Identification and Authentication Failures
- [ ] A08 Software and Data Integrity Failures
- [ ] A09 Security Logging and Monitoring Failures
- [ ] A10 Server-Side Request Forgery (SSRF)
