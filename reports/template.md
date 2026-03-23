# Penetration Test Report

**Target**: [Application Name]
**Date**: [YYYY-MM-DD]
**Tester**: [Name]
**Scope**: [URLs, IPs, Namespaces]
**Classification**: CONFIDENTIAL

---

## Executive Summary

[2-3 paragraph summary of key findings and risk posture for non-technical audience]

## Scope & Methodology

- **In Scope**:
- **Out of Scope**:
- **Testing Period**:
- **Methodology**: OWASP Testing Guide v4.2, OWASP Top 10 2021

## Risk Summary

| Severity | Count |
|----------|-------|
| Critical | 0 |
| High     | 0 |
| Medium   | 0 |
| Low      | 0 |
| Info     | 0 |

---

## Findings

### [FIND-001] Finding Title

| Field | Value |
|-------|-------|
| Severity | HIGH |
| CVSS Score | 8.1 |
| CVSS Vector | CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N |
| Component | Keycloak / OAuth |
| CWE | CWE-287 |

**Description**:
[Technical description of the vulnerability]

**Evidence**:
```
[Request/response, screenshot reference, or PoC]
```

**Impact**:
[What an attacker could do with this]

**Remediation**:
[Specific steps to fix]

**References**:
- [CVE / OWASP link]

---

## Appendix A — Tool Outputs

- `recon/nmap_*.txt` — Port scan
- `auth/oauth_findings.json` — OAuth checks
- `k8s/kube_bench.json` — CIS Benchmark
- `scanning/nuclei.json` — Nuclei scan
- `db/sqlmap/` — SQLi scan

## Appendix B — Credentials / Loot

*See `loot/` directory (not included in this report for distribution)*
