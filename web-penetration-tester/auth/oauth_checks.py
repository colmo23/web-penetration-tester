#!/usr/bin/env python3
"""
OAuth 2.0 / OIDC / Keycloak Security Checks
Tests common OAuth misconfigurations and attacks.
"""

import os
import sys
import json
import base64
import urllib.parse
from pathlib import Path
import requests
requests.packages.urllib3.disable_warnings()

# Load config
config = {}
config_path = Path(__file__).parent.parent / "config.env"
if config_path.exists():
    for line in config_path.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, _, v = line.partition("=")
            config[k.strip()] = v.strip()

TARGET_URL     = config.get("TARGET_URL", "")
KEYCLOAK_URL   = config.get("KEYCLOAK_URL", "")
REALM          = config.get("KEYCLOAK_REALM", "master")
CLIENT_ID      = config.get("KEYCLOAK_CLIENT_ID", "")
CLIENT_SECRET  = config.get("KEYCLOAK_CLIENT_SECRET", "")
TOKEN_ENDPOINT = config.get("TOKEN_ENDPOINT", f"{KEYCLOAK_URL}/realms/{REALM}/protocol/openid-connect/token")
ADMIN_URL      = config.get("ADMIN_URL", f"{KEYCLOAK_URL}/auth/admin/realms/{REALM}")
OUT_DIR        = Path(__file__).parent
LOOT_DIR       = Path(__file__).parent.parent / "loot"

OUT_DIR.mkdir(exist_ok=True)
LOOT_DIR.mkdir(exist_ok=True)

FINDINGS = []

S = requests.Session()
S.verify = False


def finding(severity: str, title: str, detail: str):
    entry = {"severity": severity, "title": title, "detail": detail}
    FINDINGS.append(entry)
    icon = {"HIGH": "[HIGH]", "MEDIUM": "[MED]", "LOW": "[LOW]", "INFO": "[INFO]"}.get(severity, "[?]")
    print(f"  {icon} {title}: {detail}")


def check_implicit_flow():
    """Implicit flow should be disabled in modern apps."""
    url = (
        f"{KEYCLOAK_URL}/realms/{REALM}/protocol/openid-connect/auth"
        f"?response_type=token&client_id={CLIENT_ID}"
        f"&redirect_uri={urllib.parse.quote(TARGET_URL)}&scope=openid"
    )
    r = S.get(url, allow_redirects=False, timeout=10)
    if r.status_code in (200, 302) and "access_token" in r.headers.get("Location", ""):
        finding("HIGH", "Implicit Flow Enabled", f"Token returned in URL fragment: {url}")
    else:
        finding("INFO", "Implicit Flow", f"HTTP {r.status_code} — likely disabled")


def check_open_redirect():
    """Test redirect_uri validation."""
    evil_uris = [
        "https://evil.com",
        f"{TARGET_URL}@evil.com",
        f"{TARGET_URL}%2F%2Fevil.com",
        "javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
    ]
    base_url = f"{KEYCLOAK_URL}/realms/{REALM}/protocol/openid-connect/auth"
    for uri in evil_uris:
        params = {
            "response_type": "code",
            "client_id": CLIENT_ID,
            "redirect_uri": uri,
            "scope": "openid",
        }
        r = S.get(base_url, params=params, allow_redirects=False, timeout=10)
        loc = r.headers.get("Location", "")
        if "evil.com" in loc or r.status_code == 302 and "error" not in loc:
            finding("HIGH", "Open Redirect", f"redirect_uri not validated: {uri} → {loc}")
        else:
            finding("INFO", "Redirect Validation", f"Blocked: {uri[:60]}")


def check_pkce():
    """PKCE should be required for public clients."""
    # Try auth code flow without code_challenge
    params = {
        "response_type": "code",
        "client_id": CLIENT_ID,
        "redirect_uri": TARGET_URL,
        "scope": "openid",
    }
    r = S.get(
        f"{KEYCLOAK_URL}/realms/{REALM}/protocol/openid-connect/auth",
        params=params, allow_redirects=False, timeout=10
    )
    if r.status_code == 302 and "code=" in r.headers.get("Location", ""):
        finding("MEDIUM", "PKCE Not Enforced", "Auth code issued without code_challenge parameter")
    else:
        finding("INFO", "PKCE", f"HTTP {r.status_code} — may be enforced")


def check_token_endpoint_security():
    """Check token endpoint for common weaknesses."""
    # Client credentials with no secret
    r = S.post(TOKEN_ENDPOINT, data={
        "grant_type": "client_credentials",
        "client_id": CLIENT_ID,
    }, timeout=10)
    if r.status_code == 200:
        finding("HIGH", "Client Credentials No Secret", "Token issued without client_secret")
    else:
        finding("INFO", "Client Secret Required", f"HTTP {r.status_code}")

    # Password grant with blank password
    r = S.post(TOKEN_ENDPOINT, data={
        "grant_type": "password",
        "client_id": CLIENT_ID,
        "username": "admin",
        "password": "",
        "scope": "openid",
    }, timeout=10)
    if r.status_code == 200:
        finding("HIGH", "Blank Password Accepted", "Token issued for blank password")
    else:
        finding("INFO", "Blank Password Rejected", f"HTTP {r.status_code}")


def check_jwks_exposure():
    """JWKS should be accessible but keys should be public-only."""
    jwks_url = f"{KEYCLOAK_URL}/realms/{REALM}/protocol/openid-connect/certs"
    r = S.get(jwks_url, timeout=10)
    if r.status_code == 200:
        try:
            keys = r.json().get("keys", [])
            for k in keys:
                if k.get("d"):  # private key component exposed!
                    finding("CRITICAL", "Private Key in JWKS", f"Key ID {k.get('kid')} has private component!")
                else:
                    finding("INFO", "JWKS Public Keys", f"Found {len(keys)} key(s), kid={[k.get('kid') for k in keys]}")
        except Exception:
            pass
    else:
        finding("INFO", "JWKS", f"HTTP {r.status_code}")


def check_keycloak_admin_api():
    """Attempt unauthenticated access to admin API."""
    endpoints = [
        f"{KEYCLOAK_URL}/admin/realms",
        f"{KEYCLOAK_URL}/admin/realms/{REALM}/users",
        f"{KEYCLOAK_URL}/admin/realms/{REALM}/clients",
        f"{ADMIN_URL}/users",
    ]
    for ep in endpoints:
        r = S.get(ep, timeout=10)
        if r.status_code == 200:
            finding("CRITICAL", "Unauthenticated Admin API", f"HTTP 200 at {ep}")
        else:
            finding("INFO", "Admin API Protected", f"HTTP {r.status_code} at {ep}")


def check_token_reuse():
    """Check if refresh tokens can be used multiple times."""
    refresh_token = (LOOT_DIR / "refresh_token.txt").read_text().strip() if (LOOT_DIR / "refresh_token.txt").exists() else ""
    if not refresh_token or refresh_token == "null":
        finding("INFO", "Token Reuse", "No refresh token available to test")
        return

    # Use it once
    r1 = S.post(TOKEN_ENDPOINT, data={
        "grant_type": "refresh_token",
        "client_id": CLIENT_ID,
        "client_secret": CLIENT_SECRET,
        "refresh_token": refresh_token,
    }, timeout=10)
    new_rt = r1.json().get("refresh_token", "") if r1.status_code == 200 else ""

    # Try original again
    r2 = S.post(TOKEN_ENDPOINT, data={
        "grant_type": "refresh_token",
        "client_id": CLIENT_ID,
        "client_secret": CLIENT_SECRET,
        "refresh_token": refresh_token,
    }, timeout=10)
    if r2.status_code == 200:
        finding("HIGH", "Refresh Token Reuse", "Original refresh token still valid after use (no rotation)")
    else:
        finding("INFO", "Refresh Token Rotation", "Original token invalidated after use")


def check_account_enumeration():
    """Check if error messages allow username enumeration."""
    responses = {}
    for username in ["nonexistentuser12345", "admin"]:
        r = S.post(TOKEN_ENDPOINT, data={
            "grant_type": "password",
            "client_id": CLIENT_ID,
            "username": username,
            "password": "wrongpassword123!",
            "scope": "openid",
        }, timeout=10)
        responses[username] = r.json().get("error_description", "")

    if responses.get("nonexistentuser12345") != responses.get("admin"):
        finding("MEDIUM", "Username Enumeration", f"Different errors: {responses}")
    else:
        finding("INFO", "Enumeration Resistant", "Same error for valid/invalid usernames")


def save_findings():
    out_file = OUT_DIR / "oauth_findings.json"
    out_file.write_text(json.dumps(FINDINGS, indent=2))
    print(f"\n[*] {len(FINDINGS)} checks complete → {out_file}")
    high_crit = [f for f in FINDINGS if f["severity"] in ("HIGH", "CRITICAL")]
    if high_crit:
        print(f"[!] {len(high_crit)} HIGH/CRITICAL findings!")


def main():
    print("[*] OAuth / Keycloak Security Checks")
    print(f"    Target: {KEYCLOAK_URL}/realms/{REALM}")
    print()

    checks = [
        ("JWKS Exposure", check_jwks_exposure),
        ("Implicit Flow", check_implicit_flow),
        ("Open Redirect", check_open_redirect),
        ("PKCE Enforcement", check_pkce),
        ("Token Endpoint", check_token_endpoint_security),
        ("Admin API", check_keycloak_admin_api),
        ("Token Reuse", check_token_reuse),
        ("Account Enumeration", check_account_enumeration),
    ]

    for name, fn in checks:
        print(f"[*] {name}...")
        try:
            fn()
        except Exception as e:
            finding("INFO", name, f"Error: {e}")

    save_findings()


if __name__ == "__main__":
    main()
