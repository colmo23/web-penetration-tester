# burp_replay.py

Replay captured HTTP requests from a Burp Suite XML export and produce a structured report of status codes, response sizes, response times, and anomalies.

## Requirements

- Python 3.8+
- No external dependencies — stdlib only

## Getting a Burp XML Export

1. Open Burp Suite and browse the target application with **Intercept off**
2. Go to **Proxy → HTTP History**
3. Select the requests you want to replay (Ctrl+A for all)
4. Right-click → **Save items**
5. Save as XML (e.g. `export.xml`)

## Basic Usage

```bash
python3 burp_replay.py -i export.xml
```

This replays all non-static requests and writes `burp_report.md` in the current directory.

---

## Authentication

You need to supply auth credentials so replayed requests are authenticated. Pick the method that matches the target app.

### Bearer Token (JWT / OAuth2)

Find the token in Burp: click any authenticated request in HTTP History → Request tab → look for:

```
Authorization: Bearer eyJhbGci...
```

Pass it to the script:

```bash
python3 burp_replay.py -i export.xml \
  -H "Authorization: Bearer eyJhbGci..."
```

To grab a fresh token via curl (if you know the login endpoint):

```bash
TOKEN=$(curl -s -X POST https://target.app/api/login \
  -H "Content-Type: application/json" \
  -d '{"username":"user","password":"pass"}' \
  | python3 -c "import sys,json; print(json.load(sys.stdin)['token'])")

python3 burp_replay.py -i export.xml -H "Authorization: Bearer $TOKEN"
```

### Session Cookie

Find the cookie in Burp the same way — look for a `Cookie:` header in an authenticated request:

```bash
python3 burp_replay.py -i export.xml \
  -H "Cookie: session=abc123; auth_token=xyz"
```

### Basic Auth

```bash
CREDS=$(echo -n "user:password" | base64)

python3 burp_replay.py -i export.xml \
  -H "Authorization: Basic $CREDS"
```

### API Key

```bash
python3 burp_replay.py -i export.xml \
  -H "X-API-Key: your-api-key-here"
```

You can pass multiple `-H` flags to add several headers at once.

---

## Options

| Flag | Default | Description |
|------|---------|-------------|
| `-i`, `--input` | *(required)* | Burp XML export file |
| `-o`, `--output` | `burp_report.md` | Output report filename |
| `-H`, `--header` | — | Extra request header (`Name: value`), repeatable |
| `-f`, `--filter` | — | Only replay URLs containing this string |
| `-x`, `--exclude` | — | Exclude URLs matching this regex, repeatable |
| `-t`, `--timeout` | `10` | Per-request timeout in seconds |
| `-c`, `--concurrency` | `10` | Max concurrent requests |
| `-k`, `--insecure` | `false` | Skip TLS certificate verification |
| `--proxy` | — | Route requests through a proxy (e.g. `http://127.0.0.1:8080`) |
| `--replay-bodies` | `false` | Replay POST/PUT/PATCH bodies from the capture |
| `--flag-codes` | `500,502,503` | Comma-separated status codes to flag in the report |
| `--no-replay` | `false` | Parse and summarise the XML only, no HTTP requests |
| `--csv` | `false` | Also write a `.csv` alongside the markdown report |

Static assets (`.js`, `.css`, `.png`, `.jpg`, `.gif`, `.ico`, `.woff`, `.svg`) are automatically excluded from replay.

---

## Common Invocations

**Replay API paths only, skip TLS verification:**

```bash
python3 burp_replay.py -i export.xml \
  -H "Authorization: Bearer $TOKEN" \
  -f "/api/" \
  -k
```

**Flag 403s as well as 5xx, output CSV:**

```bash
python3 burp_replay.py -i export.xml \
  -H "Authorization: Bearer $TOKEN" \
  --flag-codes 403,500,502,503 \
  --csv -k
```

**Route replay back through Burp (to inspect diffs):**

```bash
python3 burp_replay.py -i export.xml \
  -H "Authorization: Bearer $TOKEN" \
  --proxy http://127.0.0.1:8080 \
  -k
```

**Parse and summarise the capture without sending any requests:**

```bash
python3 burp_replay.py -i export.xml --no-replay
```

**Increase concurrency, longer timeout for slow targets:**

```bash
python3 burp_replay.py -i export.xml \
  -H "Authorization: Bearer $TOKEN" \
  -c 20 -t 30 -k
```

---

## Report Output

The markdown report (`burp_report.md`) contains:

- **Summary** — total replayed, flagged count, error count, average response time
- **Status code breakdown** — count per HTTP status
- **Flagged requests** — requests worth investigating, including the reason flagged
- **Full results table** — every URL with method, status, captured status, response size, and response time

### What gets flagged automatically

| Condition | Reason shown |
|-----------|-------------|
| Status code in `--flag-codes` list | `status 500 in flag list` |
| Connection error or timeout | `error: <message>` |
| Status was 200 during capture, now 403 | `access denied (was 200 during capture)` |
| Status changed from non-200 to 200 | `status changed: 403 → 200` |

The captured status column lets you spot cases where the replay response differs from what Burp originally recorded — useful for finding auth bypass, session fixation, or access control regressions.

---

## Tips

- Capture with a **high-privilege account**, then replay with a **lower-privilege token** to test for broken access control. Compare the flagged results.
- Use `--no-replay` first to review what URLs are in the export before sending any traffic.
- Route replay through Burp (`--proxy`) to get full request/response detail for flagged items.
- Use `-x` to exclude noisy endpoints like health checks or polling routes that would skew the report.
