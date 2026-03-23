#!/usr/bin/env python3
"""
burp_replay.py — Parse Burp Suite XML export, replay requests, produce report.

Usage:
    python3 burp_replay.py -i export.xml [options]

Options:
    -i, --input       Burp XML export file (required)
    -o, --output      Output report file (default: burp_report.md)
    -H, --header      Extra header, e.g. "Authorization: Bearer TOKEN" (repeatable)
    -f, --filter      Only replay URLs matching this substring
    -x, --exclude     Exclude URLs matching this pattern (regex, repeatable)
    -t, --timeout     Request timeout in seconds (default: 10)
    -c, --concurrency Max concurrent requests (default: 10)
    -k, --insecure    Skip TLS verification
    --proxy           Proxy URL, e.g. http://127.0.0.1:8080
    --replay-bodies   Also replay POST/PUT bodies from capture
    --flag-codes      Comma-separated status codes to flag (default: 500,502,503)
    --no-replay       Just parse and summarise the XML without replaying
    --csv             Also write a CSV alongside the markdown report
"""

import argparse
import asyncio
import base64
import csv
import re
import sys
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

try:
    import urllib.request
    import urllib.error
    import ssl
except ImportError:
    pass

# ── Data model ──────────────────────────────────────────────────────────────

@dataclass
class BurpItem:
    url: str
    method: str
    host: str
    path: str
    request_body: bytes = b""
    request_headers: dict = field(default_factory=dict)
    captured_status: Optional[int] = None

@dataclass
class ReplayResult:
    url: str
    method: str
    status: Optional[int]
    content_length: int
    response_time_ms: int
    error: Optional[str] = None
    flagged: bool = False
    flag_reason: str = ""

# ── Parsing ──────────────────────────────────────────────────────────────────

def parse_burp_xml(path: str) -> list[BurpItem]:
    tree = ET.parse(path)
    root = tree.getroot()
    items = []

    for item in root.findall("item"):
        url_el = item.find("url")
        method_el = item.find("method")
        host_el = item.find("host")
        request_el = item.find("request")
        response_el = item.find("response")

        if url_el is None:
            continue

        url = url_el.text or ""
        method = (method_el.text or "GET").upper()
        host = host_el.text if host_el is not None else urlparse(url).netloc

        parsed = urlparse(url)
        path = parsed.path + (("?" + parsed.query) if parsed.query else "")

        # Decode request to extract headers/body
        request_headers = {}
        request_body = b""
        if request_el is not None and request_el.text:
            try:
                raw = base64.b64decode(request_el.text) if request_el.get("base64") == "true" else request_el.text.encode()
                lines = raw.split(b"\r\n") if b"\r\n" in raw else raw.split(b"\n")
                in_body = False
                body_lines = []
                for line in lines[1:]:  # skip request line
                    if line == b"" and not in_body:
                        in_body = True
                        continue
                    if in_body:
                        body_lines.append(line)
                    else:
                        if b":" in line:
                            k, _, v = line.partition(b":")
                            request_headers[k.strip().decode(errors="replace")] = v.strip().decode(errors="replace")
                request_body = b"\n".join(body_lines)
            except Exception:
                pass

        # Captured status from response
        captured_status = None
        if response_el is not None and response_el.text:
            try:
                raw = base64.b64decode(response_el.text) if response_el.get("base64") == "true" else response_el.text.encode()
                first_line = raw.split(b"\n")[0].decode(errors="replace")
                parts = first_line.split()
                if len(parts) >= 2:
                    captured_status = int(parts[1])
            except Exception:
                pass

        items.append(BurpItem(
            url=url,
            method=method,
            host=host,
            path=path,
            request_body=request_body,
            request_headers=request_headers,
            captured_status=captured_status,
        ))

    return items


def filter_items(items: list[BurpItem], filter_str: str, excludes: list[str]) -> list[BurpItem]:
    if filter_str:
        items = [i for i in items if filter_str in i.url]
    for pat in excludes:
        rx = re.compile(pat, re.IGNORECASE)
        items = [i for i in items if not rx.search(i.url)]
    return items


def deduplicate(items: list[BurpItem]) -> list[BurpItem]:
    seen = set()
    out = []
    for item in items:
        key = (item.method, item.url)
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out

# ── Replay ───────────────────────────────────────────────────────────────────

def replay_request(item: BurpItem, extra_headers: dict, timeout: int,
                   verify_tls: bool, proxy: Optional[str],
                   replay_bodies: bool) -> ReplayResult:
    import urllib.request, urllib.error, ssl

    ctx = ssl.create_default_context()
    if not verify_tls:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

    handlers = []
    if proxy:
        handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    handlers.append(urllib.request.HTTPSHandler(context=ctx))
    opener = urllib.request.build_opener(*handlers)

    body = item.request_body if replay_bodies and item.method in ("POST", "PUT", "PATCH") else None

    req = urllib.request.Request(item.url, data=body or None, method=item.method)
    for k, v in extra_headers.items():
        req.add_header(k, v)

    start = time.monotonic()
    try:
        with opener.open(req, timeout=timeout) as resp:
            data = resp.read()
            elapsed = int((time.monotonic() - start) * 1000)
            return ReplayResult(
                url=item.url,
                method=item.method,
                status=resp.status,
                content_length=len(data),
                response_time_ms=elapsed,
            )
    except urllib.error.HTTPError as e:
        elapsed = int((time.monotonic() - start) * 1000)
        return ReplayResult(
            url=item.url,
            method=item.method,
            status=e.code,
            content_length=0,
            response_time_ms=elapsed,
        )
    except Exception as e:
        elapsed = int((time.monotonic() - start) * 1000)
        return ReplayResult(
            url=item.url,
            method=item.method,
            status=None,
            content_length=0,
            response_time_ms=elapsed,
            error=str(e),
        )


async def replay_all(items: list[BurpItem], extra_headers: dict, timeout: int,
                     verify_tls: bool, proxy: Optional[str], concurrency: int,
                     replay_bodies: bool, flag_codes: set[int]) -> list[ReplayResult]:
    sem = asyncio.Semaphore(concurrency)
    results = []
    total = len(items)

    async def worker(i, item):
        async with sem:
            loop = asyncio.get_event_loop()
            result = await loop.run_in_executor(
                None, replay_request, item, extra_headers, timeout, verify_tls, proxy, replay_bodies
            )
            # Flag logic
            if result.status in flag_codes:
                result.flagged = True
                result.flag_reason = f"status {result.status} in flag list"
            elif result.error:
                result.flagged = True
                result.flag_reason = f"error: {result.error}"
            elif result.status == 200 and item.captured_status and item.captured_status != 200:
                result.flagged = True
                result.flag_reason = f"status changed: {item.captured_status} → 200"
            elif result.status == 403 and item.captured_status == 200:
                result.flagged = True
                result.flag_reason = "access denied (was 200 during capture)"

            results.append(result)
            done = len(results)
            bar = "#" * int(30 * done / total) + "-" * (30 - int(30 * done / total))
            print(f"\r  [{bar}] {done}/{total}", end="", flush=True)

    await asyncio.gather(*(worker(i, item) for i, item in enumerate(items)))
    print()
    return results

# ── Reporting ────────────────────────────────────────────────────────────────

def status_label(code: Optional[int]) -> str:
    if code is None:
        return "ERR"
    if 200 <= code < 300:
        return "✅"
    if 300 <= code < 400:
        return "↪"
    if code == 401:
        return "🔒"
    if code == 403:
        return "🚫"
    if code == 404:
        return "❓"
    if code >= 500:
        return "💥"
    return "⚠️"


def write_markdown(results: list[ReplayResult], items: list[BurpItem],
                   out_path: str, input_file: str):
    flagged = [r for r in results if r.flagged]
    errors = [r for r in results if r.error]
    by_status: dict[Optional[int], int] = {}
    for r in results:
        by_status[r.status] = by_status.get(r.status, 0) + 1

    avg_rt = int(sum(r.response_time_ms for r in results) / len(results)) if results else 0

    captured_map = {i.url: i.captured_status for i in items}

    lines = [
        f"# Burp Replay Report",
        f"",
        f"**Source:** `{input_file}`  ",
        f"**Generated:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}  ",
        f"**Total replayed:** {len(results)}  ",
        f"**Flagged:** {len(flagged)}  ",
        f"**Errors:** {len(errors)}  ",
        f"**Avg response time:** {avg_rt}ms",
        f"",
        f"## Status Code Summary",
        f"",
        f"| Status | Count |",
        f"|--------|-------|",
    ]
    for code, count in sorted(by_status.items(), key=lambda x: (x[0] or 0)):
        lines.append(f"| {code if code else 'ERROR'} | {count} |")

    if flagged:
        lines += [
            f"",
            f"## ⚠️ Flagged Requests ({len(flagged)})",
            f"",
            f"| # | Method | URL | Status | Captured | Reason | RT(ms) |",
            f"|---|--------|-----|--------|----------|--------|--------|",
        ]
        for i, r in enumerate(flagged, 1):
            cap = captured_map.get(r.url, "-")
            short_url = r.url if len(r.url) <= 80 else r.url[:77] + "..."
            lines.append(f"| {i} | `{r.method}` | `{short_url}` | {r.status or 'ERR'} | {cap or '-'} | {r.flag_reason} | {r.response_time_ms} |")

    lines += [
        f"",
        f"## All Results",
        f"",
        f"| # | {'':<3} | Method | Status | Captured | Size | RT(ms) | URL |",
        f"|---|-----|--------|--------|----------|------|--------|-----|",
    ]
    for i, r in enumerate(results, 1):
        cap = captured_map.get(r.url, "-")
        icon = status_label(r.status)
        flag = "🚩" if r.flagged else ""
        short_url = r.url if len(r.url) <= 90 else r.url[:87] + "..."
        lines.append(
            f"| {i} | {icon}{flag} | `{r.method}` | {r.status or 'ERR'} | {cap or '-'} | {r.content_length} | {r.response_time_ms} | `{short_url}` |"
        )

    Path(out_path).write_text("\n".join(lines))


def write_csv(results: list[ReplayResult], items: list[BurpItem], out_path: str):
    captured_map = {i.url: i.captured_status for i in items}
    with open(out_path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["url", "method", "status", "captured_status", "content_length", "response_time_ms", "flagged", "flag_reason", "error"])
        for r in results:
            w.writerow([
                r.url, r.method, r.status or "", captured_map.get(r.url, ""),
                r.content_length, r.response_time_ms,
                r.flagged, r.flag_reason, r.error or ""
            ])

# ── Main ─────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="Burp XML replay + report tool")
    parser.add_argument("-i", "--input", required=True, help="Burp XML export")
    parser.add_argument("-o", "--output", default="burp_report.md")
    parser.add_argument("-H", "--header", action="append", default=[], dest="headers",
                        help="Extra header: 'Name: value'")
    parser.add_argument("-f", "--filter", default="", help="Only URLs containing this string")
    parser.add_argument("-x", "--exclude", action="append", default=[],
                        help="Exclude URLs matching this regex (repeatable)")
    parser.add_argument("-t", "--timeout", type=int, default=10)
    parser.add_argument("-c", "--concurrency", type=int, default=10)
    parser.add_argument("-k", "--insecure", action="store_true")
    parser.add_argument("--proxy", default=None)
    parser.add_argument("--replay-bodies", action="store_true")
    parser.add_argument("--flag-codes", default="500,502,503")
    parser.add_argument("--no-replay", action="store_true")
    parser.add_argument("--csv", action="store_true")
    args = parser.parse_args()

    flag_codes = set(int(c) for c in args.flag_codes.split(",") if c.strip())

    extra_headers = {}
    for h in args.headers:
        if ":" in h:
            k, _, v = h.partition(":")
            extra_headers[k.strip()] = v.strip()

    print(f"[+] Parsing {args.input} ...")
    items = parse_burp_xml(args.input)
    print(f"    {len(items)} items parsed")

    items = deduplicate(items)
    print(f"    {len(items)} after deduplication")

    # Default excludes: static assets
    default_excludes = [r'\.(js|css|png|jpg|gif|ico|woff2?|svg|ttf|eot|map)(\?|$)']
    items = filter_items(items, args.filter, default_excludes + args.exclude)
    print(f"    {len(items)} after filtering")

    if args.no_replay:
        print("[+] --no-replay set, skipping replay. Writing summary only.")
        results = [ReplayResult(url=i.url, method=i.method, status=i.captured_status,
                                content_length=0, response_time_ms=0) for i in items]
    else:
        print(f"[+] Replaying {len(items)} requests (concurrency={args.concurrency}) ...")
        results = asyncio.run(replay_all(
            items, extra_headers, args.timeout,
            not args.insecure, args.proxy,
            args.concurrency, args.replay_bodies, flag_codes
        ))

    print(f"[+] Writing report → {args.output}")
    write_markdown(results, items, args.output, args.input)

    if args.csv:
        csv_path = args.output.replace(".md", ".csv")
        write_csv(results, items, csv_path)
        print(f"[+] CSV → {csv_path}")

    flagged = [r for r in results if r.flagged]
    print(f"\n--- Summary ---")
    print(f"  Total:   {len(results)}")
    print(f"  Flagged: {len(flagged)}")
    by_status: dict = {}
    for r in results:
        by_status[r.status] = by_status.get(r.status, 0) + 1
    for code, count in sorted(by_status.items(), key=lambda x: (x[0] or 0)):
        print(f"  {code or 'ERR':>6}: {count}")


if __name__ == "__main__":
    main()
