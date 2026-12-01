#!/usr/bin/env python3
"""
burpkit.py — BurpBridge CLI for Burp Suite automation

Sends test traffic through Burp's proxy (127.0.0.1:8080) with X-BB-Case headers
for automatic color-coding in Proxy History, and queries BurpBridge extension
endpoints on 127.0.0.1:8099 for history, annotations, repeater staging, and more.

Usage:
    python3 burpkit.py status
    python3 burpkit.py send GET https://target.com/api/v1/users --case sqli-001
    python3 burpkit.py batch tests.json --case sqli-error --concurrency 5
    python3 burpkit.py history --case sqli-001 --limit 20
    python3 burpkit.py repeater --method GET --url https://target.com/api --tab GetUsers
    python3 burpkit.py repeater-load apidoc.json
    python3 burpkit.py launch

Environment:
    BURPBRIDGE_HOST     BurpBridge API host (default: 127.0.0.1)
    BURPBRIDGE_PORT     BurpBridge API port (default: 8099)
    BURP_PROXY_HOST     Burp proxy host (default: 127.0.0.1)
    BURP_PROXY_PORT     Burp proxy port (default: 8080)
    BURP_CA_CERT        Path to Burp's CA cert for TLS verification
    NO_COLOR            Disable ANSI colors when set

Stdlib only — no pip dependencies.
"""

import argparse
import base64
import concurrent.futures
import json
import os
import signal
import socket
import ssl
import subprocess
import sys
import textwrap
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime
from http.client import HTTPConnection, HTTPSConnection

# ── Configuration ──────────────────────────────────────────────────────

BRIDGE_HOST = os.environ.get("BURPBRIDGE_HOST", "127.0.0.1")
BRIDGE_PORT = int(os.environ.get("BURPBRIDGE_PORT", "8099"))
PROXY_HOST = os.environ.get("BURP_PROXY_HOST", "127.0.0.1")
PROXY_PORT = int(os.environ.get("BURP_PROXY_PORT", "8080"))
BURP_CA_CERT = os.environ.get("BURP_CA_CERT", "")
BURP_EXE = r"C:\Users\Narmi45\AppData\Local\Programs\BurpSuite\BurpSuite.exe"
BURP_JAR = r"C:\Users\Narmi45\AppData\Local\Programs\BurpSuite\burpsuite.jar"
PROJECT_DIR = os.path.dirname(os.path.abspath(__file__))
REQUEST_TIMEOUT = 30

# ── Color support ──────────────────────────────────────────────────────

def _use_color():
    if os.environ.get("NO_COLOR"):
        return False
    if not hasattr(sys.stdout, "isatty"):
        return False
    return sys.stdout.isatty()

USE_COLOR = _use_color()

class C:
    """ANSI color codes — all empty strings when color is disabled."""
    if USE_COLOR:
        RESET = "\033[0m"
        BOLD = "\033[1m"
        DIM = "\033[2m"
        RED = "\033[31m"
        GREEN = "\033[32m"
        YELLOW = "\033[33m"
        BLUE = "\033[34m"
        MAGENTA = "\033[35m"
        CYAN = "\033[36m"
        WHITE = "\033[37m"
        BG_GREEN = "\033[42m"
        BG_RED = "\033[41m"
        BG_YELLOW = "\033[43m"
        BG_MAGENTA = "\033[45m"
    else:
        RESET = BOLD = DIM = RED = GREEN = YELLOW = BLUE = ""
        MAGENTA = CYAN = WHITE = BG_GREEN = BG_RED = BG_YELLOW = BG_MAGENTA = ""

COLOR_MAP = {
    "GREEN": C.GREEN, "RED": C.RED, "ORANGE": C.YELLOW,
    "MAGENTA": C.MAGENTA, "CYAN": C.CYAN, "BLUE": C.BLUE,
    "YELLOW": C.YELLOW, "PINK": C.MAGENTA, "GRAY": C.DIM,
}

# ── Helpers ────────────────────────────────────────────────────────────

def err(msg):
    print(f"Error: {msg}", file=sys.stderr)

def die(msg, code=1):
    err(msg)
    sys.exit(code)

def bridge_url(path):
    return f"http://{BRIDGE_HOST}:{BRIDGE_PORT}{path}"

def bridge_request(method, path, body=None):
    """Send a request to the BurpBridge extension API."""
    url = bridge_url(path)
    headers = {"Content-Type": "application/json"}
    data = json.dumps(body).encode() if body else None
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=REQUEST_TIMEOUT) as resp:
            return json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        body_text = e.read().decode() if e.fp else ""
        try:
            return json.loads(body_text)
        except Exception:
            die(f"HTTP {e.code}: {body_text}")
    except urllib.error.URLError as e:
        die(f"Cannot reach BurpBridge at {BRIDGE_HOST}:{BRIDGE_PORT} — {e.reason}")
    except Exception as e:
        die(f"Bridge request failed: {e}")

def send_through_proxy(method, url, headers=None, body=None, case_id=None,
                       expect=None, insecure=False, timeout=REQUEST_TIMEOUT,
                       http_version="1.1"):
    """Send an HTTP request through Burp's proxy listener.

    http_version: "1.1" (default) or "1.0". Some targets reset HTTP/1.1 on
    sight (e.g. an iptables string-match filter); "1.0" emits a real
    'HTTP/1.0' request line so those requests survive and still land in
    Burp's Proxy History.
    """
    if headers is None:
        headers = {}
    if case_id:
        headers["X-BB-Case"] = case_id
    if expect:
        headers["X-BB-Expect"] = ",".join(str(s) for s in expect)

    parsed = urllib.parse.urlparse(url)
    is_https = parsed.scheme == "https"
    host = parsed.hostname
    port = parsed.port or (443 if is_https else 80)
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query

    try:
        if is_https:
            # CONNECT-tunnel through Burp, then speak TLS to the target.
            conn = HTTPSConnection(
                PROXY_HOST, PROXY_PORT, timeout=timeout,
                context=_make_ssl_context(insecure)
            )
            conn.set_tunnel(host, port)
            full_path = path          # origin-form inside the tunnel
        else:
            # Plain HTTP: hand Burp an absolute-form request line.
            conn = HTTPConnection(PROXY_HOST, PROXY_PORT, timeout=timeout)
            full_path = url

        # Request-line version control. http.client defaults to HTTP/1.1;
        # override the instance to emit a real "HTTP/1.0" request line.
        if str(http_version) == "1.0":
            conn._http_vsn = 10
            conn._http_vsn_str = "HTTP/1.0"

        if "Host" not in headers:
            headers["Host"] = host if port in (80, 443) else f"{host}:{port}"

        body_bytes = body.encode() if isinstance(body, str) else body
        start = time.time()
        conn.request(method, full_path, body=body_bytes, headers=headers)
        resp = conn.getresponse()
        elapsed = time.time() - start
        resp_body = resp.read()
        resp_headers = dict(resp.getheaders())
        conn.close()

        return {
            "status": resp.status,
            "reason": resp.reason,
            "headers": resp_headers,
            "body": resp_body,
            "length": len(resp_body),
            "elapsed": round(elapsed, 3),
            "httpVersion": str(http_version),
        }
    except Exception as e:
        return {"error": str(e)}

def _make_ssl_context(insecure=False):
    ctx = ssl.create_default_context()
    if insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    elif BURP_CA_CERT and os.path.exists(BURP_CA_CERT):
        ctx.load_verify_locations(BURP_CA_CERT)
    else:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx

def truncate(s, maxlen=80):
    if s is None:
        return ""
    s = str(s)
    return s[:maxlen] + "..." if len(s) > maxlen else s

def format_table(rows, headers):
    """Format a list of dicts as an aligned table."""
    if not rows:
        return "  (no results)"
    col_widths = {h: len(h) for h in headers}
    for row in rows:
        for h in headers:
            val = str(row.get(h, ""))
            col_widths[h] = max(col_widths[h], len(val))

    header_line = "  ".join(h.ljust(col_widths[h]) for h in headers)
    sep_line = "  ".join("-" * col_widths[h] for h in headers)
    lines = [f"{C.BOLD}{header_line}{C.RESET}", sep_line]

    for row in rows:
        parts = []
        for h in headers:
            val = str(row.get(h, ""))
            if h == "color" and val in COLOR_MAP:
                val = f"{COLOR_MAP[val]}{val}{C.RESET}"
                parts.append(val.ljust(col_widths[h] + len(COLOR_MAP.get(val.strip(), "")) + len(C.RESET)))
            elif h == "status":
                code = row.get(h, "")
                if isinstance(code, int):
                    if 200 <= code < 300: color = C.GREEN
                    elif code in (401, 403): color = C.RED
                    elif code >= 500: color = C.MAGENTA
                    else: color = C.YELLOW
                    val = f"{color}{code}{C.RESET}"
                parts.append(val.ljust(col_widths[h] + len(color) + len(C.RESET) if isinstance(code, int) else col_widths[h]))
            else:
                parts.append(val.ljust(col_widths[h]))
        lines.append("  ".join(parts))
    return "\n".join(lines)

def color_status(code):
    if not isinstance(code, int):
        return str(code)
    if 200 <= code < 300: return f"{C.GREEN}{code}{C.RESET}"
    if code in (401, 403): return f"{C.RED}{code}{C.RESET}"
    if code >= 500: return f"{C.MAGENTA}{code}{C.RESET}"
    return f"{C.YELLOW}{code}{C.RESET}"

def color_highlight(name):
    c = COLOR_MAP.get(name, "")
    return f"{c}{name}{C.RESET}" if c else name

def build_raw_request(method, url, headers=None, body=None, http_version="1.1"):
    """Build a raw HTTP request string for the Repeater endpoint.

    http_version controls the request-line version ("1.1" or "1.0"); stage as
    "1.0" for targets that reset HTTP/1.1, so the tab fires cleanly on Send.
    """
    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname
    port = parsed.port
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query

    host_header = host
    if port and port not in (80, 443):
        host_header = f"{host}:{port}"

    lines = [f"{method} {path} HTTP/{http_version}", f"Host: {host_header}"]
    if headers:
        for k, v in headers.items():
            if k.lower() != "host":
                lines.append(f"{k}: {v}")
    lines.append("")
    if body:
        lines.append(body)
    else:
        lines.append("")
    return "\r\n".join(lines)

# ── Command implementations ───────────────────────────────────────────

def cmd_status(args):
    """Check BurpBridge extension status."""
    data = bridge_request("GET", "/status")
    if args.json:
        print(json.dumps(data, indent=2))
        return

    status = data.get("status", "UNKNOWN")
    sc = C.GREEN if status == "RUNNING" else C.RED
    print(f"{C.BOLD}BurpBridge Status{C.RESET}")
    print(f"  Status:         {sc}{status}{C.RESET}")
    print(f"  Version:        {data.get('version')}")
    print(f"  Listen port:    {data.get('listenPort')}")
    print(f"  History count:  {data.get('historyCount')}")
    print(f"  Site map count: {data.get('siteMapCount')}")
    print(f"  Scope guard:    {'ENABLED' if data.get('scopeGuardEnabled') else 'DISABLED'}")
    print(f"  Tagged reqs:    {data.get('taggedRequests')}")

def cmd_history(args):
    """List proxy history items."""
    params = []
    if args.limit: params.append(f"limit={args.limit}")
    if args.case: params.append(f"case={urllib.parse.quote(args.case)}")
    if args.color: params.append(f"color={urllib.parse.quote(args.color)}")
    if args.offset: params.append(f"offset={args.offset}")
    params.append("nobody")
    query = "&".join(params)

    path = f"/history/search?{query}" if (args.case or args.color) else f"/history?{query}"
    data = bridge_request("GET", path)

    if args.json:
        print(json.dumps(data, indent=2))
        return

    items = data.get("items", [])
    print(f"{C.BOLD}Proxy History{C.RESET} ({data.get('total', 0)} total, showing {len(items)})\n")
    rows = []
    for item in items:
        rows.append({
            "idx": item.get("index", ""),
            "method": item.get("method", ""),
            "url": truncate(item.get("url", ""), 60),
            "status": item.get("status", ""),
            "length": item.get("responseLength", ""),
            "color": item.get("color", "NONE"),
            "notes": truncate(item.get("notes", ""), 40),
        })
    print(format_table(rows, ["idx", "method", "status", "url", "length", "color", "notes"]))

def cmd_get(args):
    """Get full details for a history item."""
    data = bridge_request("GET", f"/history/{args.index}")
    if args.json:
        print(json.dumps(data, indent=2))
        return

    print(f"{C.BOLD}History Item #{args.index}{C.RESET}")
    print(f"  Method:   {data.get('method')}")
    print(f"  URL:      {data.get('url')}")
    print(f"  Status:   {color_status(data.get('status', ''))}")
    print(f"  Color:    {color_highlight(data.get('color', 'NONE'))}")
    print(f"  Notes:    {data.get('notes', '')}")
    print(f"  Time:     {data.get('time', '')}")

    if data.get("request"):
        req_raw = base64.b64decode(data["request"]).decode(errors="replace")
        print(f"\n{C.BOLD}── Request ──{C.RESET}")
        print(req_raw[:2000] if not args.full else req_raw)

    if data.get("response"):
        resp_raw = base64.b64decode(data["response"]).decode(errors="replace")
        print(f"\n{C.BOLD}── Response ──{C.RESET}")
        print(resp_raw[:2000] if not args.full else resp_raw)

def cmd_search(args):
    """Search proxy history with filters."""
    params = []
    if args.url: params.append(f"url={urllib.parse.quote(args.url)}")
    if args.domain: params.append(f"domain={urllib.parse.quote(args.domain)}")
    if args.method: params.append(f"method={urllib.parse.quote(args.method)}")
    if args.status: params.append(f"status={args.status}")
    if args.ext: params.append(f"ext={urllib.parse.quote(args.ext)}")
    if args.search_term: params.append(f"search={urllib.parse.quote(args.search_term)}")
    if args.bodygrep: params.append(f"bodygrep={urllib.parse.quote(args.bodygrep)}")
    if args.exclude: params.append(f"exclude={urllib.parse.quote(args.exclude)}")
    if args.minsize: params.append(f"minsize={args.minsize}")
    if args.maxsize: params.append(f"maxsize={args.maxsize}")
    if args.case: params.append(f"case={urllib.parse.quote(args.case)}")
    if args.color: params.append(f"color={urllib.parse.quote(args.color)}")
    if args.limit: params.append(f"limit={args.limit}")
    if args.offset: params.append(f"offset={args.offset}")
    params.append("nobody")

    data = bridge_request("GET", f"/history/search?{'&'.join(params)}")
    if args.json:
        print(json.dumps(data, indent=2))
        return

    items = data.get("items", [])
    print(f"{C.BOLD}Search Results{C.RESET} ({data.get('total', 0)} matched, showing {len(items)})\n")
    rows = []
    for item in items:
        rows.append({
            "idx": item.get("index", ""),
            "method": item.get("method", ""),
            "url": truncate(item.get("url", ""), 60),
            "status": item.get("status", ""),
            "length": item.get("responseLength", ""),
            "color": item.get("color", "NONE"),
            "notes": truncate(item.get("notes", ""), 40),
        })
    print(format_table(rows, ["idx", "method", "status", "url", "length", "color", "notes"]))

def cmd_domains(args):
    """List domains seen in proxy history."""
    sort = "alpha" if args.alpha else "count"
    data = bridge_request("GET", f"/domains?sort={sort}")
    if args.json:
        print(json.dumps(data, indent=2))
        return

    domains = data.get("domains", [])
    print(f"{C.BOLD}Domains{C.RESET} ({data.get('count', 0)} total)\n")
    for d in domains:
        print(f"  {d['count']:>5}  {d['domain']}")

def cmd_stats(args):
    """Show proxy history statistics."""
    data = bridge_request("GET", "/history/stats")
    if args.json:
        print(json.dumps(data, indent=2))
        return

    print(f"{C.BOLD}History Statistics{C.RESET}")
    print(f"  Total items:     {data.get('totalItems', 0)}")
    print(f"  Request bytes:   {data.get('totalRequestBytes', 0):,}")
    print(f"  Response bytes:  {data.get('totalResponseBytes', 0):,}")

    methods = data.get("methods", {})
    if methods:
        print(f"\n  {C.BOLD}Methods:{C.RESET}")
        for m, c in methods.items():
            print(f"    {m:>8}  {c}")

    statuses = data.get("statuses", {})
    if statuses:
        print(f"\n  {C.BOLD}Status codes:{C.RESET}")
        for s, c in sorted(statuses.items(), key=lambda x: -x[1]):
            print(f"    {color_status(int(s)):>12}  {c}")

    domains = data.get("domains", {})
    if domains:
        print(f"\n  {C.BOLD}Top domains:{C.RESET}")
        for d, c in sorted(domains.items(), key=lambda x: -x[1])[:10]:
            print(f"    {c:>5}  {d}")

def cmd_send(args):
    """Send a single request through Burp's proxy."""
    headers = {}
    if args.header:
        for h in args.header:
            k, _, v = h.partition(":")
            headers[k.strip()] = v.strip()

    expect = None
    if args.expect:
        expect = [int(x.strip()) for x in args.expect.split(",")]

    http_version = "1.0" if args.http10 else "1.1"

    if args.dry_run:
        print(f"{C.BOLD}[DRY RUN] Would send:{C.RESET}")
        print(f"  Method:  {args.method}")
        print(f"  URL:     {args.url}")
        print(f"  Version: HTTP/{http_version}")
        print(f"  Case:    {args.case or '(none)'}")
        print(f"  Expect:  {expect or '[200]'}")
        print(f"  Headers: {headers}")
        print(f"  Body:    {truncate(args.body, 200) if args.body else '(none)'}")
        return

    result = send_through_proxy(
        args.method, args.url,
        headers=headers, body=args.body,
        case_id=args.case, expect=expect,
        insecure=args.insecure, http_version=http_version
    )

    if args.json:
        safe = {k: v for k, v in result.items() if k != "body"}
        if "body" in result and result["body"]:
            safe["body_b64"] = base64.b64encode(result["body"]).decode() if isinstance(result["body"], bytes) else result["body"]
            safe["body_preview"] = result["body"][:500].decode(errors="replace") if isinstance(result["body"], bytes) else result["body"][:500]
        print(json.dumps(safe, indent=2))
        return

    if "error" in result:
        die(f"Request failed: {result['error']}")

    print(f"{C.BOLD}Response:{C.RESET}")
    print(f"  Status:  {color_status(result['status'])} {result.get('reason', '')}")
    print(f"  Length:  {result['length']:,} bytes")
    print(f"  Time:    {result['elapsed']}s")
    if args.case:
        print(f"  Case:    {args.case}")

    if args.verbose and result.get("body"):
        body_str = result["body"].decode(errors="replace") if isinstance(result["body"], bytes) else str(result["body"])
        print(f"\n{C.BOLD}── Response Body ──{C.RESET}")
        print(body_str)

def cmd_batch(args):
    """Run a batch of test requests from a JSON file."""
    with open(args.file) as f:
        batch = json.load(f)

    case_id = args.case or batch.get("case_id", "batch")
    expect = batch.get("expect", [200])
    requests = batch.get("requests", [])
    concurrency = min(args.concurrency, 20)
    desc = batch.get("description", "")
    default_version = "1.0" if args.http10 else str(batch.get("http_version", "1.1"))

    if args.dry_run:
        print(f"{C.BOLD}[DRY RUN] Batch: {desc}{C.RESET}")
        print(f"  Case ID:     {case_id}")
        print(f"  Requests:    {len(requests)}")
        print(f"  Concurrency: {concurrency}")
        print(f"  Expect:      {expect}")
        print(f"  Version:     HTTP/{default_version} (per-request overridable)")
        for i, r in enumerate(requests):
            label = r.get("label", f"req-{i}")
            print(f"  [{i}] {r['method']} {truncate(r['url'], 70)} ({label})")
        return

    if desc:
        print(f"{C.BOLD}Batch: {desc}{C.RESET}")
    print(f"  Case: {case_id} | Requests: {len(requests)} | Concurrency: {concurrency}\n")

    results = [None] * len(requests)

    def _run_one(idx):
        r = requests[idx]
        label = r.get("label", f"req-{idx}")
        req_expect = r.get("expect", expect)
        headers = r.get("headers", {})
        req_version = str(r.get("http_version", default_version))
        per_case = f"{case_id}:{label}" if label else case_id
        res = send_through_proxy(
            r["method"], r["url"],
            headers=headers, body=r.get("body"),
            case_id=per_case, expect=req_expect,
            insecure=args.insecure, http_version=req_version
        )
        res["label"] = label
        res["index"] = idx
        results[idx] = res
        return res

    with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as pool:
        futures = {pool.submit(_run_one, i): i for i in range(len(requests))}
        for future in concurrent.futures.as_completed(futures):
            try:
                future.result()
            except Exception as e:
                idx = futures[future]
                results[idx] = {"error": str(e), "label": requests[idx].get("label", f"req-{idx}"), "index": idx}

    # After batch, query history for the case to get indices
    time.sleep(0.5)
    hist = bridge_request("GET", f"/history/search?case={urllib.parse.quote(case_id)}&nobody&limit=1000")
    hist_items = hist.get("items", [])

    if args.json:
        output = {
            "case_id": case_id,
            "total": len(requests),
            "results": results,
            "history_items": hist_items
        }
        print(json.dumps(output, indent=2, default=str))
        return

    rows = []
    for r in results:
        if r is None:
            continue
        row = {
            "idx": r.get("index", ""),
            "label": truncate(r.get("label", ""), 25),
            "status": r.get("status", "ERR"),
            "length": r.get("length", 0),
            "time": f"{r.get('elapsed', 0)}s",
        }
        if "error" in r:
            row["status"] = "ERR"
            row["notes"] = truncate(r["error"], 30)
        else:
            row["notes"] = ""
        rows.append(row)

    print(format_table(rows, ["idx", "label", "status", "length", "time", "notes"]))
    print(f"\n  {C.GREEN}Done.{C.RESET} Check history: burpkit.py history --case {case_id}")

def cmd_annotate(args):
    """Annotate a proxy history item."""
    if args.dry_run:
        print(f"{C.BOLD}[DRY RUN] Would annotate:{C.RESET}")
        print(f"  Index: {args.index}")
        print(f"  Color: {args.color}")
        print(f"  Note:  {args.note or '(unchanged)'}")
        return

    body = {"index": args.index}
    if args.color: body["color"] = args.color
    if args.note: body["note"] = args.note

    data = bridge_request("POST", "/annotate", body)
    if args.json:
        print(json.dumps(data, indent=2))
        return

    if data.get("ok"):
        print(f"{C.GREEN}Annotated{C.RESET} item #{args.index}: color={color_highlight(data.get('color',''))}, notes={data.get('notes','')}")
    else:
        die(data.get("message", "Annotation failed"))

def cmd_repeater(args):
    """Stage a request in Burp Repeater with a named tab."""
    headers = {}
    if args.header:
        for h in args.header:
            k, _, v = h.partition(":")
            headers[k.strip()] = v.strip()

    ver = "1.0" if args.http10 else "1.1"

    if args.index is not None:
        if args.dry_run:
            print(f"{C.BOLD}[DRY RUN] Would stage Repeater tab from history index {args.index}{C.RESET}")
            print(f"  Tab name: {args.tab}")
            print(f"  Send:     {args.send}")
            return

        body = {"index": args.index, "tabName": args.tab}
        if args.send:
            hist_item = bridge_request("GET", f"/history/{args.index}")
            if hist_item.get("url"):
                send_through_proxy("GET", hist_item["url"], case_id=args.tab,
                                   insecure=args.insecure, http_version=ver)

    elif args.spec:
        with open(args.spec) as f:
            spec = json.load(f)
        method = spec.get("method", "GET")
        url = spec.get("url", "")
        spec_headers = spec.get("headers", {})
        spec_body = spec.get("body")
        spec_version = "1.0" if args.http10 else str(spec.get("http_version", "1.1"))
        raw = build_raw_request(method, url, spec_headers, spec_body, http_version=spec_version)

        if args.dry_run:
            print(f"{C.BOLD}[DRY RUN] Would stage Repeater tab from spec file{C.RESET}")
            print(f"  Tab name: {args.tab}")
            print(f"  Method:   {method}")
            print(f"  URL:      {url}")
            print(f"  Send:     {args.send}")
            return

        if args.send:
            send_through_proxy(method, url, headers=spec_headers, body=spec_body,
                               case_id=args.tab, insecure=args.insecure, http_version=spec_version)

        body = {"request": base64.b64encode(raw.encode()).decode(), "tabName": args.tab, "url": url}

    elif args.method and args.url:
        raw = build_raw_request(args.method, args.url, headers, args.body, http_version=ver)

        if args.dry_run:
            print(f"{C.BOLD}[DRY RUN] Would stage Repeater tab{C.RESET}")
            print(f"  Tab name: {args.tab}")
            print(f"  Method:   {args.method}")
            print(f"  URL:      {args.url}")
            print(f"  Send:     {args.send}")
            return

        if args.send:
            send_through_proxy(args.method, args.url, headers=headers, body=args.body,
                               case_id=args.tab, insecure=args.insecure, http_version=ver)

        body = {"request": base64.b64encode(raw.encode()).decode(), "tabName": args.tab, "url": args.url}
    else:
        die("Provide --index, --spec, or --method/--url")
        return

    if args.index is not None and not (args.spec or (args.method and args.url)):
        body = {"index": args.index, "tabName": args.tab}

    data = bridge_request("POST", "/repeater", body)
    if args.json:
        print(json.dumps(data, indent=2))
        return

    if data.get("ok"):
        print(f"{C.GREEN}Repeater tab created:{C.RESET} {data.get('tabName')} → {data.get('method')} {data.get('url')}")
        if args.send:
            print(f"  Request also sent through proxy (check History)")
    else:
        die(data.get("message", "Repeater staging failed"))

def cmd_repeater_load(args):
    """Load an API doc file into Repeater as named tabs."""
    if args.template:
        template = {
            "base_url": "https://api.target.com",
            "default_headers": {
                "Authorization": "Bearer <token>",
                "Content-Type": "application/json"
            },
            "endpoints": [
                {
                    "name": "GetResource",
                    "method": "GET",
                    "path": "/api/v1/resource?id=1"
                },
                {
                    "name": "CreateResource",
                    "method": "POST",
                    "path": "/api/v1/resource",
                    "body": "{\"name\": \"test\"}",
                    "expect": [201]
                }
            ]
        }
        filename = args.file if args.file else "apidoc.json"
        with open(filename, "w") as f:
            json.dump(template, f, indent=2)
        print(f"Template written to {filename}")
        return

    with open(args.file) as f:
        apidoc = json.load(f)

    base_url = apidoc.get("base_url", "").rstrip("/")
    default_headers = apidoc.get("default_headers", {})
    endpoints = apidoc.get("endpoints", [])
    default_version = "1.0" if args.http10 else str(apidoc.get("http_version", "1.1"))

    if not endpoints:
        die("No endpoints in apidoc file")

    # Deduplicate tab names
    seen_names = {}
    results = []

    for ep in endpoints:
        name = ep.get("name", "unnamed").strip()
        method = ep.get("method", "GET")
        path = ep.get("path", "/")
        if not path.startswith("/"):
            path = "/" + path
        url = base_url + path
        ep_headers = {**default_headers, **ep.get("headers", {})}
        body = ep.get("body")
        expect = ep.get("expect")
        ep_version = str(ep.get("http_version", default_version))

        # Handle duplicate names
        if name in seen_names:
            seen_names[name] += 1
            new_name = f"{name}-{seen_names[name]}"
            print(f"{C.YELLOW}Warning:{C.RESET} Duplicate name '{name}' → renamed to '{new_name}'", file=sys.stderr)
            name = new_name
        else:
            seen_names[name] = 1

        # Warn on long tab names
        if len(name) > 20:
            print(f"{C.YELLOW}Warning:{C.RESET} Tab name '{name}' exceeds 20 chars — may be truncated in Burp UI", file=sys.stderr)

        results.append({
            "name": name, "method": method, "path": path,
            "url": url, "headers": ep_headers, "body": body,
            "expect": expect, "http_version": ep_version,
        })

    if args.dry_run:
        print(f"{C.BOLD}[DRY RUN] Would create {len(results)} Repeater tabs:{C.RESET}")
        for r in results:
            print(f"  {r['name']:20s}  {r['method']:6s}  {r['path']}")
        if args.send:
            print(f"\n  Would also send each request through proxy with X-BB-Case set to endpoint name.")
        return

    rows = []
    for r in results:
        if args.send:
            res = send_through_proxy(
                r["method"], r["url"],
                headers=r["headers"], body=r["body"],
                case_id=r["name"], expect=r["expect"],
                insecure=args.insecure, http_version=r["http_version"]
            )
            status = res.get("status", "ERR")
        else:
            status = "-"

        raw = build_raw_request(r["method"], r["url"], r["headers"], r["body"],
                                http_version=r["http_version"])
        data = bridge_request("POST", "/repeater", {
            "request": base64.b64encode(raw.encode()).decode(),
            "tabName": r["name"],
            "url": r["url"],
        })

        if data.get("ok"):
            tab_status = "OK"
        else:
            reason = data.get("message", "unknown error")
            tab_status = f"FAIL: {truncate(reason, 50)}"

        rows.append({
            "name": r["name"],
            "method": r["method"],
            "path": truncate(r["path"], 40),
            "tab": tab_status,
            "status": status,
        })

    if args.json:
        print(json.dumps({"tabs": rows}, indent=2))
        return

    print(f"{C.BOLD}Repeater Load Summary{C.RESET} ({len(rows)} endpoints)\n")
    print(format_table(rows, ["name", "method", "path", "tab", "status"]))

def cmd_organizer(args):
    """Send a history item to Burp Organizer for review."""
    if args.dry_run:
        print(f"{C.BOLD}[DRY RUN] Would send history item #{args.index} to Organizer{C.RESET}")
        return

    data = bridge_request("POST", "/organizer", {"index": args.index})
    if args.json:
        print(json.dumps(data, indent=2))
        return

    if data.get("ok"):
        print(f"{C.GREEN}Sent to Organizer:{C.RESET} item #{args.index}")
    else:
        die(data.get("message", "Organizer failed"))

def cmd_collab_payload(args):
    """Generate a Collaborator payload."""
    data = bridge_request("GET", "/collaborator/payload")
    if args.json:
        print(json.dumps(data, indent=2))
        return

    print(f"{C.BOLD}Collaborator Payload{C.RESET}")
    print(f"  Payload: {data.get('payload')}")
    print(f"  Server:  {data.get('server')}")

def cmd_collab_check(args):
    """Poll for Collaborator interactions."""
    data = bridge_request("GET", "/collaborator/interactions")
    if args.json:
        print(json.dumps(data, indent=2))
        return

    interactions = data.get("interactions", [])
    print(f"{C.BOLD}Collaborator Interactions{C.RESET} ({data.get('count', 0)} total)\n")
    if not interactions:
        print("  (no interactions)")
        return
    for i in interactions:
        print(f"  [{i.get('type', '?')}] {i.get('id', '')} from {i.get('clientIp', '')} at {i.get('timestamp', '')}")

def cmd_issues(args):
    """List scanner/audit issues."""
    params = []
    if args.severity:
        params.append(f"severity={urllib.parse.quote(args.severity)}")
    query = "&".join(params) if params else ""
    path = f"/issues?{query}" if query else "/issues"

    data = bridge_request("GET", path)
    if args.json:
        print(json.dumps(data, indent=2))
        return

    issues = data.get("issues", [])
    print(f"{C.BOLD}Audit Issues{C.RESET} ({data.get('count', 0)} total)\n")
    for issue in issues:
        sev = issue.get("severity", "")
        sc = C.RED if sev.upper() == "HIGH" else C.YELLOW if sev.upper() == "MEDIUM" else C.DIM
        print(f"  {sc}[{sev}]{C.RESET} {issue.get('name', '')} — {truncate(issue.get('url', ''), 60)}")
        print(f"         Confidence: {issue.get('confidence', '')}")

def cmd_scan(args):
    """Start an audit scan on a URL."""
    if args.dry_run:
        print(f"{C.BOLD}[DRY RUN] Would start scan on:{C.RESET} {args.url}")
        return

    data = bridge_request("POST", "/scan", {"urls": [args.url]})
    if args.json:
        print(json.dumps(data, indent=2))
        return

    if data.get("ok"):
        print(f"{C.GREEN}Scan started:{C.RESET} ID {data.get('scanId')}")
        print(f"  URLs:   {data.get('urlCount')}")
        print(f"  Status: {data.get('status')}")
        print(f"\n  Check progress: burpkit.py scan-status {data.get('scanId')}")
    else:
        die(data.get("message", "Scan failed"))

def cmd_scan_status(args):
    """Check scan status."""
    data = bridge_request("GET", f"/scan/{args.id}")
    if args.json:
        print(json.dumps(data, indent=2))
        return

    print(f"{C.BOLD}Scan #{args.id}{C.RESET}")
    print(f"  Status:           {data.get('status')}")
    print(f"  Requests:         {data.get('requestCount')}")
    print(f"  Errors:           {data.get('errorCount')}")
    print(f"  Insertion points: {data.get('insertionPoints')}")
    print(f"  Issues found:     {data.get('issueCount')}")

    issues = data.get("issues", [])
    if issues:
        print(f"\n  {C.BOLD}Issues:{C.RESET}")
        for issue in issues:
            print(f"    [{issue.get('severity', '')}] {issue.get('name', '')} — {issue.get('url', '')}")

def cmd_launch(args):
    """Launch Burp Suite with BurpBridge config."""
    config_path = os.path.join(PROJECT_DIR, "user-config.json")
    jar_path = os.path.join(PROJECT_DIR, "extension", "BurpBridge.jar")
    burp_exe_wsl = "/mnt/c/Users/Narmi45/AppData/Local/Programs/BurpSuite/BurpSuite.exe"

    if not os.path.exists(jar_path):
        die(f"Extension JAR not found at {jar_path} — run build.sh first")

    cmd_parts = [burp_exe_wsl]
    if os.path.exists(config_path):
        win_config = subprocess.check_output(["wslpath", "-w", config_path]).decode().strip()
        cmd_parts.extend(["--config-file", win_config])

    if args.dry_run:
        print(f"{C.BOLD}[DRY RUN] Would launch:{C.RESET}")
        print(f"  Command: {' '.join(cmd_parts)}")
        return

    print(f"Launching Burp Suite...")
    print(f"  Config: {config_path if os.path.exists(config_path) else '(default)'}")
    print(f"  Extension JAR: {jar_path}")
    print(f"\n  After Burp starts, load the extension manually:")
    print(f"    Extensions > Installed > Add > Java > {jar_path}")

    try:
        subprocess.Popen(cmd_parts, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        print(f"\n{C.GREEN}Burp process started.{C.RESET}")
    except Exception as e:
        die(f"Failed to launch Burp: {e}")

def cmd_kill(args):
    """Kill running Burp Suite process."""
    if args.dry_run:
        print(f"{C.BOLD}[DRY RUN] Would kill Burp Suite process{C.RESET}")
        return

    try:
        result = subprocess.run(
            ["taskkill.exe", "/IM", "BurpSuite.exe", "/F"],
            capture_output=True, text=True
        )
        if result.returncode == 0:
            print(f"{C.GREEN}Burp Suite terminated.{C.RESET}")
        else:
            print(f"{C.YELLOW}Could not find BurpSuite.exe process — is Burp running?{C.RESET}")
    except Exception as e:
        die(f"Failed to kill Burp: {e}")

# ── Argument parser ────────────────────────────────────────────────────

def build_parser():
    parser = argparse.ArgumentParser(
        prog="burpkit.py",
        description="BurpBridge CLI — send test traffic through Burp's proxy, query history, stage Repeater tabs.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""\
            Examples:
              burpkit.py status
              burpkit.py send GET https://target.com/api/v1/users --case sqli-001
              burpkit.py batch tests.json --case sqli-error --concurrency 5
              burpkit.py repeater-load apidoc.json --send
              burpkit.py history --case sqli-001 --color GREEN

            Environment variables:
              BURPBRIDGE_HOST  BurpBridge API host (default: 127.0.0.1)
              BURPBRIDGE_PORT  BurpBridge API port (default: 8099)
              BURP_PROXY_HOST  Burp proxy host (default: 127.0.0.1)
              BURP_PROXY_PORT  Burp proxy port (default: 8080)
              BURP_CA_CERT     Path to Burp's exported CA certificate
              NO_COLOR         Disable ANSI color output
        """)
    )
    parser.add_argument("--json", action="store_true", help="Machine-readable JSON output")
    parser.add_argument("--verbose", "-v", action="store_true", help="Verbose output")
    parser.add_argument("--insecure", "-k", action="store_true", help="Disable TLS verification (explicit opt-in)")

    sub = parser.add_subparsers(dest="command", help="Available commands")

    # status
    p = sub.add_parser("status", help="Check BurpBridge extension status",
                       epilog="Example:\n  burpkit.py status\n  burpkit.py status --json",
                       formatter_class=argparse.RawDescriptionHelpFormatter)

    # history
    p = sub.add_parser("history", help="List proxy history items",
                       epilog="Example:\n  burpkit.py history --limit 20\n  burpkit.py history --case sqli-001 --color GREEN",
                       formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--limit", "-n", type=int, default=50)
    p.add_argument("--offset", type=int, default=0)
    p.add_argument("--case", help="Filter by test case ID")
    p.add_argument("--color", help="Filter by highlight color (GREEN, RED, ORANGE, MAGENTA)")

    # get
    p = sub.add_parser("get", help="Get full details for a history item",
                       epilog="Example:\n  burpkit.py get 42\n  burpkit.py get 42 --full",
                       formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("index", type=int, help="History item index")
    p.add_argument("--full", action="store_true", help="Show full request/response bodies")

    # search
    p = sub.add_parser("search", help="Search proxy history with filters",
                       epilog="Example:\n  burpkit.py search --domain api.target.com --status 500\n  burpkit.py search --bodygrep 'SQL syntax' --case sqli-001",
                       formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--url", help="URL contains")
    p.add_argument("--domain", help="Domain contains")
    p.add_argument("--method", help="HTTP method")
    p.add_argument("--status", help="Status code(s), comma-separated")
    p.add_argument("--ext", help="File extension")
    p.add_argument("--search", dest="search_term", help="Search in URL")
    p.add_argument("--bodygrep", help="Search in response body")
    p.add_argument("--exclude", help="Exclude URLs containing")
    p.add_argument("--minsize", type=int, help="Minimum response size")
    p.add_argument("--maxsize", type=int, help="Maximum response size")
    p.add_argument("--case", help="Filter by test case ID")
    p.add_argument("--color", help="Filter by highlight color")
    p.add_argument("--limit", "-n", type=int, default=100)
    p.add_argument("--offset", type=int, default=0)

    # domains
    p = sub.add_parser("domains", help="List domains in proxy history",
                       epilog="Example:\n  burpkit.py domains\n  burpkit.py domains --alpha",
                       formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--alpha", action="store_true", help="Sort alphabetically (default: by count)")

    # stats
    p = sub.add_parser("stats", help="Proxy history statistics",
                       epilog="Example:\n  burpkit.py stats",
                       formatter_class=argparse.RawDescriptionHelpFormatter)

    # send
    p = sub.add_parser("send", help="Send a request through Burp's proxy",
                       epilog="Example:\n  burpkit.py send GET https://api.target.com/v1/users --case sqli-001 --expect 200\n  burpkit.py send POST https://api.target.com/login --header 'Content-Type: application/json' --body '{\"user\":\"admin\"}'",
                       formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("method", help="HTTP method (GET, POST, PUT, DELETE, etc.)")
    p.add_argument("url", help="Target URL")
    p.add_argument("--header", "-H", action="append", help="Header in 'Name: Value' format (repeatable)")
    p.add_argument("--body", "-d", help="Request body")
    p.add_argument("--case", help="Test case ID (sets X-BB-Case header)")
    p.add_argument("--expect", help="Expected status codes, comma-separated (default: 200)")
    p.add_argument("--http10", action="store_true", help="Send as HTTP/1.0 (for targets that reset HTTP/1.1)")
    p.add_argument("--dry-run", action="store_true", help="Print what would be sent without sending")

    # batch
    p = sub.add_parser("batch", help="Run a batch of test requests",
                       epilog="Example:\n  burpkit.py batch sqli-tests.json --case sqli-error --concurrency 5\n  burpkit.py batch idor-tests.json --json",
                       formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("file", help="JSON batch file")
    p.add_argument("--case", help="Override case ID from file")
    p.add_argument("--concurrency", "-c", type=int, default=5, help="Max concurrent requests (default: 5, max: 20)")
    p.add_argument("--full", action="store_true", help="Show full response bodies")
    p.add_argument("--http10", action="store_true", help="Send all as HTTP/1.0 (overrides file; per-request 'http_version' still wins)")
    p.add_argument("--dry-run", action="store_true", help="Print plan without sending")

    # annotate
    p = sub.add_parser("annotate", help="Annotate a proxy history item",
                       epilog="Example:\n  burpkit.py annotate 42 --color RED --note 'Confirmed SQLi'\n  burpkit.py annotate 42 --color GREEN",
                       formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("index", type=int, help="History item index")
    p.add_argument("--color", help="Highlight color (GREEN, RED, ORANGE, MAGENTA, CYAN, BLUE, YELLOW, PINK, GRAY, NONE)")
    p.add_argument("--note", help="Notes text")
    p.add_argument("--dry-run", action="store_true", help="Print without applying")

    # repeater
    p = sub.add_parser("repeater", help="Stage a request in Burp Repeater",
                       epilog="Example:\n  burpkit.py repeater --method GET --url https://api.target.com/users --tab GetUsers\n  burpkit.py repeater --index 42 --tab ReviewThis\n  burpkit.py repeater --spec request.json --tab CustomReq --send",
                       formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--index", type=int, help="History item index")
    p.add_argument("--spec", help="JSON request spec file")
    p.add_argument("--method", "-m", help="HTTP method")
    p.add_argument("--url", "-u", help="Target URL")
    p.add_argument("--header", "-H", action="append", help="Header (repeatable)")
    p.add_argument("--body", "-d", help="Request body")
    p.add_argument("--tab", required=True, help="Repeater tab name")
    p.add_argument("--send", action="store_true", help="Also send through proxy (generates traffic)")
    p.add_argument("--http10", action="store_true", help="Stage/send as HTTP/1.0 (for targets that reset HTTP/1.1)")
    p.add_argument("--dry-run", action="store_true", help="Print without staging")

    # repeater-load
    p = sub.add_parser("repeater-load", help="Load API doc into Repeater tabs",
                       epilog="Example:\n  burpkit.py repeater-load apidoc.json\n  burpkit.py repeater-load apidoc.json --send\n  burpkit.py repeater-load --template apidoc.json",
                       formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("file", nargs="?", help="API doc JSON file")
    p.add_argument("--send", action="store_true", help="Also send each request through proxy")
    p.add_argument("--template", action="store_true", help="Generate a template apidoc.json")
    p.add_argument("--http10", action="store_true", help="Stage/send all as HTTP/1.0 (per-endpoint 'http_version' still wins)")
    p.add_argument("--dry-run", action="store_true", help="Print plan without staging")

    # organizer
    p = sub.add_parser("organizer", help="Send history item to Organizer",
                       epilog="Example:\n  burpkit.py organizer 42",
                       formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("index", type=int, help="History item index")
    p.add_argument("--dry-run", action="store_true", help="Print without sending")

    # collab-payload
    p = sub.add_parser("collab-payload", help="Generate a Collaborator payload",
                       epilog="Example:\n  burpkit.py collab-payload",
                       formatter_class=argparse.RawDescriptionHelpFormatter)

    # collab-check
    p = sub.add_parser("collab-check", help="Poll for Collaborator interactions",
                       epilog="Example:\n  burpkit.py collab-check",
                       formatter_class=argparse.RawDescriptionHelpFormatter)

    # issues
    p = sub.add_parser("issues", help="List audit/scanner issues",
                       epilog="Example:\n  burpkit.py issues\n  burpkit.py issues --severity high,medium",
                       formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--severity", help="Filter by severity (comma-separated: high,medium,low)")

    # scan
    p = sub.add_parser("scan", help="Start an audit scan",
                       epilog="Example:\n  burpkit.py scan https://api.target.com/",
                       formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("url", help="URL to scan")
    p.add_argument("--dry-run", action="store_true", help="Print without starting")

    # scan-status
    p = sub.add_parser("scan-status", help="Check scan progress",
                       epilog="Example:\n  burpkit.py scan-status 1",
                       formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("id", type=int, help="Scan ID")

    # launch
    p = sub.add_parser("launch", help="Launch Burp Suite",
                       epilog="Example:\n  burpkit.py launch",
                       formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--gui", action="store_true", help="Launch with GUI (default)")
    p.add_argument("--dry-run", action="store_true", help="Print launch command without executing")

    # kill
    p = sub.add_parser("kill", help="Kill Burp Suite process",
                       epilog="Example:\n  burpkit.py kill",
                       formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--dry-run", action="store_true", help="Print without killing")

    return parser

# ── Main ───────────────────────────────────────────────────────────────

def main():
    parser = build_parser()
    # Allow global flags (--json, --verbose, -v, --insecure, -k) after subcommand
    global_flags = {"--json", "--verbose", "-v", "--insecure", "-k"}
    argv = sys.argv[1:]
    pre, post = [], []
    found_cmd = False
    for a in argv:
        if not found_cmd and not a.startswith("-"):
            found_cmd = True
        if found_cmd and a in global_flags:
            pre.append(a)
        else:
            post.append(a)
    args = parser.parse_args(pre + post)

    if not args.command:
        parser.print_help()
        sys.exit(1)

    dispatch = {
        "status": cmd_status,
        "history": cmd_history,
        "get": cmd_get,
        "search": cmd_search,
        "domains": cmd_domains,
        "stats": cmd_stats,
        "send": cmd_send,
        "batch": cmd_batch,
        "annotate": cmd_annotate,
        "repeater": cmd_repeater,
        "repeater-load": cmd_repeater_load,
        "organizer": cmd_organizer,
        "collab-payload": cmd_collab_payload,
        "collab-check": cmd_collab_check,
        "issues": cmd_issues,
        "scan": cmd_scan,
        "scan-status": cmd_scan_status,
        "launch": cmd_launch,
        "kill": cmd_kill,
    }

    handler = dispatch.get(args.command)
    if handler:
        try:
            handler(args)
        except KeyboardInterrupt:
            print("\nInterrupted.", file=sys.stderr)
            sys.exit(130)
        except BrokenPipeError:
            sys.exit(0)
    else:
        parser.print_help()
        sys.exit(1)

if __name__ == "__main__":
    main()
