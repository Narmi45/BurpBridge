# BurpBridge v2

## What It Is

BurpBridge is a Burp Suite automation toolkit in two parts: a Montoya API extension that runs inside Burp, and a Python CLI (`burpkit.py`) that drives it from the terminal. The extension starts a lightweight HTTP server on `127.0.0.1:8099` and registers proxy handlers that intercept, tag, and color-code test traffic in real time. The Python CLI sends test requests, queries proxy history, stages Repeater tabs, manages annotations, and interfaces with Collaborator and Scanner — all through the extension's JSON API.

The Python layer sends test traffic **through Burp's proxy listener** at `127.0.0.1:8080`, not via the Montoya `api.http().sendRequest()` method. This is a deliberate architectural decision: `sendRequest()` bypasses the proxy listener entirely, so its traffic never appears in Proxy History — the exact view where highlighting and annotations are visible. Routing through the proxy listener means every test request lands in History naturally, and the extension's `ProxyResponseHandler` can color and annotate each row as the response arrives.

Claude Code sits on top as an optional third layer. It calls `burpkit.py` commands, never Burp directly. But `burpkit.py` is designed as a standalone human-operated tool first — every command works from a terminal without an agent involved.

---

## Install

### Build the Extension JAR

From WSL:

```bash
cd /mnt/c/Users/Narmi45/Documents/Workspace/Projects/BurpBridgeProject
bash build.sh
```

From Windows CMD:

```cmd
cd C:\Users\Narmi45\Documents\Workspace\Projects\BurpBridgeProject
build.bat
```

Both scripts use Burp's bundled JDK 26 `javac.exe` — no separate JDK or Gradle install required. The compiled JAR is written to `extension/BurpBridge.jar`.

### Load Into Burp

1. Open Burp Suite Professional.
2. Go to **Extensions > Installed > Add**.
3. Set **Extension type** to **Java**.
4. Set **Extension file** to:
   ```
   C:\Users\Narmi45\Documents\Workspace\Projects\BurpBridgeProject\extension\BurpBridge.jar
   ```
5. Click **Next**.

### Verify It Started

- Check the **Output** tab under the extension entry. You should see:
  ```
  BurpBridge v2.0.0 loaded — listening on 127.0.0.1:8099
  ```
- A new **BurpBridge** tab appears in the main Burp tab bar showing listener status, scope guard state, tagged request count, and the active color map.
- From a terminal:
  ```bash
  python3 burpkit.py status
  ```
  Should return `RUNNING` with the current history and site map counts.

---

## Burp CA Setup for Python

This is the most common setup failure. When `burpkit.py` sends HTTPS requests through Burp's proxy, Python needs to trust Burp's CA certificate or TLS verification will fail.

### Export the Certificate

1. In Burp, go to **Settings > Network > TLS**.
2. Under **Server TLS certificates**, click **Export CA certificate**.
3. Select **Certificate in DER format**.
4. Save as `burp-ca.der`.

### Convert to PEM

```bash
openssl x509 -inform DER -in burp-ca.der -out burp-ca.pem
```

### Point Python at It

```bash
export BURP_CA_CERT=/path/to/burp-ca.pem
```

Add this to your `.bashrc` or `.zshrc` to persist it across sessions.

### If You Are Working From WSL

If the cert file is on the Windows filesystem:

```bash
export BURP_CA_CERT="$(wslpath -u 'C:\path\to\burp-ca.pem')"
```

### Alternative: --insecure Flag

```bash
python3 burpkit.py send GET https://target.com/api --case test-001 --insecure
```

This disables TLS verification entirely. It works, but it means you are not verifying the proxy's certificate — use it for quick tests, not for real engagements where you want to be sure traffic is routed correctly.

---

## Quickstart

From zero to a colored row in Proxy History:

```bash
# 1. Build the extension
bash build.sh

# 2. Open Burp Suite, load the JAR (see Install above)

# 3. Verify the extension is running
python3 burpkit.py status

# 4. Send a test request through Burp's proxy
python3 burpkit.py send GET http://httpbin.org/get --case test-001

# 5. Check Burp's Proxy History — the row should be GREEN

# 6. Verify from the CLI
python3 burpkit.py history --case test-001

# 7. Send one that triggers a different color
python3 burpkit.py send GET http://httpbin.org/status/500 --case test-002

# 8. Check History — the 500 row should be MAGENTA
python3 burpkit.py history --case test-002
```

---

## Command Reference

### Global Flags

These apply to every command:

| Flag | Description |
|---|---|
| `--json` | Machine-readable JSON output (no color, no truncation). Works before or after the subcommand. |
| `--verbose`, `-v` | Print full request/response details |
| `--insecure`, `-k` | Disable TLS certificate verification |

### status

Check if the BurpBridge extension is running.

```bash
python3 burpkit.py status
python3 burpkit.py status --json
```

### history

List proxy history items.

```bash
python3 burpkit.py history
python3 burpkit.py history --limit 20
python3 burpkit.py history --case sqli-001 --color GREEN
python3 burpkit.py history --offset 50 --limit 25
```

| Flag | Description |
|---|---|
| `--limit`, `-n` | Max items to return (default: 50) |
| `--offset` | Start from this index (default: 0) |
| `--case` | Filter by test case ID |
| `--color` | Filter by highlight color |

### get

Get full request/response details for a single history item.

```bash
python3 burpkit.py get 42
python3 burpkit.py get 42 --full
python3 burpkit.py get 42 --json
```

| Flag | Description |
|---|---|
| `--full` | Show complete request/response bodies (default truncates) |

### search

Search proxy history with multiple filters.

```bash
python3 burpkit.py search --domain api.target.com --status 500
python3 burpkit.py search --bodygrep "SQL syntax" --case sqli-001
python3 burpkit.py search --method POST --minsize 1000
python3 burpkit.py search --url "/api/v1" --exclude "/health"
```

| Flag | Description |
|---|---|
| `--url` | URL contains this string |
| `--domain` | Domain/host contains this string |
| `--method` | HTTP method (GET, POST, etc.) |
| `--status` | Status code(s), comma-separated |
| `--ext` | File extension (js, json, html) |
| `--search` | Search term in URL |
| `--bodygrep` | Search in response body |
| `--exclude` | Exclude URLs containing this string |
| `--minsize` | Minimum response size in bytes (total, including headers) |
| `--maxsize` | Maximum response size in bytes (total, including headers) |
| `--case` | Filter by test case ID |
| `--color` | Filter by highlight color |
| `--limit`, `-n` | Max results (default: 100) |
| `--offset` | Starting offset (default: 0) |

### domains

List all domains seen in proxy history.

```bash
python3 burpkit.py domains
python3 burpkit.py domains --alpha
```

| Flag | Description |
|---|---|
| `--alpha` | Sort alphabetically instead of by request count |

### stats

Show aggregate statistics for proxy history.

```bash
python3 burpkit.py stats
python3 burpkit.py stats --json
```

### send

Send a single HTTP request through Burp's proxy.

```bash
python3 burpkit.py send GET https://api.target.com/v1/users --case sqli-001
python3 burpkit.py send GET https://api.target.com/v1/users?id=1%27 --case sqli-001 --expect 200
python3 burpkit.py send POST https://api.target.com/v1/login \
    --header "Content-Type: application/json" \
    --body '{"username":"admin","password":"test"}' \
    --case auth-001
python3 burpkit.py send GET https://api.target.com/v1/users --case test --dry-run
```

| Flag | Description |
|---|---|
| `--header`, `-H` | Request header in `Name: Value` format (repeatable) |
| `--body`, `-d` | Request body |
| `--case` | Test case ID — sets `X-BB-Case` header for color-coding |
| `--expect` | Expected status codes, comma-separated (default: 200) |
| `--dry-run` | Print what would be sent without actually sending |

### batch

Run a batch of test requests from a JSON file.

```bash
python3 burpkit.py batch sqli-tests.json
python3 burpkit.py batch sqli-tests.json --case sqli-error --concurrency 10
python3 burpkit.py batch sqli-tests.json --dry-run
python3 burpkit.py batch sqli-tests.json --json
```

| Flag | Description |
|---|---|
| `--case` | Override the case ID from the batch file |
| `--concurrency`, `-c` | Max concurrent requests (default: 5, hard cap: 20) |
| `--full` | Show full response bodies in output |
| `--dry-run` | Print the request plan without sending |

See the **Batch File Format** section in the apidoc reference below for the JSON schema.

### annotate

Re-color or re-note an existing proxy history item.

```bash
python3 burpkit.py annotate 42 --color RED --note "Confirmed SQLi"
python3 burpkit.py annotate 42 --color GREEN
python3 burpkit.py annotate 42 --note "False positive" --dry-run
```

| Flag | Description |
|---|---|
| `--color` | Highlight color: GREEN, RED, ORANGE, MAGENTA, CYAN, BLUE, YELLOW, PINK, GRAY, NONE |
| `--note` | Notes text |
| `--dry-run` | Print without applying |

### repeater

Stage a request in Burp Repeater with a named tab.

```bash
# From inline method/URL
python3 burpkit.py repeater --method GET --url https://api.target.com/v1/users --tab GetUsers

# From a history item
python3 burpkit.py repeater --index 42 --tab ReviewThis

# From a JSON spec file
python3 burpkit.py repeater --spec request.json --tab CustomReq

# Stage AND send through proxy
python3 burpkit.py repeater --method GET --url https://api.target.com/v1/users --tab GetUsers --send

# Dry run
python3 burpkit.py repeater --method GET --url https://api.target.com/v1/users --tab GetUsers --dry-run
```

| Flag | Description |
|---|---|
| `--index` | History item index to stage |
| `--spec` | JSON file with request definition |
| `--method`, `-m` | HTTP method |
| `--url`, `-u` | Target URL |
| `--header`, `-H` | Request header (repeatable) |
| `--body`, `-d` | Request body |
| `--tab` | Repeater tab name (required) |
| `--send` | Also fire the request through the proxy before staging |
| `--dry-run` | Print without staging |

Without `--send`, no traffic is generated — the tab is staged with the request ready to fire manually.

### repeater-load

Load an API documentation file into Repeater as named tabs.

```bash
# Stage tabs only — no traffic
python3 burpkit.py repeater-load apidoc.json

# Stage tabs AND send each request through proxy
python3 burpkit.py repeater-load apidoc.json --send

# Generate a template file
python3 burpkit.py repeater-load --template apidoc.json

# Preview what would be created
python3 burpkit.py repeater-load apidoc.json --dry-run
```

| Flag | Description |
|---|---|
| `--send` | Fire each request through the proxy (with X-BB-Case set to endpoint name) |
| `--template` | Write a blank apidoc.json skeleton instead of loading |
| `--dry-run` | Print the tab plan without creating anything |

### organizer

Send a proxy history item to Burp's Organizer for manual review.

```bash
python3 burpkit.py organizer 42
python3 burpkit.py organizer 42 --dry-run
```

| Flag | Description |
|---|---|
| `--dry-run` | Print without sending |

### collab-payload

Generate a Burp Collaborator payload.

```bash
python3 burpkit.py collab-payload
python3 burpkit.py collab-payload --json
```

### collab-check

Poll the Collaborator server for interactions.

```bash
python3 burpkit.py collab-check
python3 burpkit.py collab-check --json
```

### issues

List audit/scanner issues found by Burp.

```bash
python3 burpkit.py issues
python3 burpkit.py issues --severity high,medium
python3 burpkit.py issues --json
```

| Flag | Description |
|---|---|
| `--severity` | Filter by severity, comma-separated (high, medium, low) |

### scan

Start an audit scan on a URL.

```bash
python3 burpkit.py scan https://api.target.com/
python3 burpkit.py scan https://api.target.com/ --dry-run
```

| Flag | Description |
|---|---|
| `--dry-run` | Print without starting the scan |

### scan-status

Check the progress of a running scan.

```bash
python3 burpkit.py scan-status 1
python3 burpkit.py scan-status 1 --json
```

### launch

Start Burp Suite from WSL.

```bash
python3 burpkit.py launch
python3 burpkit.py launch --dry-run
```

| Flag | Description |
|---|---|
| `--gui` | Launch with GUI (this is the default) |
| `--dry-run` | Print the launch command without executing |

After Burp starts, load the extension JAR manually (see Install).

### kill

Terminate the Burp Suite process.

```bash
python3 burpkit.py kill
python3 burpkit.py kill --dry-run
```

| Flag | Description |
|---|---|
| `--dry-run` | Print without killing |

---

## The apidoc Format

The `repeater-load` command takes a JSON file describing an API's endpoints and creates one named Repeater tab per endpoint.

### Schema

```json
{
  "base_url": "https://api.target.com",
  "default_headers": {
    "Authorization": "Bearer <token>",
    "Content-Type": "application/json"
  },
  "endpoints": [
    {
      "name": "EndpointName",
      "method": "GET",
      "path": "/api/v1/resource",
      "headers": {},
      "body": null,
      "expect": [200]
    }
  ]
}
```

| Field | Required | Description |
|---|---|---|
| `base_url` | Yes | Base URL prepended to each endpoint's path |
| `default_headers` | No | Headers merged into every request; per-endpoint headers override on key collision |
| `endpoints` | Yes | Array of endpoint definitions |
| `endpoints[].name` | Yes | Repeater tab name — keep under 20 characters |
| `endpoints[].method` | Yes | HTTP method |
| `endpoints[].path` | Yes | URL path (appended to base_url) |
| `endpoints[].headers` | No | Per-endpoint headers (override default_headers on collision) |
| `endpoints[].body` | No | Request body string |
| `endpoints[].expect` | No | Expected status codes for color-coding (default: [200]) |

### Example

```json
{
  "base_url": "https://api.target.com",
  "default_headers": {
    "Authorization": "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.abc123",
    "Content-Type": "application/json"
  },
  "endpoints": [
    {
      "name": "GetBuild",
      "method": "GET",
      "path": "/get-build?buildId=1001"
    },
    {
      "name": "CreateBuild",
      "method": "POST",
      "path": "/create-build",
      "body": "{\"name\":\"test\",\"branch\":\"main\"}",
      "expect": [201]
    },
    {
      "name": "DeleteBuild",
      "method": "DELETE",
      "path": "/builds/1001",
      "headers": {"X-Confirm": "true"}
    }
  ]
}
```

Result: three Repeater tabs named `GetBuild`, `CreateBuild`, `DeleteBuild`.

### Walkthrough: API Docs to Repeater Tabs

Say you have API documentation listing these endpoints:

- `GET /get-build?buildId={id}` — retrieve a build
- `POST /create-build` — create a new build, body: `{"name": "...", "branch": "..."}`
- `DELETE /builds/{id}` — delete a build, requires `X-Confirm: true` header

Steps:

1. Generate a template:
   ```bash
   python3 burpkit.py repeater-load --template apidoc.json
   ```

2. Edit `apidoc.json` — set `base_url` to the target, fill in auth tokens in `default_headers`, and define each endpoint as shown in the example above.

3. Preview what will be created:
   ```bash
   python3 burpkit.py repeater-load apidoc.json --dry-run
   ```

4. Stage the tabs (no traffic):
   ```bash
   python3 burpkit.py repeater-load apidoc.json
   ```

5. Open Burp's Repeater tab — you should see tabs named `GetBuild`, `CreateBuild`, `DeleteBuild`, each with the request ready to fire.

6. To also send each request through the proxy (for History color-coding):
   ```bash
   python3 burpkit.py repeater-load apidoc.json --send
   ```

### Duplicate and Long Names

- If two endpoints share a name, the second gets `-2` appended, the third `-3`, etc. A warning is printed to stderr.
- Names longer than 20 characters trigger a warning — Burp truncates long tab names in the UI.

### Batch File Format

The `batch` command uses a different JSON format:

```json
{
  "case_id": "sqli-error-based-001",
  "description": "Error-based SQLi across id parameters",
  "expect": [200],
  "requests": [
    {
      "method": "GET",
      "url": "https://api.target.com/v1/users?id=1'",
      "headers": {"Authorization": "Bearer ..."},
      "body": null,
      "label": "single-quote"
    }
  ]
}
```

| Field | Required | Description |
|---|---|---|
| `case_id` | No | Default case ID for all requests (overridable with `--case`) |
| `description` | No | Human-readable description |
| `expect` | No | Default expected status codes (default: [200]) |
| `requests` | Yes | Array of request objects |
| `requests[].method` | Yes | HTTP method |
| `requests[].url` | Yes | Full target URL |
| `requests[].headers` | No | Request headers |
| `requests[].body` | No | Request body |
| `requests[].label` | No | Short label for this request (appended to case ID) |
| `requests[].expect` | No | Per-request expected status override |

---

## Highlight Colors

The extension color-codes proxy history rows based on response status:

| Condition | Color | Meaning |
|---|---|---|
| Status matches expected (default: 200) | GREEN | Response matched expectations |
| 401 or 403 | RED | Authentication/authorization failure |
| 5xx (500-599) | MAGENTA | Server error — often the signal in injection testing |
| Anything else | ORANGE | Unexpected status (redirects, 404s, etc.) |

The `X-BB-Expect` header overrides the default expected status. For example, `--expect 201` means a 201 response will be GREEN instead of ORANGE.

5xx responses get their own color deliberately. During injection testing, a 500 is frequently the actual signal — SQL errors, template injection failures, deserialization issues. Burying them in the same orange bucket as 302 redirects makes them easy to miss.

### Changing the Color Map

Edit the constants at the top of `extension/src/burpbridge/BurpBridgeExtension.java`:

```java
private static final HighlightColor COLOR_EXPECTED = HighlightColor.GREEN;
private static final HighlightColor COLOR_AUTH_FAIL = HighlightColor.RED;
private static final HighlightColor COLOR_SERVER_ERROR = HighlightColor.MAGENTA;
private static final HighlightColor COLOR_UNEXPECTED = HighlightColor.ORANGE;
```

Available colors: NONE, RED, ORANGE, YELLOW, GREEN, CYAN, BLUE, PINK, MAGENTA, GRAY.

After changing, rebuild (`bash build.sh`) and reload the extension in Burp.

---

## Header Reference

### X-BB-Case

- **Purpose:** Identifies the test case a request belongs to.
- **Set by:** `burpkit.py` — injected automatically when `--case` is provided.
- **Stripped by:** The BurpBridge extension's `ProxyRequestHandler`, before the request reaches the target server.
- **Used for:** Color-coding the response row in Proxy History, and filtering history by case ID.
- **Example value:** `sqli-error-based-001`, `auth-bypass-002`, `idor-user-enum`

### X-BB-Expect

- **Purpose:** Tells the extension which HTTP status codes to treat as "expected" (colored GREEN).
- **Set by:** `burpkit.py` — injected when `--expect` is provided.
- **Stripped by:** The extension, same as X-BB-Case.
- **Format:** Comma-separated integers: `200`, `200,201`, `201,204`.
- **Default:** If absent, the extension defaults to expecting `200`.

### Confirming Headers Are Stripped

After sending a tagged request, open it in Burp's Proxy History and inspect the request. The `X-BB-Case` and `X-BB-Expect` headers should **not** appear in the request that was sent to the target. If they do, the extension's request handler is not running — verify the extension is loaded and check the Output tab for errors.

---

## Troubleshooting

### Extension won't load

**Symptom:** Error in Burp's Output or Alerts tab when adding the extension.

**Cause:** Usually a class file version mismatch. The extension is compiled with `--release 21` but requires the Montoya API JAR to be present at compile time.

**Fix:** Rebuild with `bash build.sh` and check for compilation errors. Ensure `extension/lib/montoya-api-2026.7.jar` exists. Check the Burp Output tab for the specific Java error.

### Port 8099 already bound

**Symptom:** Extension loads but the Output tab shows "Failed to start HTTP server on 127.0.0.1:8099".

**Cause:** A previous instance of the extension didn't unload cleanly, or another process is using the port.

**Fix:** Unload the extension (Extensions > Installed > uncheck it), wait a moment, then re-enable it. If that fails, restart Burp. On Windows, check with `netstat -an | findstr 8099`.

### TLS errors when sending through proxy

**Symptom:** `ssl.SSLCertVerificationError` or similar when running `send` or `batch` against HTTPS targets.

**Cause:** Python doesn't trust Burp's CA certificate.

**Fix:** Export and configure the certificate (see Burp CA Setup above), or pass `--insecure` / `-k` as an explicit override.

### Rows not coloring in Proxy History

**Symptom:** Requests sent via `burpkit.py send --case ...` appear in History but with no highlight color.

**Cause:** The `X-BB-Case` header was not included in the request, or the extension's proxy handler is not registered.

**Fix:**
1. Verify the extension is loaded and the BurpBridge tab shows "RUNNING".
2. Check that you passed `--case` to the send/batch command.
3. Inspect the request in History — if `X-BB-Case` is present (not stripped), the request handler is not running.
4. Unload and reload the extension.

### Repeater tab names truncated

**Symptom:** Tab names in Repeater are cut off and unreadable.

**Cause:** Burp truncates tab names that exceed roughly 20 characters in the UI.

**Fix:** Use shorter names in your apidoc file. `burpkit.py repeater-load` warns when a name exceeds 20 characters.

### Scope guard rejecting requests

**Symptom:** `POST /repeater`, `POST /send`, or `POST /scan` returns HTTP 403 with "out of scope".

**Cause:** The target URL is not in Burp's target scope, and the scope guard is enabled (default).

**Fix:** Add the target domain to Burp's target scope (Target > Scope settings). The scope guard exists to prevent automated test loops from wandering off-target.

### WSL can't reach 127.0.0.1

**Symptom:** `burpkit.py status` fails with "Cannot reach BurpBridge" even though the extension is loaded in Burp.

**Cause:** In some WSL configurations, `127.0.0.1` inside WSL does not map to the Windows host's loopback.

**Fix:** Set the environment variables to point at the Windows host IP:

```bash
# Find the Windows host IP
cat /etc/resolv.conf | grep nameserver | awk '{print $2}'

# Or use the WSL gateway
ip route show default | awk '{print $3}'

# Set the variables
export BURPBRIDGE_HOST=<windows-ip>
export BURP_PROXY_HOST=<windows-ip>
```

### burpkit.py status shows RUNNING but send fails

**Symptom:** Extension is healthy but `send` commands time out or get connection refused.

**Cause:** The proxy listener on port 8080 is not running, or is bound to a different interface.

**Fix:** In Burp, go to **Settings > Network > Connections > Proxy listeners** and verify there is a listener on `127.0.0.1:8080` that is running. If the port is different, set `BURP_PROXY_PORT` accordingly.
