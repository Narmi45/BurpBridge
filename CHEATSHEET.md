# BurpBridge Cheatsheet

## Setup

```bash
python3 burpkit.py status
python3 burpkit.py launch
```

## Send Traffic

```bash
# Single request with case ID
python3 burpkit.py send GET https://api.target.com/v1/users?id=1 --case sqli-001

# With expected status and headers
python3 burpkit.py send POST https://api.target.com/v1/login \
  --header "Content-Type: application/json" \
  --body '{"user":"admin","pass":"test"}' \
  --case auth-bypass-001 --expect 200,302

# Batch file
python3 burpkit.py batch sqli-tests.json --case sqli-error --concurrency 10

# Batch with case override
python3 burpkit.py batch idor-tests.json --case idor-uid --json
```

## Review History

```bash
# Recent history
python3 burpkit.py history --limit 30

# Filter by case or color
python3 burpkit.py history --case sqli-001 --color GREEN
python3 burpkit.py history --case sqli-001 --color MAGENTA

# Full item detail
python3 burpkit.py get 42
python3 burpkit.py get 42 --full

# Search with filters
python3 burpkit.py search --domain api.target.com --status 500
python3 burpkit.py search --bodygrep "SQL syntax" --case sqli-001
python3 burpkit.py search --method POST --minsize 5000

# Stats overview
python3 burpkit.py stats
```

## Annotate and Triage

```bash
# Recolor a history item
python3 burpkit.py annotate 42 --color RED --note "Confirmed SQLi"
python3 burpkit.py annotate 42 --color GREEN --note "False positive"

# Stage in Repeater (no traffic generated)
python3 burpkit.py repeater --method GET --url https://api.target.com/v1/users --tab GetUsers
python3 burpkit.py repeater --index 42 --tab ReviewThis

# Stage and send
python3 burpkit.py repeater --method GET --url https://api.target.com/v1/users --tab GetUsers --send

# Bulk load API into Repeater
python3 burpkit.py repeater-load apidoc.json
python3 burpkit.py repeater-load apidoc.json --send

# Generate apidoc template
python3 burpkit.py repeater-load --template apidoc.json

# Send to Organizer for manual review
python3 burpkit.py organizer 42
```

## Collaborator

```bash
python3 burpkit.py collab-payload
python3 burpkit.py collab-check
```

## Scanner

```bash
python3 burpkit.py scan https://api.target.com/
python3 burpkit.py scan-status 1
python3 burpkit.py issues
python3 burpkit.py issues --severity high,medium
```

## Utilities

```bash
python3 burpkit.py domains
python3 burpkit.py domains --alpha
python3 burpkit.py kill
```

## Output Modes

```bash
# Machine-readable JSON (for Claude or scripting)
python3 burpkit.py history --case sqli-001 --json
python3 burpkit.py stats --json

# Dry run (print plan, send nothing)
python3 burpkit.py send GET https://target.com/test --case test --dry-run
python3 burpkit.py batch tests.json --dry-run
python3 burpkit.py repeater-load apidoc.json --send --dry-run
```
