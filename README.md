# thresh

Log analyzer for nginx access logs. I built thresh because I got tired of having to use a combination of grep, uniq and awk to parse my logs for any malicious patterns.

This is for anyone who runs nginx and wants a quick view on what hit them. It is one binary with no config file, and it makes no network calls.

## Install

Linux and macOS:

```bash
# install or update to the latest release
curl -fsSL https://raw.githubusercontent.com/ConquerorBob/nginx-thresh/main/install.sh | sudo sh -s --
```

Flags go after `sh -s --`. e.g ... | sudo sh -s -- --force`.

## Build from source

Rust 1.80 or newer is the only build requirement.

```bash
cargo build --release
./target/release/thresh
```

## Usage

With no path argument, thresh prints its banner and asks for a log path. It accepts quotes around the path and expands a leading `~/`. If you already know the path, pass it directly:

```bash
thresh /var/log/nginx/access.log
```

Here is a real run against the demo log.

```bash
thresh demo/access-demo.log --no-color --top 3
```

```
  ────────────────────────────────────────────────────────────────────────────────────────────
  EXECUTIVE SUMMARY
  ────────────────────────────────────────────────────────────────────────────────────────────

  Log file     demo/access-demo.log  ·  112.37 MiB
  Lines        600,219 scanned  ·  3 malformed
  Execution    569.91 ms  ·  8 workers
  Throughput   1.05M/s
  Threats      381 suspicious events  ·  9 unique offending IPs
  Severity     CRITICAL 304 (>=8) · HIGH 45 (6-7.99) · MEDIUM 32 (<6)

  CATEGORY BREAKDOWN

  Reconnaissance            218  ████████████████████████████████████████
  Sensitive File Access      54  ██████████
  Path Traversal             28  █████
  SQL Injection              17  ███
  Webshell                   14  ███
  Local File Inclusion       14  ███
  XSS                        13  ██
  SSRF                       10  ██
  Log4Shell                   8  █
  Command Injection           4  █
  Brute Force                 1  █

  TOP THREATS

  RANK SCORE  TIMESTAMP            SOURCE IP        CATEGORY              STATUS
  #1   28.13  2026-11-12 02:25:00  45.13.2.9        SQL Injection            200
    ↳ POST /product?id=1%20UNION%20SELECT%20username,password%20FROM%20users
      UNION SELECT injection (SQLI-001) · pattern union_select in '/product?id=1 union select use…

  #2   26.44  2026-11-12 02:25:07  45.13.2.9        SQL Injection            200
    ↳ GET /product?id=1%27%20OR%20%271%27=%271
      Quoted OR tautology (SQLI-004) · pattern quoted_or_tautology in '/product?id=1' or '1'='… ·…

  #3   22.50  2026-11-12 02:30:00  91.240.118.22    Command Injection        500
    ↳ GET /api/ping?host=127.0.0.1%3Bcat%20/etc/passwd
      Shell metacharacter followed by a command (CMDI-001) · pattern shell_metachar_command in '/…

  ────────────────────────────────────────────────────────────────────────────────────────────
  ◆ thresh v0.1.3 · analysis complete
  Rerun with --top N to inspect more.
```

`Lines 600,219 scanned · 3 malformed` means the reader got through the whole 112.37 MiB file and only three lines did not match a supported layout.

`Execution` and `Throughput` are a single run on my machine; changing the worker count changes the speed, not the output.

`381 suspicious events · 9 unique offending IPs` counts rule hits, not requests. One URL can trip three rules, and each stateful detector adds one event per offending IP when it fires. Nine source IPs produced all 381. The `TOP THREATS` list collapses multiple hits from the same log line into one row so you see distinct requests instead of the same payload three times.

`CRITICAL 304 (>=8) · HIGH 45 (6-7.99) · MEDIUM 32 (<6)` is the final score split; "How scoring works" below walks through how a row gets to 28.13.

If nothing fires, the top list is replaced by a single all-clear panel; the summary still prints the line count and timing.

Do not read the score as a probability. A 26 means the request is several times more interesting than the 8.0 rows below it, not that there is a 26 percent chance of compromise.

## Demo log

Generate the demo file to try thresh without pointing it at production logs:

```bash
python3 scripts/gen_demo_log.py
```

It writes `demo/access-demo.log`: 600,219 lines, 112.4 MiB, mostly benign shopping traffic plus scripted attacks from nine hostile IPs and three malformed lines. The seed is fixed, so you get the same file every time.

## What it catches

There are 139 rules across 11 families, plus three stateful detectors.

| Family | Rules | Looks for | Severity |
| --- | ---: | --- | --- |
| Command injection | 15 | `;cat /etc/passwd`, `$(id)`, shell binaries, `certutil`, PHP exec functions | 9-10 |
| Log4Shell | 11 | `${jndi:ldap://...}` in the target, User-Agent or Referer, nested lookups, encoded forms | 9-10 |
| Webshell | 10 | `c99.php`, `r57.php`, `eval(base64_decode(...))`, `?cmd=whoami`, upload params | 9 |
| Local file inclusion | 11 | `php://filter`, `data://`, `?file=../../etc/passwd`, `/proc/self`, remote includes | 8-9 |
| SQL injection | 20 | `UNION SELECT`, `OR 1=1`, `SLEEP(5)`, `INTO OUTFILE`, `1'`, `1--`, comment-split keywords | 3-9 |
| Path traversal | 12 | `../`, `..\`, `..;/`, `%2e%2e%2f`, overlong UTF-8, encoded paths into `/etc` or `/proc`, traversal in headers | 5-9 |
| SSRF | 9 | `169.254.169.254`, loopback and private hosts, `file://`, internal ports, fetch params | 2-9 |
| XSS | 13 | `<script>`, `onerror=`, pointer and touch handlers, `javascript:`, SVG onload | 4-6 |
| Sensitive file access | 16 | `.env`, `.git/config`, `.ssh/id_rsa`, SQL dumps, framework configs, backups | 2-6 |
| Reconnaissance | 14 | `/server-status`, `/actuator/env`, `/graphql`, scanner user agents, odd HTTP methods | 2-4 |
| Malformed request | 8 | Null bytes, CRLF injection, bad protocol or method tokens, targets over 4 KB | 3-6 |

The low end of the SQLi, traversal, SSRF and XSS ranges is a handful of low-confidence rules for bare probes and header values. The high end is the patterns that are hard to explain as normal browsing.

Three stateful detectors run after the per-line pass. BF-001 flags one IP with `--threshold` failed logins on login-shaped paths in a window, at severity 6 plus peak divided by threshold, capped at 9. AUTH-001 flags a burst of 401s on non-login paths as a likely broken client, at severity 4. SCAN-001 flags one IP hitting `max(--threshold, 25)` distinct 404/403 paths, ignoring static-asset extensions, at severity 5. The dashboard prints the rule ID and rule name on each detail line; [docs/detections.md](docs/detections.md) has the keyword lists and examples per family.

## How scoring works

```
base  = min(rule severity x status modifier, 12.5)
final = round2(base x contextual multiplier)
```

| Status | Modifier | Why |
| --- | ---: | --- |
| 2xx | 1.25 | The request reached the app and may have worked |
| 3xx | 1.10 | It got past routing, then redirected |
| 4xx | 1.00 | Neutral; the app rejected it |
| 5xx | 0.90 | It probably broke before doing damage |
| anything else | 1.00 | No signal |

Rule severity is 1 to 10 and lives in the rule definition. The base cap at 12.5 stops one severity-10 hit on a 200 from running away with the ranking.

Context is per source IP and per time window. For each event, thresh looks forward `--window` seconds (300 by default) and counts distinct rule IDs from the same IP in that range. Two distinct rules give 1.15, three give 1.30, and each extra adds 0.15, up to a cap of 2.5. Repeats of the same rule do not stack. Ten identical SQLi attempts from one IP still get 1.0; ten different attack types get 2.35.

The window looks forward from each event, not backward. Early events in a burst see the rest of the burst and get the full multiplier. The last event in the burst sees only itself. That is why the top two SQLi rows in the demo carry 2.50 and 2.35 multipliers. It also means the first hit from a noisy IP tends to rank highest, which is the row I want to read first.

The worked example from the demo output: rank #1 is SQLI-001, severity 9, status 200. `9 x 1.25 = 11.25`. The IP had at least 11 distinct rules within 300 seconds, so `1 + 0.15 x 10 = 2.50`, and 2.50 is the cap. `11.25 x 2.50 = 28.125`, rounded to 28.13. Rank #2 is `11.25 x 2.35 = 26.4375`, rounded to 26.44.

Sorting is by final score, then rule severity, then timestamp, line number, source IP and rule ID. The same input produces the same order every run.

## Flags

| Flag | Default | What it does |
| --- | --- | --- |
| `LOG_PATH` | prompt | Access log to scan. Optional; when omitted thresh asks |
| `--threads N` | auto, 1-16 | Parser workers. Accepts 1-64 |
| `--top N` | 10 | Ranked rows on the dashboard. Accepts 1-100 |
| `--window SECS` | 300 | Correlation and stateful window. Accepts 1-86400 |
| `--threshold N` | 20 | Failed logins per window for BF-001 and AUTH-001. SCAN-001 uses `max(N, 25)`. Accepts 1-1,000,000 |
| `--chunk-mb N` | 16 | Read chunk size in MiB. Accepts 1-1024; the effective minimum is 1 MiB |
| `--max-events N` | 250000 | Hard cap on stored threat events. Accepts 1-5,000,000 |
| `--no-color` | off | Disable ANSI colors. Colors also drop out when output is not a TTY |
| `--ascii` | off | ASCII glyphs instead of box drawing. For legacy consoles |
| `-h`, `--help` | | Print usage |
| `-V`, `--version` | | Print version |

The progress bar goes to stderr and hides itself when that stream is not a TTY. Redirected output is just the dashboard.

## How it works

thresh streams the file in chunks instead of loading it, so memory stays flat no matter how big the log is — the 112 MiB demo peaks around 26 MiB of RSS. The parser accepts the stock `combined` and `common` layouts with an optional vhost prefix, IPv6 sources, escaped quotes, `-` placeholders and trailing fields such as request time or upstream. JSON lines go through a small fallback.

## Limits

- It is a heuristic scanner. The rules match shapes and keywords, not intent. A crafted payload can get past them, and normal traffic can trip them. Run it on your own logs before trusting the output.
- It reads access logs only. No request bodies, no response bodies, no error log. SQLi or command injection that only appears in a POST body is invisible unless the same payload also shows up in the URL.
- It does not tail. It scans a file from beginning to end and exits. Point it at a rotated file, or run it from cron, but do not expect it to follow a live log.
- There are caps. 250,000 events by default, plus fixed retention budgets of 400,000 auth-failure records (401/403) and 100,000 404 probe records. When any of them binds, the dashboard prints a warning above the category breakdown. `--max-events` is a hard cap, and the code reserves room for stateful summary events before per-line hits, so a very low value can leave you with only the brute-force, auth-burst and scan rows.
- Correlation needs timestamps. A line with an unparseable timestamp still gets checked, but it cannot join a window and will not receive a multiplier.
- Lines over 1 MiB count as malformed instead of being buffered.
- Exit status is about the scan, not the findings. A completed scan returns 0 even when the dashboard is full of CRITICAL rows; non-zero means it could not scan: bad arguments, a missing or unreadable file, or a parser failure. A cron job has to parse the output or check the event count if it wants to alert.
- It is not a WAF or an IDS replacement: it reads history rather than blocking or rate-limiting traffic, and it knows nothing about IP reputation.

## License

MIT. Copyright (c) 2026 ConquerorBob. See [LICENSE](LICENSE).
