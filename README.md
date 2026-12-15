<div align="center">

<img src="Pictures/hylianscanbannerofficial.png" alt="Hylianscan Banner" width="500">

<br>

![Python](https://img.shields.io/badge/Built%20with-Python-3776AB?style=for-the-badge\&logo=python\&logoColor=white)
![Kali Linux](https://img.shields.io/badge/Kali%20Linux-Recommended-557C94?style=for-the-badge\&logo=kalilinux\&logoColor=white)
![Source Run](https://img.shields.io/badge/Run%20Mode-Source--Run-2ea44f?style=for-the-badge)
![Authorized Targets](https://img.shields.io/badge/Scope-Authorized%20Targets%20Only-red?style=for-the-badge)

</div>

---

# 🛡️ Hylianscan

**Hylianscan** is a fantasy-inspired Python reconnaissance tool built for authorized TCP scanning, protocol-aware probing, passive subdomain discovery, HTTPx web fingerprinting, and clean evidence reporting.

It is designed for Kali Linux workflows, security labs, portfolio projects, and practical recon automation.

Hylianscan does not try to be a giant framework.
It focuses on a clean recon loop:

```text
target -> scan or discover -> understand services -> save evidence
```

---

## 👀 What Makes Hylianscan Different?

Most beginner scanners stop at:

```text
80/tcp open
443/tcp open
```

Hylianscan tries to go further.

It can probe services, extract useful protocol metadata, organize results, and export TXT/JSON reports that are easier to review later.

| Area                         | What Hylianscan does                                                   |
| ---------------------------- | ---------------------------------------------------------------------- |
| **Protocol-aware TCP recon** | Detects useful service hints instead of only showing open ports.       |
| **Passive discovery**        | Runs Subfinder/Amass, optionally validates candidates with DNSx, then deduplicates results. |
| **Clean reporting**          | Saves target-specific TXT/JSON evidence into organized output folders. |
| **Terminal-first workflow**  | Built to feel good inside Kali/Linux terminals without heavy setup.    |
| **Source-run simplicity**    | Runs directly with Python from the repository.                         |

---

## 🧠 Engineering Focus

Hylianscan was built as a practical security-tooling project focused on:

* Python CLI architecture.
* TCP networking fundamentals.
* Protocol-aware service probing.
* Passive provider orchestration.
* TXT/JSON evidence generation.
* Modular standard-library code.
* Testable scanner, parser, output, and reporting components.

The goal is not only to scan targets, but to show how a recon tool can be structured, tested, and presented like a real project.

---

## 🎞️ Showcase

### 🧪 Protocol-Aware Probing

Hylianscan scans selected TCP ports and then probes open services for useful evidence such as SSH banners, HTTP status codes, headers, content types, TLS details, and web hints.

<img src="Pictures/protocol-aware-probing.gif" alt="Hylianscan Protocol-Aware Probing Demo" width="780">

```bash
python3 hylianscan.py -u scanme.nmap.org -p 20-25,53,80,110,143,443,587,993,995,8080,8443,9000,9090 --max-rate 3
```

---

### 🗺️ Passive Discovery

Passive Discovery can run **Subfinder**, **Amass**, or both providers in the same workflow. Add **DNSx** to keep only candidates with A and/or AAAA address records.

Hylianscan keeps provider activity visible, counts raw discoveries, removes duplicates, and writes the final subdomain map to disk.

<img src="Pictures/passive-discovery.gif" alt="Hylianscan Passive Discovery Demo" width="780">

```bash
python3 hylianscan.py example.com --subfinder --amass -o --json-output
```

```bash
# Discover candidates, confirm A and AAAA records with DNSx, and export the results
python3 hylianscan.py example.com --subfinder --amass --dnsx -o --json-output
```

```text
========================================================================
[+] SHEIKAH MAP UPDATED
[+] Target Realm       : example.com
[+] Raw Candidates     : 20
[+] Unique Candidates  : 18
[+] DNSx Confirmed     : 16
[+] Slate Database     : output/example.com/<timestamp>/subdomains.txt
========================================================================
```

---

### 📁 Clean Reporting

Hylianscan can save terminal findings into clean TXT and JSON reports.

Passive discovery always saves a TXT report in `output/<target>/<timestamp>/subdomains.txt`, including with `--verbose` or `--quiet`. In any mode, bare `-o` uses the default TXT location; `-o reports/scan.txt` writes the TXT to that exact path, creating parent directories as needed. For passive discovery with DNSx, the candidate TXT and observed-name journal are saved beside the chosen file using its stem. `--json-output` controls JSON separately and retains its own default location.

This makes it easier to keep evidence, compare scans, and reuse results in later automation.

The final TCP report lists open endpoints, then an optional Nmap service scan section. It keeps
connection outcomes explicit: a finished timeout is still an unknown port state.
For example, this synthetic report has complete attempt coverage but unknown
states for most ports:

```text
------------------------------------------------------------------------
[ SCAN BY THE TRIFORCE ▲ ]
Hylianscan scan report for example.com (192.0.2.10, 192.0.2.11)
Scope: All TCP Ports (65,535 ports/address)
Attempts: 131,070/131,070 finished
Results: 2 open; 131,068 unknown (connection timeout)
Time: native 266.93s
------------------------------------------------------------------------

Open 192.0.2.10:80
Open 192.0.2.10:443
192.0.2.11: no open TCP ports observed
------------------------------------------------------------------------

[+] NMAP SERVICE SCAN
Target          : 192.0.2.10
Ports scanned   : 80,443
Status          : completed

PORT       STATE  SERVICE   VERSION
80/tcp     open   http      nginx
443/tcp    open   https     nginx
------------------------------------------------------------------------
```

Timeouts do not establish closed or filtered ports. An interrupted run is labeled
`interrupted` even if all TCP attempts finished before interruption during probing
or enrichment. Missing connection outcomes are reported as incomplete coverage.
`Time: native` covers native discovery and probing. `Time: overall` also
includes resolution and optional enrichment when orchestration timing is available.
Open counts refer to TCP endpoints (address and port), before any report-only
HTTP filter.

Normal and quiet output retain the same evidence; quiet output omits decorative
titles, separators, and live activity. Normal reports use 72-hyphen separators,
shortened to fit narrow terminals. Long lines wrap to the terminal width. By default,
service names, HTTP responses, banners, probe details, and TLS evidence remain in JSON
rather than the compact native endpoint list. Phase-2 service probing runs only when a
result needs it: `--json-output`, `-mc`, `--export-urls`, `--recommender`, `--verbose`,
or an explicit `--http-probing`. Without one of them, probing is skipped to halve TCP
connections on open ports. Pass `--verbose` in TCP mode for a compact one-line factual
observation per open port, or `--json-output` for full structured evidence.
See [the reporting review](docs/reporting_review.md) for the reference-tool comparison
and field-by-field decisions.

During TCP discovery, a bright green sword fills as connection attempts finish:

```text
TCP scan about : ◈╬[━━━━━━━━━━━━────────]▷   62% ·  6,200 / 10,000 ports · ~8s left
```

The estimate covers discovery only; service probing and optional Nmap enrichment
follow separately. Multiple addresses use a combined connection-attempt count.
Progress refreshes in place at most ten times per second, with an immediate final
update. Narrow terminals use a shorter blade and fewer details to avoid wrapping;
terminals without Unicode support use ASCII.

<img src="Pictures/clean-reporting.gif" alt="Hylianscan Clean Reporting Demo" width="780">

```bash
python3 hylianscan.py -u scanme.nmap.org -p 22,80,443 -o --json-output
```

---

## 🧬 Features

### 🕵️ TCP Recon

* Domain, IPv4, IPv6, and dual-stack target support.
* Explicit `--ipv4`, `--ipv6`, and `--dual-stack` resolution modes.
* Resolver-provided IPv4/IPv6 separation and reverse-DNS metadata.
* Optional TCP or ICMP host discovery with `--host-discovery tcp|icmp`.
* TCP discovery probes up to three selected scan ports, prioritizing 443, 80, and 22; it shares `--max-rate` pacing with native scanning. Addresses that do not respond are reported as unconfirmed and excluded from TCP scanning. If none respond, reports retain discovery evidence and the command exits 1.
* Complete `quick`, `web`, and `cautious` scan profiles.
* Custom port lists, ranges, top-port presets, and full TCP range support.
* Multi-threaded TCP scanning.
* Optional pacing with `--max-rate`.
* `--timeout` limits individual socket operations; timed-out port scans are partial, while timed-out TCP host discovery leaves addresses unconfirmed. `--probe-timeout` limits a service probe to 10 seconds by default. `--resolve-timeout` optionally bounds DNS resolution, including reverse lookups. Neither option controls Nmap or passive providers.
* Protocol-aware probes for common services (HTTP/HTTPS with automatic `GET /` header fallback on `405`/`501`, SMTP, IMAP, POP3, FTP, LDAP `389`, MySQL `3306` handshake decoding, and PostgreSQL `5432` `SSLRequest`).
* Multi-target sequential TCP scanning from a host/subdomain file with `-iL` / `--input-list`.
* Pipeline-ready live HTTP/HTTPS URL export (`live_urls.txt` or `--export-urls PATH`) for downstream tools such as `nuclei` or `ffuf`.
* Post-scan follow-up suggestions with `-r` / `--recommender`: OPSEC-labeled commands that are printed and saved, never executed.
* HTTP status, header, content-type, and URL hints.
* STARTTLS/STLS/AUTH TLS/SSLRequest upgrade checks for SMTP, IMAP, POP3, FTP, LDAP, and PostgreSQL.
* Fragmented upgrade responses are read to their protocol terminator within the response timeout and 64 KiB limit.
* TLS certificate metadata for implicit TLS services.
* Passive banner fallback for unknown services.
* Clean final terminal panel.
* TXT and JSON exports.
* An interrupted TCP scan saves requested partial reports before exiting 130. JSON records the run status, selected ports, connection outcomes, effective settings, and phase durations.
* Quiet mode for automation.

### 🗺️ Passive Discovery

* Subfinder support.
* Amass support.
* DNSx A/AAAA resolution with IPv4, IPv6, and dual-stack selection.
* DNSx resolver, concurrency, rate-limit, timeout, retry, and automatic wildcard controls.
* Provider path overrides with `--subfinder-path`, `--amass-path`, `--dnsx-path`, and `--httpx-path`.
* Optional HTTPx probing of the root domain and final deduplicated discoveries.
* Provider-aware terminal activity.
* Raw discovery counts.
* Unique subdomain counts.
* Deduplicated and sorted output.
* TXT and JSON export.
* Clean relative output paths.

### 📁 Reporting

* Target-specific timestamped workspaces.
* Human-readable TXT reports.
* Structured JSON output.
* Compact terminal summaries.
* Automation-friendly quiet mode.

### Optional Nmap Enrichment

* Runs Nmap service/version enrichment only when `--nmap` is provided.
* Hylianscan performs the native TCP scan first.
* Nmap runs only against TCP ports already found open by Hylianscan.
* Nmap must be installed separately.
* Enrichment is printed to the terminal and included in saved TXT/JSON reports when `-o` and/or `--json-output` are used.
* Startup failures, including permission errors, are recorded as skipped enrichment while native reports are saved.

### Optional HTTPx Web Probing

* Runs ProjectDiscovery HTTPx after passive discovery and optional DNSx filtering when `--httpx` is provided.
* Validates every input hostname against the requested domain before launching HTTPx; malformed or out-of-scope batches are rejected.
* Probes both HTTP and HTTPS and collects status, title, technologies, server, IP, CNAME, and redirect location.
* Saves the raw structured findings as `httpx.jsonl` and embeds them in the passive JSON report.
* HTTPx must be installed separately or selected with `--httpx-path`.

### Nmap XML Import

* Imports an existing Nmap XML file with `--nmap-xml`.
* Does not run Nmap.
* Does not require Nmap to be installed.
* Does not perform live scanning.
* Supports TXT and JSON export with `-o` and `--json-output`.

---

## 📦 Installation

Recommended CLI install with `pipx`:

```bash
pipx install git+https://github.com/gArCiAcyber/Network_scan.git
hylianscan --help
```

Alternative source-run workflow:

```bash
git clone https://github.com/gArCiAcyber/Network_scan.git
cd Network_scan
python3 hylianscan.py --help
```

Hylianscan uses the Python standard library for its core execution.

For Passive Discovery, install Subfinder and/or Amass separately and keep them available in your `PATH`, or pass explicit paths with `--subfinder-path` and `--amass-path`. DNSx is optional and can be enabled with `--dnsx`.

For optional live web fingerprinting, install ProjectDiscovery HTTPx separately and keep it available in your `PATH`, or pass an explicit path with `--httpx-path`.

For the optional Nmap service scan, install Nmap separately and keep it available in your `PATH`, or pass an explicit path with `--nmap-path`.

---

## 🤔 TCP Usage

Add `-r` / `--recommender` to generate suggested follow-up commands from TCP
findings, with OPSEC labels and local tool availability. Suggestions are printed;
Hylianscan does not execute them. Port combinations indicate possible host roles,
not confirmed service identities. Review each command and its scope before use.

```bash
hylianscan 127.0.0.1 -p 22,80,443 -r -o --json-output
```

When the scan reserves an output workspace, single-target recommendations are
also saved as `next_steps.md`. Quiet output omits ANSI colors. Existing TCP JSON
schema v2 remains unchanged; recommendations are separate from scan evidence.
InternetDB, report diff, Katana and NTLM helpers currently have module APIs only;
they are not exposed as CLI options or automatically executed probes.

```bash
# Basic scan
python3 hylianscan.py scanme.nmap.org

# Custom ports
python3 hylianscan.py -u scanme.nmap.org -p 22,80,443

# Controlled paced scan
python3 hylianscan.py -u scanme.nmap.org -p 20-25,53,80,110,143,443,587,993,995,8080,8443,9000,9090 --max-rate 3

# Save TXT and JSON reports
python3 hylianscan.py -u scanme.nmap.org -p 22,80,443 -o --json-output

# IPv6-only or dual-stack scans
python3 hylianscan.py -u 2001:db8::10 --ipv6 -p 80,443
python3 hylianscan.py -u example.com --dual-stack -p 80,443

# Optional host reachability preflight
python3 hylianscan.py -u example.com --host-discovery tcp -p 80,443

# Bound name resolution and service collection separately
python3 hylianscan.py -u example.com -p 80,443 --resolve-timeout 5 --probe-timeout 8

# Show compact factual probe observations in terminal/TXT and export live web URLs
python3 hylianscan.py example.com --profile web --verbose --export-urls live_urls.txt

# Scan a newline-delimited list of subdomains or hosts sequentially
python3 hylianscan.py -iL subdomains.txt --profile web -o --json-output
```

The startup summary shows resolved addresses, ports selected per address, workers,
socket timeout, and the execution workflow. It lists a rate limit only when selected
and notes when HTTP probing is disabled. For example, with `--nmap`:

```text
[*] Hylianscan TCP Scan
Target        : example.com
Resolved IP   : 192.0.2.10
Port Scope    : 3 ports per address
Workers       : 50
Socket Timeout: 1.00s
Workflow      : TCP discovery -> Native service probing
                -> Nmap service/version detection
```

Native discovery retains the sword progress indicator and immediate open-port
lines. Native service probing follows, then a completion summary shows the native
status, open endpoint count, and elapsed time before optional enrichment starts.
Without `--nmap`, the workflow ends with the native report.
JSON output retains PTR names, exact requested ports, detailed run settings, and
phase timings. TXT includes the readable results, run ID, and timestamps without
repeating configuration dictionaries.

### Optional Live Nmap Enrichment

Use `--nmap` when you want Hylianscan to discover TCP ports and probe services
first, then ask Nmap for service/version enrichment only on native open endpoints.
Before each address's Nmap process, the live display shows its concrete IP,
selected open ports, and running status. The spinner is cleared when that process
finishes, fails, or is interrupted. No Nmap process runs when no ports are open.
Nmap has no deadline by default. Set `--nmap-timeout SEC` to limit each address's
Nmap process; `--timeout` controls native socket operations instead. The final
report shows one Nmap section with per-address target, ports, status, elapsed time,
and a `PORT / STATE / SERVICE / VERSION` table. This section is green in normal
terminal output. A known
Npcap warning is shown once as a short notice; full stderr remains in JSON.

```bash
python3 hylianscan.py scanme.nmap.org -p 22,80,443 --nmap
python3 hylianscan.py scanme.nmap.org -p 22,80,443 --nmap --nmap-timeout 120
python3 hylianscan.py scanme.nmap.org -p 22,80,443 --nmap --nmap-path /usr/bin/nmap
python3 hylianscan.py scanme.nmap.org -p 22,80,443 --nmap -o --json-output
```

This does not replace Hylianscan's native TCP scan. When report output is enabled, the saved TXT and JSON reports include the optional Nmap service scan evidence.
Nmap output is checked against the requested address and native open ports. Failed or partial runs retain captured output in JSON; a later closed observation does not replace the native open observation. A real Nmap installation is needed to verify integration in your environment.

---

## 🗺️ Passive Discovery Usage

```bash
# Subfinder only
python3 hylianscan.py example.com --subfinder

# Print green clickable hostnames as providers find them; TXT still saves automatically
python3 hylianscan.py example.com --subfinder --dnsx --verbose

# Include technical provider messages
python3 hylianscan.py example.com --subfinder --debug

# Suppress live output while keeping the saved TXT and final summary
python3 hylianscan.py example.com --subfinder --quiet

# Amass only
python3 hylianscan.py example.com --amass

# Subfinder + Amass with TXT/JSON output
python3 hylianscan.py example.com --subfinder --amass -o --json-output

# Subfinder + Amass, filtered to subdomains with A or AAAA records
python3 hylianscan.py example.com --subfinder --amass --dnsx -o --json-output

# Separate process budgets (seconds); DNS query timeout remains independent
python3 hylianscan.py example.com -s -a --dnsx --subfinder-timeout 180 --amass-timeout 180 --dnsx-process-timeout 180 --dnsx-timeout 3 --json-output

# IPv6-only DNSx resolution with operational controls
python3 hylianscan.py example.com --subfinder --dnsx --ipv6 --dnsx-resolver resolvers.txt --dnsx-threads 50 --dnsx-rate-limit 100 --dnsx-timeout 3 --dnsx-retry 2 --dnsx-auto-wildcard

# Keep DNSx JSONL record metadata in the JSON report
python3 hylianscan.py example.com --subfinder --dnsx --dnsx-json --json-output

# Subfinder + Amass followed by HTTPx (reserved fake target)
python3 hylianscan.py example.test --subfinder --amass --httpx -o --json-output

# Use an explicit HTTPx executable
python3 hylianscan.py example.test --subfinder --httpx --httpx-path /usr/local/bin/httpx --json-output

# Optional native wildcard DNS filtering without requiring DNSx
python3 hylianscan.py example.com --subfinder --wildcard-check --json-output

# Probe passive discoveries with HTTPx (with bounded timeout) and export live URLs
python3 hylianscan.py example.test --subfinder --httpx --httpx-timeout 120 --export-urls live_urls.txt
```

DNSx uses both A and AAAA records by default. Use `--ipv4` for A records only or `--ipv6` for AAAA records only. DNSx confirms address records; it does not prove that an application service is reachable.

In JSON reports, `results.candidates` contains the deduplicated Subfinder/Amass discovery evidence, while `results.resolution` records DNSx's status and the final address-record-confirmed subdomains. The existing `results.subdomains` and `results.sources` fields remain available for compatibility.

All selected Subfinder, Amass, and DNSx executables (including explicit path overrides) are checked before discovery starts. A missing or invalid executable stops the CLI with exit status 1 before any provider runs. DNSx is checked even when discovery would produce no candidates; unselected tools are not required.

Local version/help checks warn when a version is unsupported or cannot be verified, then allow discovery to continue. Missing required CLI options still stop before enumeration. JSON provider entries record the observed version and compatibility status. The packaged registry and daily release-monitoring workflow are described in [External provider compatibility](docs/provider_compatibility.md), including tested baselines, automatic Ubuntu/Windows checks, classifications, and registry update proposals.

Providers run sequentially without a Hylianscan-wide process deadline by default. `--subfinder-timeout`, `--amass-timeout`, and `--dnsx-process-timeout` optionally set finite positive limits in seconds; when set, the provider's startup compatibility check (up to 10 seconds) counts toward that limit. Amass also retains its bounded execution-time version check. Upstream tools may impose their own limits (Subfinder defaults to a 10-minute enumeration limit). `--dnsx-timeout` controls an individual DNS query; `--timeout` is for TCP scanning. An explicit process timeout returns partial results and the CLI exits with status 1 after saving reports.

Amass 3.x hostname output and 4.x graph output are supported; graph parsing is tested against the 4.2.0 format. Amass 5.0.0 uses an owned local engine with an isolated configuration home under the report directory, so enumeration and `subs -names` access the same database. The Amass graph is retained there after the run, including when extraction fails, and its path is recorded in provider diagnostics. To retry a failed extraction without rerunning discovery, use `amass subs -names -d DOMAIN -dir GRAPH_PATH` with the retained graph path; this queries the graph without starting enumeration. The graph may be large; remove it manually only after validating the exported candidates. Your original configuration still supplies source credentials and transformations. An already-running engine on port 4000 must be stopped manually before retrying; Hylianscan never stops an engine it does not own. It preserves partial names on timeout and rejects active enumeration settings and engine/database overrides (including `AMASS_ENGINE_*` and `AMASS_DB_*` environment variables). On Windows, Amass 5.0.0 engine logs are captured from stdout to avoid its invalid log filename. Other 5.x versions warn as untested. Discovery candidates must be valid DNS hostnames within the requested domain before reaching DNSx.

After each discovery provider, Hylianscan saves a checkpoint. It also appends each observed name to a run-local `<stem>_observed_*.tsv` file (provider, tab, hostname) as it arrives, so an abrupt exit still leaves names already emitted by Subfinder, Amass, or DNSx. With DNSx enabled, `subdomains_candidates.txt` beside `subdomains.txt` preserves the discovery names; `subdomains.txt` contains only names confirmed by DNSx, and may be empty before resolution. For other TXT filenames, the candidate file uses `<stem>_candidates.txt`. For example, `-o reports/scan.txt` also saves `reports/scan_candidates.txt`. Ctrl+C saves available evidence, marks the active provider `interrupted` in optional JSON, and exits with status 130.

Progress uses one updating line per provider, with a spinner and a final completed, failed, timed-out, or cancelled status. Subfinder and Amass counts are discovery candidates; DNSx counts are names with address records. The final summary shows raw candidates, unique candidates, and DNSx-confirmed names when DNSx is selected. `--verbose` prints each validated subdomain as a bare green hostname with a clickable HTTPS link, under a stage heading that distinguishes discovery from DNSx filtering. The link does not verify that a website is reachable. For Subfinder, Hylianscan reads its live `-v` source findings because its plain stdout results arrive only after enumeration. `--debug` adds technical provider messages to that output. `--quiet` suppresses live output but still saves results and prints a plain final summary. Amass 5's count stays pending until its graph query, and its native progress bars are filtered. The last 20 stderr lines per provider (up to 2,000 characters each, terminal escapes removed) are still saved in `<stem>_providers.log` and optional JSON; JSON also includes measured `elapsed_seconds` when available. Amass 5 additionally retains bounded tails of captured engine output and run-local `.log` files (last 20 lines from at most 40 KB per source); external engine and system-log history are not collected. Provider output is temporarily spooled to disk, so input and inherited output pipes cannot hold the runner open. POSIX cleanup stops the owned process group; Windows uses bounded process-tree termination while the parent is running. Detached services are not managed by this workflow.

---

## Nmap XML Import

Use this mode to review an existing Nmap XML result without running Nmap or starting a live scan.

```bash
python3 hylianscan.py --nmap-xml docs/examples/nmap_single_host.xml
python3 hylianscan.py --nmap-xml docs/examples/nmap_single_host.xml -o --json-output
```

The import currently supports a single up host and open TCP ports from the XML file. When output is enabled, Hylianscan saves `nmap_import_report.txt` and `nmap_import_results.json`.

---

## Complete Scan Profiles

Use one profile to select the port scope and operational defaults together.

| Profile    | Ports                     | Workers | Timeout | Max rate  | Discovery                             | HTTP probing (Phase 2) |
| ---------- | ------------------------- | ------- | ------- | --------- | ------------------------------------- | ------------ |
| `quick`    | Common (`quick`)          | 50      | 0.75s   | Unlimited | Disabled (`--host-discovery` opt-in)  | Disabled     |
| `web`      | Web (`web`)               | 50      | 1.00s   | Unlimited | Disabled (`--host-discovery` opt-in)  | Enabled      |
| `cautious` | Selected common (`quick`) | 10      | 2.00s   | 10/s      | Disabled (`--host-discovery` opt-in)  | Enabled      |

```bash
python3 hylianscan.py --list-profiles
python3 hylianscan.py scanme.nmap.org --profile quick
python3 hylianscan.py scanme.nmap.org --profile web
python3 hylianscan.py scanme.nmap.org --profile cautious --host-discovery tcp
```

Explicit port, stance, thread, timeout, rate, discovery, and HTTP-probing flags override the corresponding profile defaults.
A profile's HTTP-probing setting applies inside Phase-2 service probing, which starts
from the report/evidence triggers listed in the TCP section above.

---

## 🚪 Port Profiles

Hylianscan includes predefined profiles for common authorized recon workflows.

| Profile     | Alias      | Purpose                             |
| ----------- | ---------- | ----------------------------------- |
| `quick`     | `kokiri`   | Small first-contact scan.           |
| `web`       | `sheikah`  | Web-focused recon ports.            |
| `mail`      | `rito`     | Mail and STARTTLS-related services. |
| `admin`     | `castle`   | Common admin and management ports.  |
| `bugbounty` | `triforce` | Broader authorized recon profile.   |

```bash
python3 hylianscan.py --list-port-profiles
python3 hylianscan.py scanme.nmap.org --port-profile web
python3 hylianscan.py scanme.nmap.org --port-profile sheikah
```

---

## 🛡️ Scan Stances

Scan stances control the balance between speed and caution.

| Stance       | Alias    | Behavior                          |
| ------------ | -------- | --------------------------------- |
| `fast`       | `din`    | Faster scanning defaults.         |
| `balanced`   | `nayru`  | Default balanced behavior.        |
| `stealthier` | `farore` | Slower and more cautious probing. |

```bash
python3 hylianscan.py --list-stances
python3 hylianscan.py scanme.nmap.org --stance balanced
python3 hylianscan.py scanme.nmap.org -p 1-1000 -t 100 -T 1.0 --max-rate 50
```

---

## 📁 Output

Each run reserves `output/<target>/<timestamp>/`, adding a numeric suffix on collision:

```text
output/<target>/<timestamp>/
output/<target>/<timestamp>_1/
```

If another run already reserved that UTC timestamp, a numeric suffix is added,
for example `output/example.test/20260923_120000_1/`. Concurrent runs cannot reuse
the same default workspace. Reusing an explicit output name replaces that report;
Nmap XML imports use their existing filenames directly under `output/`.

TXT, JSON, and HTTPx JSONL files are written to temporary files beside the destination
and atomically replaced after a successful write. A failed write leaves the previous
file intact. Passive candidate checkpoints use the same protection; the observed-name
journal continues to append discoveries as they arrive.

Common files:

```text
tcp_report.txt
tcp_results.json
subdomains.txt
subdomains.json
httpx.jsonl
nmap_import_report.txt
nmap_import_results.json
```

TXT output is designed for quick reading.
JSON output is designed for automation, parsing, evidence tracking, and later tooling. Passive JSON reports use one line without indentation; their schema and values are unchanged.
Bare `-o` uses each mode's default TXT path, and `-o PATH` selects that exact file. For `--json-output`, bare filenames (for example `--json-output custom`) save inside `output/custom.json`, whereas explicit relative or absolute directory paths (for example `--json-output reports/custom.json`) preserve the requested directory just like `-o`. TXT, JSON, and `--export-urls` paths must resolve to different files. Each file is replaced atomically after it has been written; the files are not a single transaction. Matching `scan.run_id` values identify a report pair.

TCP JSON schema version 2 adds run status, exact port scope, connection outcomes, probe status, IPv6 scope IDs, raw collected response bytes in base64, and Nmap execution evidence. HTTP security-header absence is reported only for complete HTTP response headers. Service names derived from port numbers are labeled as hints. The schema is unchanged by the presentation refactor: `scan.status = partial` can mean that all attempts finished but some states remain unknown; read it alongside `connection_attempts_completed` and `connection_outcomes`.

HTTP banner evidence retains response line breaks. Headers are parsed one line at a
time, including fields such as `Server:nginx`; body text and text inside field values
cannot create extra headers. `http.security.applicable` is `false` for non-HTTP,
malformed, or incomplete responses, with empty security observations. Legacy compact
banners can still expose a status code, but their lost header boundaries are not guessed.

---

## 🧪 Testing

```bash
python3 -m unittest discover -s tests -p "test_*.py" -v
python3 -m compileall -q hylianscan.py core modules tests
python3 hylianscan.py --help
```

### Native TCP benchmark on Kali

```bash
python3 -m benchmarks --benchmark tcp_scan
python3 -m benchmarks --benchmark tcp_scan --profile full
```

`scripts/benchmark.py` is a compatibility entry point for the same dispatcher.
`--benchmark` selects the test type; `--profile quick|full` selects workloads
and repetitions, defaulting to `quick`. Both profiles validate correctness.
The isolated laboratory checks known findings and records execution time,
combined native scan time, CPU, peak memory, and total battery time including
preparation and cleanup. The quick profile calibrates repetitions with a pilot;
the full profile includes 65,535 ports and a scaling case with many open ports.
See [benchmark setup, reports, and validation status](docs/benchmark.md).

### Offline subdomain benchmark

```bash
python3 scripts/benchmark.py --benchmark subdomain --scenario baseline-1k
python3 scripts/benchmark.py --benchmark subdomain --scenario baseline-10k
python3 scripts/benchmark.py --benchmark subdomain --profile full --scenario baseline-100k
python3 scripts/benchmark.py --benchmark subdomain
python3 scripts/benchmark.py --benchmark subdomain --profile full
python3 scripts/benchmark.py --benchmark subdomain --reference /path/reference --candidate /path/candidate
```

Uses deterministic `hylianlab.test` datasets with 1,000, 10,000, and 100,000
unique names in the two-provider union, including the base domain. Local
Subfinder/Amass executables exercise the real passive CLI, version/flag checks,
runner, parsing, attribution, and TXT/JSON writers. No installed providers or
credentials are needed; the simulated Amass 5 engine uses loopback port 4000.

`quick` is the default and covers 1k/10k plus fault cases; `full` adds 100k.
Both validate exact saved findings after failures, timeouts and SIGINT, together
with accepted-name journals and process cleanup. JSON/CSV preserve individual
samples and failed evidence. A deliberate provider fault can pass its scenario;
unexpected lost or extra findings invalidate performance comparisons.

Windows development results and Kali acceptance are recorded separately.
All 23 passive scenarios have functional coverage across separate Kali campaigns;
a single default full-profile battery with its complete repetition schedule has
not been completed. See [offline scenarios, commands, and limitations](docs/benchmark_subdomain.md)
and the remaining [Kali laboratory stages](docs/benchmark_subdomain.md#hylianlab-kali-laboratory-plan).

### Controlled real-provider and DNSx benchmarks

```bash
python3.12 scripts/benchmark.py --benchmark providers --profile full --dnsx-path /path/to/dnsx --run-timeout 240
python3.12 scripts/benchmark.py --benchmark dnsx --profile full --dnsx-path /path/to/dnsx --resources
python3.12 scripts/benchmark_source_health.py /path/to/passive.json --output /path/to/new-evaluation.json
```

These maintained acceptance cases use installed binaries in disposable Linux
user/network/mount namespaces with loopback only. They do not contact public
sources. Source-health evaluation reads an existing report without network
requests and separates process status, source health, and finding count.
See [pinned versions, cases, resource boundaries, and evidence](docs/benchmark_providers.md).

Release validation (`python3 scripts/validate_release.py`) places its import reports
and pip metadata build in exclusive temporary directories. Existing reports and
package metadata are preserved; the pip dry run may access the network.

---

## ❗ Notes

* TCP scanning and Passive Discovery are separate modes.
* Passive Discovery requires Subfinder and/or Amass; DNSx is an optional resolver stage.
* Full-range TCP scans should only be used in authorized environments.
* Demo commands should be treated as examples, not permission to scan public systems.
* The tool is intended for labs, learning, legitimate recon, and authorized security work.

---

## ⚠️ Be Safe

Hylianscan is a reconnaissance tool.

Keep your scans scoped.
Keep your evidence organized.
Only test what you are allowed to test.

**Authorized targets only.**
