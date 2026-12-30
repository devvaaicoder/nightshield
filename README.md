# NIGHTSHIELD CLI v0.9.0 — Defensive Security Toolkit

A standalone successor to v0.6 for authorized, non-destructive audit work.
Python 3.9+ standard library only; no root, Docker, pip, external tools or user-data credentials required.
Tested on Linux x86_64 / Python 3.12.16. ARM64, Termux, Acode terminal with Python and proot are intended compatible, not tested on physical Android.

## Run from the repository root

```bash
python3 nightshield.py doctor
python3 nightshield.py
python3 -m unittest discover -v
```

## Local SQL regression (menu 13)

```bash
python3 nightshield.py sql-check
python3 nightshield.py sql-check --project clubsnight
python3 nightshield.py sql-check --project swink
python3 nightshield.py sql-check --project demo
# Optional comparison against local repository roots
python3 nightshield.py sql-check --clubsnight-root ../clubsnight-fullstack --swink-root ../swink.my.id
```

The default runs all suites on separate in-memory SQLite databases with dummy rows.
ClubsNight covers nine statements for push preferences, device ownership,
opted-in recipient selection and dispatch deduplication. Swink covers eight
for account linking, page access/ownership, synthetic page/media deletion
in valid states, per-user and daily AI limits. The 17 reviewed statements
were checked against the actual repository revisions recorded in query_cases.json. The demo adds 34 sample checks; the whole suite now runs 81 assertions.

CI uses the reviewed SQL snapshots in `nightshield/query_cases.json` without
access to other repositories. Each entry records the original starting line,
literal SQL and bind expressions at the listed commit. With a source root,
the matching suite first looks for each literal prepare/bind call in the file.
A mismatch skips that suite and returns exit 2, as do failed expectations.
Missing source or invalid configuration returns 1. This text comparison is
sensitive to formatting and cannot tell whether a call is active. To update,
review the source change, update the snapshot, revision and affected tests,
then rerun with both roots. Checkout code is never loaded as a module.

These are SQL-level regression tests on minimal schemas. They do not run Worker
logic, migrations, authorization middleware or Cloudflare D1. No network
access or production credentials are needed.

## Release 0.7

The web menu verifies the confirmed target again. Plain HTTP localhost is
mapped to IPv4 loopback. ZIP analysis hashes and parses the same bounded memory
snapshot (up to 128 MiB plus parsing overhead). Stored and DEFLATE members are
supported. Other compression and overlong source lines are flagged. The local
scanner copy uses POSIX directory descriptors and excludes hard-linked files.
Completed JSON reports appear via atomic rename. No OS sandbox is provided.

Choose modules from the numbered menu, or use explicit CLI subcommands.
Profiles are local, default targets empty. Set each target to a public URL you own and have authority to test, without credentials, query strings, fragments or sensitive path values.

```bash
python3 nightshield.py profiles
python3 nightshield.py set-profile clubsnight 'https://YOUR-OWN-DOMAIN'
python3 nightshield.py set-profile swink 'https://YOUR-OTHER-OWN-DOMAIN'
python3 nightshield.py web clubsnight --authorized
python3 nightshield.py set-profile swink  # clears target
```

Replace placeholders before use. The web audit sends exactly one HEAD to the selected public route when explicitly authorized, verifies HTTPS with system trust, and does not follow redirects, send cookies, test auth, inject input, or read bodies. Plain HTTP only for literal loopback/localhost lab. HEAD response policies may differ from ordinary GET; redirects/405 and missing headers are observations, not confirmed vulnerabilities. HTTPS failure is an error, not a successful audit; certificate expiration and cipher-suite enumeration are not implemented. No rate/bulk scan.

## Modules
| CLI | Function | Runtime |
|---|---|---|
| profiles / set-profile | Persistent, independent target profiles | Offline |
| web | One HEAD request, headers, flags, TLS verification/protocol | Authorized single request |
| archive | SHA256, inventory, source heuristic rules, npm lock metadata, Go replace and Python hash counts | Offline |
| har | Aggregate own-session response headers and cookie flags without reporting values, URLs or bodies | Offline |
| compare | Diff rule counts from comparable JSON reports | Offline |
| doctor | Architecture, runtime, optional tool presence on PATH | Offline |
| checklist | Manual two-test-account access and session QA | Offline |

Audit local source via Git archive. Do not checkout or install untrusted source just to audit it:
```bash
git -C /path/to/repo archive --format=zip HEAD > source-audit.zip
python3 nightshield.py archive source-audit.zip
# optionally add --sha256 EXPECTED_SHA256_HEX
```

The ZIP scanner does not unpack files, and has compressed/expanded/entry/member size limits. It checks unsafe archive names, links, encrypted entries, duplicates, known binary signatures, risky script patterns, potential credentials without outputting matched values, and selected package metadata. Source patterns also match fixtures and comments; severe-looking strings are not findings of confirmed exploitation or malware. A clean scan is UNVERIFIED, never approved. No live CVE lookup or full dependency source/provenance validation. Findings are capped at 250 entries while counts include all matches. A ZIP with warnings is QUARANTINE. Never treat an inventory pass as safe execution approval.

## Dependency Intelligence (menu 12)
Read existing local package-lock.json (npm v2/v3), go.mod or a Python
requirements text/lock file. The engine extracts exact component names and
versions, records review indicators (unresolved pins, npm install hooks,
missing integrity, alternate registries and Go replacement directives) and
compares two inventories for component additions/removals and version-set
changes. It does not install, resolve, fetch packages or check live CVEs.
A count of zero findings is not a security clearance. Keep inventories local
because package names and versions may be private project metadata.
```bash
python3 nightshield.py dependency npm /path/to/package-lock.json --profile clubsnight
python3 nightshield.py dependency go /path/to/go.mod --profile custom
python3 nightshield.py dependency python /path/to/requirements.txt --profile swink
python3 nightshield.py dependency-drift baseline.json current.json
```
Compare equivalent projects and lockfiles. This is a normalized inventory, not
a complete transitive SBOM or signed attestation.

## v0.6 incremental hardening
- Bounded regular-file JSON/report inputs reject symlinks and special files
  (including FIFO), with nonblocking/no-follow flags where available.
- GUI launch exposes an allowlist of desktop environment variables rather
  than all inherited credentials. This is not an OS sandbox.
- HAR imports can filter to a configured exact origin with `--profile`; compare
  refuses mismatched verified scopes.
- Default profiles still have empty target URLs. No production credentials,
  captures, generated reports or third-party source are included in Git.

## YesWeHack seven-tool toolkit (menu 11)
This release adds a selectable tool catalog based on the seven established tools
discussed in YesWeHack's 1 December 2026 article:
https://www.yeswehack.com/learn-bug-bounty/top-7-hacking-tools-ai

| Tool | Available adapter |
|---|---|
| Burp Suite | Approved GUI launch; existing scoped XML parser |
| Caido | Approved desktop GUI launch; status-code summary from own CSV export |
| Subfinder | Offline JSONL (host field) / text inventory, exact selected domain scope |
| Nuclei | Existing offline JSONL results summary |
| Ghidra | Approved GUI launch; local artifact SHA-256 and file signature |
| IDA | Approved GUI launch; local artifact SHA-256 and file signature |
| Wireshark | Approved GUI launch; existing packet-dissection JSON protocol summary |

Each menu selection presents its description, purpose, expected impact/output,
next step and verification limits. Selecting an available action displays the
corresponding plan before the existing operation. These explanations can be
viewed repeatedly; they do not add scanning, capture, target forwarding or
new tool execution capabilities.

No external tools are bundled, installed or auto-updated. Menus 10 and 11 use
the same executable trust registry. No target, file, scan, capture, proxy or
debug command is passed to GUI applications; they open normally, with the
operator responsible for their installation and use. Commercial tools need
their own legitimate licenses. Headless Android can use native/offline modules;
desktop GUI support is not assumed.

Use the exact intended domain as the profile URL for Subfinder inventory
imports. For example, selecting a subdomain restricts the parser to that
subdomain and its descendants, not its siblings or parent. No DNS queries.
Caido CSV accepts one status/status-code/response-status column, not an arbitrary
export; incompatible schemas fail rather than guess. Wireshark JSON accepts
packet records with the _source.layers shape, using only fixed protocol names.
No raw URLs, hostnames, packet payloads or token values are written to these
reports. Artifact fingerprints only identify magic signatures and digest;
no reverse engineering or binary execution is performed by NIGHTSHIELD.

```bash
python3 nightshield.py import-report caido-csv own-sanitized-traffic.csv --profile clubsnight
python3 nightshield.py import-report subfinder-text own-existing-inventory.txt --profile swink
python3 nightshield.py import-report wireshark-json own-packet-summary.json
python3 nightshield.py artifact /path/to/own/build-artifact
```

Official references: https://docs.caido.io/app/guides/exports_requests.html ;
https://github.com/NationalSecurityAgency/ghidra/blob/master/GhidraDocs/GettingStarted.md ;
https://www.wireshark.org/docs/wsug_html_chunked/ChIOExportSection

## External tool integrations (menu 10)

The main menu keeps target profiles separate. Menu 10 adds 15 selectable actions:
tool status, executable approval/revocation, Burp launch and XML import, local
Semgrep/Gitleaks, and offline import of existing ZAP, Nmap, Nuclei, Trivy, OSV,
Semgrep, Gitleaks and SARIF reports. There is no automatic download, package
installation, external active scan, proxy configuration or target forwarding.

| Tool | Integration |
|---|---|
| Burp Suite | Launch previously approved installed GUI on a graphical desktop; import items/issue XML |
| Semgrep CE | Run fixed local source rules on bounded snapshot, or import JSON |
| Gitleaks | Run fixed local directory scan on bounded snapshot, or import JSON |
| OWASP ZAP | Import traditional JSON report |
| Nmap | Import XML inventory aggregate |
| Nuclei | Import JSONL severity aggregate |
| Trivy | Import JSON severity aggregate |
| OSV-Scanner | Import JSON vulnerability count |
| SARIF | Import results by level |
| Browser/HAR | Existing offline header/cookie audit |

### Verify / approve installed tools
Only use an installation obtained from the official publisher, and review its
dependencies and provenance independently. NIGHTSHIELD does not install or
verify the publisher automatically. A SHA-256 pin is only change detection on the
installed executable/launcher; it does not establish trust in the launcher, jars,
Python package, interpreter or other dynamically loaded dependencies. Do not
approve an installer, ARTEX component or an unknown executable.

```bash
python3 nightshield.py tools
# Menu 10 -> 2: enter installed executable path and verified SHA-256
python3 nightshield.py approve-tool burp /absolute/path/to/installed/launcher --sha256 VERIFIED_SHA256
python3 nightshield.py launch-burp --authorized
python3 nightshield.py revoke-tool burp
```

You can compute the installed executable hash after verifying the publisher and
installation; do not confuse an installer checksum with the installed launcher
hash. An update requires a new approval. Never run external adapters as root.
Burp Desktop must already be installed and graphical display available. It is
launched without forwarding the target, changing trust certificates or starting
a scan. On Android/headless, use offline imports from your own desktop QA session.
Official Burp downloads: https://portswigger.net/burp/downloads

### Local scanner runs
Approve independently installed Semgrep/Gitleaks from official sources using the
same menu. Only point to an authorized, trusted local project source directory.
NIGHTSHIELD creates a private temporary copy of eligible regular files, skips
links, hidden directories (selected .env files may be included only for Gitleaks), build/vendor
trees and large files, limits the snapshot to 4000 files/32 MiB, supplies fixed
local rules/config and arguments, removes inherited env credentials, suppresses
raw stdout/stderr and aggregates the private temporary result before deleting it.
Semgrep rules are deliberately narrow: TLS verification and unsafe HTML review;
no remote rule registry or auto-download. Gitleaks uses its built-in rules with
full log/stdout redaction requested. The tool adapters enforce a 90-second
subprocess timeout, not a network sandbox or protection from a malicious binary.
Run only trusted tools and use an independently isolated VM if needed.
No third-party source is executed by NIGHTSHIELD. External commands may be
unavailable/incompatible depending on installed version and architecture.

```bash
python3 nightshield.py local-scan semgrep /path/to/your/project --profile clubsnight --authorized
python3 nightshield.py local-scan gitleaks /path/to/your/project --profile swink --authorized
```

### Offline report imports

```bash
python3 nightshield.py import-report burp-xml own-sanitized-burp.xml --profile clubsnight
python3 nightshield.py import-report zap-json own-sanitized-zap.json --profile swink
python3 nightshield.py har own-sanitized-capture.har
python3 nightshield.py compare BASELINE_JSON CURRENT_JSON
```

The Burp items XML importer filters to the exact configured origin (scheme,
hostname, effective port) if the named profile has a target. Use items XML
for this capability. Burp issue XML lacks supported scope verification; import
without a target/profile or into a blank profile. Response headers, including
base64-encoded messages, are aggregated without retaining response bodies,
cookie/token values, URLs or paths; XML entities and external DTD are rejected.
Existing reports can be imported from other tools, but only severity/count
summaries are retained, and their project labels do not prove scope.
Imported findings are not independently confirmed; zero findings is not a pass.
Use only captures of your own designated synthetic test accounts and sanitize
before export. Raw exports may contain secrets, so keep them private.

Reports and profiles are stored in `~/.nightshield/` with private permissions.
Comparisons require matching kind/profile and (for external reports) matching
format and scope-verification metadata. Compare identical scopes and capture
sizes; count changes do not establish remediation. Source archive reports include
relative filenames and line numbers but no matched snippets.

## Architecture and ARTEX boundary
- `nightshield/cli.py`: command routing/menu, explicit per-run authorization.
- `web.py`: bounded HEAD observation, TLS verification, header/cookie aggregation.
- `storage.py`: blank profiles, private files, JSON report persistence.
- `supply.py`: quarantine-only source/dependency inventory.
- `har.py`: offline HTTP evidence analysis.
- `compare.py`: regression counts.
- `tools.py`: explicit executable approvals and bounded local scanner adapters.
- `importers.py`: safe offline external report parsers.
- `research.py`: YesWeHack offline evidence adapters and artifact fingerprint.
- `dependency.py`: offline dependency inventory and version drift.
- `tests/`: local synthetic fixtures.

The implementation is original and inspired only by the defensive lessons of the ARTEX source review: scope separation, package pin review, egress minimization and report hygiene. None of either ARTEX archive, their installers, AI agent, proxy, exploit runner, Docker setup or third-party dependencies are bundled/executed. Both remain quarantined. v0.6 is the first source release for the private NIGHTSHIELD repository; v0.5 remains unchanged.

No automated exploitation, account takeover, injection, credential collection, session interception, external active scanner execution, remote worker or unrestricted autonomous agent is available. This release is an audit/QA toolkit, not a full pentesting suite.


## v0.9 — Mission Control

The v0.9.0 source release covers the documented defensive CLI and offline
report workflow. Existing v0.8 commands and the Modern Cyber opening remain.
It does not claim parity with any autonomous pentesting platform.
No production keys, customer data, or external tools are needed by mission mode.

### Projects, environments and mission review

```bash
python3 nightshield.py project-list
python3 nightshield.py project-add client-example
python3 nightshield.py project-select client-example
python3 nightshield.py environment-set client-example PROD https://YOUR-OWN-DOMAIN
python3 nightshield.py menu
# Menu 14 Mission Control; menu 15 Projects; menu 16 Engine registry
```

Projects default to five independent blank profiles: clubsnight, swink,
monarchybali, project-04, project-05. Old v0.8 profiles remain separate. Explicit
environment selection is required. PROD/STG/DEV accept a configured public HTTPS
URL; LAB is literal loopback only; SRC is local source and artifact review;
OFF is offline. A mission never guesses a scope, enumerates endpoints, follows
redirects or forwards credentials. The sole optional online action in a mission
is exactly one authorized HEAD with system TLS verification and an exact target
confirmation. All scanner exports are imported locally; third-party tools are
not executed automatically. DNS ownership and OS network isolation are not
provided by the CLI. External legacy adapters keep their original explicit
approval requirements.

Example local plan file (change only paths to your own explicitly authorized files):

```json
{
  "project": "clubsnight",
  "environment": "OFF",
  "purpose": "fullstack",
  "steps": [
    {"kind": "dependency", "format": "python", "path": "./requirements.txt"},
    {"kind": "sql-check", "suite": "clubsnight"},
    {"kind": "session-checklist"}
  ]
}
```

```bash
python3 nightshield.py mission-plan plan.json
python3 nightshield.py mission-run plan.json --plan-id REVIEWED_ID --authorized
python3 nightshield.py engine-registry
python3 nightshield.py vault-report clubsnight OFF MISSION_ID --format md
python3 nightshield.py mission-compare clubsnight OFF BASELINE_ID CURRENT_ID
```

Review the printed plan before using its exact ID. For an authorized HEAD add
`--confirm-target EXACT_REVIEWED_URL`. The plan hash binds environment, URL,
task order, local input paths, and time budget; changed scope must be reviewed
again. Individual offline files can change, so record reviewed artifact hashes
separately. The plan executes sequentially with at most 16 distinct steps, one
network request, a 10-second HEAD socket timeout, bounded local import sizes
and a 10–300 second budget checked between tasks (not a hard subprocess wall
timeout). HTTP 429/5xx, SQL regression failure, scope drift or Ctrl+C stop the
remaining tasks. No automatic escalation. Offline-only partial missions may be
resumed with `--resume MISSION_ID` and the same approved plan; completed verified
records are not re-executed. Network mission resume is forbidden. A new
authorized retest plan is required.

Mission steps: `head`, `sql-check`, `har`, `archive`, `dependency`,
`import-report`, `artifact`, `source-review`, `session-review`,
`session-checklist`. Source review is a bounded heuristic, not a vulnerability
validator. Session review imports a sanitized HAR and records header/cookie
observations; the checklist is explicitly NOT_TESTED. Do not use live accounts
or production data for sensitive behavioral testing. SQL uses the matching
project's reviewed original query snapshots in disposable SQLite fixtures;
an optional `"source_root":"../clubsnight-fullstack"` compares the literal
query/bind expressions from the authorized local checkout. Separate missions
for ClubsNight and Swink; demo is generic. Real D1 middleware and live access
control are not exercised by the local SQL suite.

### Evidence and validation

`~/.nightshield/vault/PROJECT/ENVIRONMENT/MISSION_ID/` holds one private atomic
checksum envelope per completed step, a checkpoint, summary and local exports.
POSIX directories and files are owner-only (0700/0600); up to 64 aggregate
records and 2 MiB per mission. No raw traffic, credentials, endpoint paths, or
exploit payloads are retained. SHA-256 detects accidental corruption, not
tampering by the account owner. Export supports JSON, JSONL, Markdown, HTML,
CSV and aggregate-only SARIF (no invented individual findings). PDF is not
included. Cross-engine aggregate counts may overlap; a count decrease does not
prove a fix. S0–S4 map known report severity labels conservatively; S5 is an
internal human-review level and never inferred from a scanner. Unknown or
heuristic indicators are not confirmed vulnerabilities. Use the private
[developer handoff template](docs/finding-report.md) for independently verified
synthetic-account findings and retest results.

Known limitations: the upstream ARTEX executables (BaaRai and Hylix) remain
quarantined and are not integrated or executed. Global retention/rotation,
physical Termux and third-party GUI compatibility, and live D1 regression
are not verified or included. Raw sensitive evidence is excluded rather than
stored or encrypted. No autonomous active scanning, session takeover, or
per-finding exploit validation is provided. This is a scoped defensive
source release, not a claim that all proposed features are complete.

### ARTEX normalized evidence engine

This is an original NightShield offline adapter, not a native ARTEX plugin,
export parser, agent, or upstream executable. The operator supplies only
aggregate severity counts from an authorized, sanitized audit. It accepts
the following exact JSON shape (example counts are synthetic):

```json
{"schema":"nightshield-artex-evidence-v1","counts":{"info":1,"low":2,"high":1}}
```

Save the aggregate to a local file under your control and import:

```bash
python3 nightshield.py import-report artex-evidence-json aggregate.json
```

For the mission workflow, select import-report and the artex-evidence-json
format in menu 14. Registry entry artex-evidence describes the adapter; the
original ARTEX candidates remain quarantined. The parser validates an exact
schema, refuses duplicate/unknown keys, malformed or oversized input,
noninteger/negative counts, and totals above the bounded limit. It stores
only fixed severity counts, marks provenance/scope unverified, and never
invokes ARTEX, a model, a scanner, or a remote endpoint. Labels represent
reported severity, not confirmed vulnerabilities. Use comparable authorized
aggregate reports for retests; investigate individual controls manually
using synthetic accounts. Do not place raw reports or secrets in the schema.

### Development documentation

Agent guidance lives in AGENTS.md, CLAUDE.md and CODEX.md. The core CLI uses
Python 3.9+ and its standard library; run the offline automated test suite
with `python3 -m unittest discover -s tests`. Check the displayed version
with `python3 nightshield.py --version`. Native third-party compatibility
and physical-device support are not implied by passing the suite.


### Copy-ready security observation statement

After a mission, use `python3 nightshield.py vault-statement clubsnight OFF MISSION_ID --control authorization --affected-commit HEX_REVISION --baseline-commit HEX_REVISION --stdout` to produce a private Indonesian letter for manual review and copy into email. Optional `--baseline-mission BASELINE_ID` compares same-project/environment aggregate records. The statement contains checked evidence digests, explicit validation status and retest request; operator-entered commits do not establish attribution. The tool never sends email or publishes evidence.

### Laravel/PHP defensive source audit

Use `python3 nightshield.py php-audit /path/to/authorized/local/project` or select the Laravel/PHP task in a source/fullstack mission. This inspects bounded local PHP/Blade/config/routing files and Composer lock metadata without evaluating PHP, running Artisan, installing dependencies, or reading .env/vendor/credential files. Debug/session/CSRF/raw-query/upload/output patterns are review indicators, not proven vulnerabilities. Existing owner-generated Composer audit JSON may be imported with `composer-audit-import report.json` or a `composer-audit` mission step. It never queries advisory servers or reports package/credential values. Official context: https://laravel.com/docs/deployment ; https://laravel.com/docs/csrf ; https://laravel.com/docs/authorization ; https://www.php.net/manual/en/pdo.prepared-statements.php ; https://getcomposer.org/doc/03-cli.md.

### Terminal Bahasa Indonesia

On a compatible TTY, move with ↑/↓, press Enter to select, Esc to return, and Home/End to jump. Each highlighted option has a purpose/behavior description, including the nested mission, project, environment, tool and report choices. Numeric IDs remain valid; use `python3 nightshield.py --numeric` (or `NIGHTSHIELD_NUMERIC=1`) for basic terminals/pipes. Help and glossary: menu 17 or `python3 nightshield.py help`. Laravel/PHP direct menu 18. Interactive mission plans and progress are in Indonesian; JSON report keys and CLI subcommand names remain stable. File paths, project names where new, final typed YES and exact target confirmation still require explicit input. The arrow picker does not delegate or change safety guards.

### Review ketahanan layanan (offline)

Menu 19 / `python3 nightshield.py resilience-review examples/resilience-summary.json` reads sanitized aggregate telemetry from an authorized health dashboard or exported summary. Schema: integer requests, duration_seconds, status_429, status_5xx, optional waf_blocked; numeric p95_ms; boolean health_ok. Example uses synthetic data only. Report signals STOP_RECOMMENDED on an unhealthy status, any 429, 5xx above the conservative default or p95 >= 1000 ms. These are generic review thresholds, not an SLA. In an approved fullstack/infrastructure mission, supply this report before any optional HEAD; a stop signal prevents later tasks. It does not generate traffic, deploy a firewall rule, perform load/DDoS testing or confirm the effectiveness of mitigation. Production request budget remains one authorized HEAD.
