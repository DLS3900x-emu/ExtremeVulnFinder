# ExtremeVulnFinder

**Autonomous attack-surface intelligence for web applications and complex codebases.**

> PROPRIETARY AND CONFIDENTIAL — Copyright (c) 2026 ExtremeVulnFinder. All rights reserved.
> See [LICENSE](LICENSE). Internal commercial use only.

ExtremeVulnFinder is a self-driving vulnerability assessment platform. Point it at a running
web application or a multi-language source tree and it drives the entire pipeline itself —
reconnaissance, surface mapping, hypothesis generation, exploitation confirmation, taint
propagation and report generation — with no human in the loop.

---

## What it does

| Domain | Capability |
|---|---|
| **Live web targets** | Fingerprinting, header/CSP posture, exposure discovery (`.env`, backups, VCS, debug consoles), BFS crawl, high-signal path fuzzing with soft-404 suppression, reflective-parameter seeding |
| **Injection testing** | Error/time/boolean SQLi, reflected XSS, SSTI (canary-evaluated, not pattern-matched), OS command injection — all confirmed with test-control differentials |
| **Access & transport** | CORS reflection with credential leakage, path traversal, open redirect, CSRF token analysis, TLS/HTTP-only detection |
| **Complex code** | Interprocedural taint analysis across **JavaScript, TypeScript, Python, PHP, Java, C#, Go, Rust, C and C++** with full source→propagator→sink flow reconstruction |
| **Secrets & crypto** | Entropy-aware secret detection (AWS, Stripe, GitHub, private keys, DB URLs), weak hashing and insecure randomness |

### Interprocedural taint — the core of it

Nothing here is line-based regex matching. ExtremeVulnFinder builds a real function index and
call graph for the project, then walks it as a worklist of taint states:

```
source  app.js:12     const id = req.query.id;
prop    app.js:17     return buildQuery(id);
prop    app.js:26     const sql = `SELECT ... ${query}`;
sink    app.js:28     return db.query(sql);
```

Every finding carries the reconstructed dataflow, the exact evidence, a CVSS score, CWE
mapping, confidence level and remediation guidance.

Design guarantees that are enforced by tests:

- **Template interpolation is preserved.** `` `... ${userInput}` `` and `f"...{userInput}"` survive
  string stripping, so interpolation-based injection is caught (naive stripping misses it in
  every template language).
- **Sanitizers break the chain.** `parseInt`, `int()`, `htmlspecialchars`, `basename`,
  `realpath`, `encodeURIComponent` etc. terminate propagation — no false positives on
  correctly-escaped twins.
- **Parameterised queries are never reported.** `?`/`$1`/`:name` placeholders and
  `setString()` bindings are recognised as safe, including cases where the SQL text itself
  contains a colon.
- **Typed parameter lists resolve to the identifier.** Java/C#/C/C++ signatures such as
  `String id`, `char *buf` and `List<Map<String,Integer>> rows` yield `id`, `buf` and `rows`.
- **Calls never cross language boundaries.** A `buildQuery` in `app.js` can never link to
  `buildQuery` in `AdminService.java`; resolution prefers same-file, then same-language.

---

## Windows executable

Every tagged release ships `ExtremeVulnFinder.exe` — a single self-contained
binary. No Node.js install, no adjacent asset folder, no installer.

```
ExtremeVulnFinder.exe                 # launch the console UI (http://localhost:4310)
ExtremeVulnFinder.exe serve --port 4310
ExtremeVulnFinder.exe code .\src --min-severity high --sarif out.sarif
ExtremeVulnFinder.exe web http://127.0.0.1:4300 --aggressive
ExtremeVulnFinder.exe help
```

The GUI is compiled into the executable, so it works from a USB stick or a locked-down
jump host. Scan history and reports are written to the per-user application data
directory (`%LOCALAPPDATA%\ExtremeVulnFinder\data`); override with `EVF_DATA_DIR`.

The binary is built on a Windows runner in CI (`.github/workflows/release.yml`) because
`pkg` embeds a platform-specific Node.js base binary. To cut a release:

```bash
git tag v1.0.0 && git push origin v1.0.0     # builds + publishes the .exe
```

Local packaging, if you are on Windows:

```bash
npm run embed:assets      # inline the GUI into src/server/assets.ts
npm run package:win       # -> release/ExtremeVulnFinder.exe
```

## Quick start

```bash
npm install
npm run build

# 1. Launch the console (GUI) → http://localhost:4310
npm start

# 2. Start the deliberately vulnerable demo target on :4300
npm run demo

# 3. Scan it — from the GUI, or from the CLI:
npm run scan:demo
```

### CLI

```bash
# Web assessment
node dist/src/cli.js web http://127.0.0.1:4300 --aggressive --json out.json --sarif out.sarif

# Code assessment
node dist/src/cli.js code ./demo/vulnerable-code --min-severity high --md report.md --sarif out.sarif

# Console server
node dist/src/cli.js serve --port 4310
```

| Flag | Meaning |
|---|---|
| `--authorized --by "name"` | Required for non-local targets; records who attested to permission |
| `--aggressive` | Enable the full payload matrix (default: conservative) |
| `--depth N` | Crawl depth (default 2) |
| `--min-severity` | Only report at/above this level |
| `--json/--md/--sarif` | Write machine or human reports |
| `--no-color` | Plain output for CI logs |

**Exit codes:** `0` no findings at/above threshold · `1` findings present · `2` error or
authorization refusal. Ready for any CI gate as-is.

---

## Authorization gate

Scanning systems you do not own is illegal in most jurisdictions. ExtremeVulnFinder is built
with a hard gate rather than a warning:

- `localhost`, `127.0.0.1` and `::1` are permitted by default (that is the demo).
- Any other host is **refused** unless `authorized: true` is supplied, and the attestation is
  stored with the scan record for audit.
- The scanner never leaves the origin scope recorded at authorization time.

This is intentional product behaviour, not a limitation to be removed.

---

## Console (GUI)

A dark, desktop-style operations console served from the same process:

- **Dashboard** — KPI tiles, severity distribution, 30-day timeline, recent scans with risk scores
- **New Scan** — web/code modes, live SSE console, phase progress, discovered surface as it lands
- **Findings** — filterable by severity/module/confidence; detail pane with dataflow rail, raw
  evidence, CVSS/CWE/OWASP, remediation
- **Analytics** — findings by module and target, severity mix
- **Reports** — JSON / Markdown / SARIF 2.1.0 export (SARIF loads straight into GitHub Code
  Scanning and most SAST dashboards)

Scans run server-side and stream progress over Server-Sent Events, so closing the tab does not
interrupt an assessment — reconnect and the backlog replays.

---

## Architecture

```
src/
├── types.ts              Shared domain model (Finding, ScanRecord, EngineEvent…)
├── util/                 Core helpers, URL/scope handling, authorization policy
├── web/
│   ├── http.ts           Scope-aware client: budgets, rate limiting, timeouts
│   ├── recon.ts          Fingerprint, security headers, exposure signatures
│   ├── crawler.ts        BFS crawl with form/param extraction
│   ├── wordlist.ts       High-signal discovery paths + parametric seeds
│   ├── probes/           Injection + web attacks (differential confirmed)
│   └── engine.ts         Orchestrator: recon → crawl → discover → probe → correlate
├── sast/
│   ├── languages.ts      Per-language grammars: sources, sanitizers, sinks
│   ├── parse.ts          Function extraction, param parsing, call graph
│   ├── taint.ts          Worklist interprocedural taint, secrets, crypto
│   └── engine.ts         Code scan orchestration
├── server/               HTTP API, SSE stream, scan store, reports, stats
│   └── assets.ts         GUI inlined into the binary (generated)
├── cli.ts                CI-oriented command line interface
├── serve.ts              `npm start` console bootstrap
└── main.ts               packaged-binary dispatcher (GUI + CLI)
```

Both engines share one event model. A scan is a pure function of its config that emits
`progress | log | finding | surface | done | error` events, which is what makes the CLI, the
GUI and the API produce byte-identical results.

API surface:

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/health` | Liveness + version |
| `GET` | `/api/stats` | Aggregated portfolio statistics |
| `GET` | `/api/scans` | Scan history |
| `POST` | `/api/scans` | Start a scan |
| `GET` | `/api/scans/:id` | Full scan record |
| `POST` | `/api/scans/:id/stop` | Cancel a running scan |
| `GET` | `/api/scans/:id/report?format=json\|md\|sarif&download=1` | Export |
| `GET` | `/api/stream[/:id]` | SSE live feed (replay + keep-alive) |

## Tests

```bash
npm test
```

25 tests cover scope/authorization enforcement, URL parsing, concurrency limits, call-graph
resolution, template-interpolation taint, sanitizer termination, parameterised-query
suppression, typed parameter extraction, cross-language isolation, secret/crypto scanning and
end-to-end scan integrity.

## Notes

- Reports and scan history are persisted as JSON under `data/scans/` (git-ignored). Set
  `EVF_DATA_DIR` to relocate.
- The demo corpus contains fake provider-format credentials for detection purposes only.
- Built for Node 20+ (ESM). Tuned for a 2-vCPU box: concurrency stays ≤ 8 by default.
