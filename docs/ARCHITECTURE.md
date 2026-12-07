# Architecture — ExtremeVulnFinder v1

Proprietary and confidential. This document describes the internal design of the assessment
engine for maintainers.

---

## 1. Design principles

1. **One event model, three frontends.** A scan is a function
   `(ScanConfig) → ScanRecord` that emits `EngineEvent`s. The CLI, HTTP API and GUI are all
   thin adapters over that, so they can never disagree about results.
2. **Evidence over heuristics.** Every injection finding is confirmed with a test-control
   differential (does the safe control behave differently?). Every taint finding has a
   reconstructed flow. Nothing ships on a bare regex match.
3. **Cancellation is first-class.** Both engines take a `shouldStop()` callback checked at every
   await point, so the API can abort a scan cleanly without leaking sockets.
4. **Safety is structural.** Authorization is decided once, at scan creation, and every request
   passes through the `Scope` object. There is no path that bypasses it.

## 2. Domain model (`src/types.ts`)

```
Finding
├── id, scanId, module          stable identity + which engine produced it
├── title, description, remediation
├── severity (critical|high|medium|low|info), cvss, cwe, owasp
├── confidence (confirmed|firm|tentative)
├── location { file, line, column, snippet }      code findings
├── target                                        web findings
├── flow: FlowStep[]                              source → propagator* → sink
├── evidence { request?, response?, payload?, note? }
└── dedupeKey                                     per-scan uniqueness
```

`dedupeKey` is the contract that prevents duplicate findings: it is composed of
`module:discriminator:origin`. For web findings the origin is the normalized *pathname*, not the
full URL, so the same endpoint discovered by both the crawler and the wordlist scanner collapses
into one finding.

## 3. Web engine

### 3.1 Pipeline (`src/web/engine.ts`)

```
authorize(target) → recon → crawl → wordlist discovery → parametric seeds → probe lanes → correlate
```

Discovery and probing run concurrently under a shared `Semaphore` (default 6, hard-capped at 8)
and a shared request budget (`maxRequests`). The budget matters: an autonomous scanner that can
run unbounded is a denial-of-service tool.

### 3.2 Scope and budgets (`src/util/url.ts`, `src/web/http.ts`)

`Scope` holds the origin, an optional set of wildcard host patterns, and the normalization
rules. Every URL is normalized (fragment stripped, query sorted, default port removed) before it
is either requested or used as a dedupe key. `inScope` rejects scheme tricks, foreign hosts and
lookalike suffixes (`company.com.evil.io`). `HttpClient` layers on a token-bucket rate limiter, a
per-request timeout, and a global request counter.

### 3.3 Soft-404 suppression

Path fuzzing is useless without it: a server that returns 200 with a generic page for every
path would otherwise produce hundreds of false "discovered" endpoints. The engine first samples
several random non-existent paths, computes a response signature (status + normalized body
length bucket + title), and treats any candidate matching that signature as non-existent.

### 3.4 Confirmation strategy

| Probe | Confirmation |
|---|---|
| SQLi | DB error signature, or timing differential vs. a safe control, or boolean true/false body divergence |
| XSS | Payload reflected unencoded **and** a benign control reflects encoded/escaped |
| SSTI | Arithmetic canary (`{{a*b}}`, `${a*b}`) is *evaluated* by the server, not merely reflected |
| Cmd injection | Output marker or timing differential vs. control |
| CORS | `Access-Control-Allow-Origin` reflects the attacker origin **and** credentials are allowed |
| Traversal | Known file signature (`root:x:0:0`) returned |
| CSRF | POST form with no token field, corroborated by cookie absence |

The control request is what separates "firm" from "tentative": if the control behaves the same as
the payload, the finding is suppressed.

## 4. SAST engine

### 4.1 Parsing (`src/sast/parse.ts`)

Functions are extracted per language using brace matching (or indentation for Python), yielding
`FunctionUnit { name, params, startLine, endLine, bodyLines, language, owner }`.

Parameter extraction has two styles:

- **name-first** (JS/TS, Python, PHP, Go, Rust): first token before `:`, `=`, or whitespace.
- **type-first** (Java, C#, C, C/C++): the identifier is the last word after stripping generics,
  array suffixes, annotations, pointers and qualifiers — so `final List<Map<String,Integer>> rows`
  yields `rows`.

Commas are split respecting nesting depth, so generic type arguments do not fracture a parameter
list.

### 4.2 Call graph

Edges are resolved in priority order: **same file → same language → nothing**. A call is never
allowed to resolve to a function written in another language, which is what keeps a JS
`buildQuery` from being linked to a Java `buildQuery`. Unresolved calls are treated as opaque
(they neither propagate nor terminate taint).

Cross-file resolution within a language is enabled, so genuinely multi-file projects propagate
taint through utilities and service layers.

### 4.3 Taint algorithm (`src/sast/taint.ts`)

A worklist of `{ fn, taintedParams, depth, path }` seeded from:

1. **Entrypoints** — functions that both accept parameters and look externally reachable:
   handler-like names (`handle*`, `route*`, `login`, `search`, `upload`, `exec`, …), or public
   methods in Java/C#, or exported functions. A sink is no longer required in the same function —
   that was the bug that made Java look clean.
2. **Local sources** — request objects (`req.query`, `request.args`, `$_GET`, `HttpServletRequest`
   accessors, `r.URL.Query()`, …) appearing directly in a function body.

Within each function, a forward line walk maintains:

- `tainted` — set of variable names currently carrying taint
- `sanitized` — variables neutralised by a sanitizer call or a safe cast
- propagation through assignments (including destructuring and template interpolation)
- call-site propagation: for each outgoing edge, the tainted actual arguments map to the
  callee's parameters, which are pushed back onto the worklist

A `visited` map keyed by function id stores the best (lowest) depth reached; recursion is bounded
by `maxDepth`. Taint only fires at a sink when the sink's argument references a tainted variable —
a sink with no tainted input is not a finding.

### 4.4 String handling

The single most important detail: before matching sinks and sources, strings are stripped **but
interpolations are preserved**. A character scanner replaces the literal parts of template
literals / f-strings / double-quoted strings while keeping `${…}` and `{…}` expressions intact.
Without this, every template-literal SQL injection in JS and every f-string injection in Python
disappears. It also strips the false-positive class where a *safe* string merely contains a colon.

### 4.5 Parameterised-query suppression

`looksPrepared` inspects only the argument region of the call and requires either:

- a positional placeholder (`?` followed by `,`, `)` or an array),
- a numbered placeholder (`$1`),
- a named placeholder **inside a quoted SQL string** (`:name`), or
- an explicit binding call (`setString`, `setInt`, `setParameter`, `params:`).

The quoting requirement exists because `"SELECT * FROM t WHERE id = " + v` contains `: ` and a
naive `/:\w+/` would classify every concatenation as parameterised. This was a real
false-negative-producing bug found by the test suite.

## 5. Server (`src/server`)

- `app.ts` — `node:http`, zero dependencies. Routes API, SSE and static files; SPA fallback to
  `index.html`. Binds `0.0.0.0` so it works behind the workspace preview proxy.
- `store.ts` — one JSON file per scan under `data/scans/<id>.json`, loaded on boot; survives
  restarts without a database.
- `report.ts` — `toJson`, `toMarkdown` (executive summary + per-finding dataflow and evidence),
  `toSarif` (2.1.0 with rules, physical locations and code flows).
- `stats.ts` — portfolio aggregation: severity mix, module breakdown, per-target counts, 30-day
  timeline.

SSE keeps a per-scan event log so a late subscriber replays history before receiving live
events, and a periodic comment frame keeps intermediaries from closing the connection.

## 6. Known limitations / next steps

- Bytecode and minified bundles are not de-obfuscated before analysis.
- Taint is flow-sensitive within a function and context-insensitive across calls: a callee is
  analysed with any tainted parameter, not with the exact call-site context.
- No authenticated web scanning yet (cookie/header injection is plumbed through
  `ScanConfig` but not surfaced in the GUI).
- Native plugin contract for Go/Rust/C++ modules is designed but unimplemented; the engine
  currently runs everything in TypeScript.
