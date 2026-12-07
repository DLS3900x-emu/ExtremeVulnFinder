#!/usr/bin/env node
/**
 * ExtremeVulnFinder CLI — for CI pipelines and scripted assessments.
 *
 *   evf web  https://target --authorized --by "Engagement 2026-01" --aggressive
 *   evf code ./src --min-severity high --sarif out.sarif
 *   evf serve --port 4310
 */
import { writeFileSync } from 'node:fs';
import type { EngineEvent, ScanRecord, Severity } from './types.js';
import { SEVERITY_ORDER } from './types.js';
import { createWebScan, runWebScan } from './web/engine.js';
import { createCodeScan, runCodeScan } from './sast/engine.js';
import { toJson, toMarkdown, toSarif } from './server/report.js';
import { AUTHORIZATION_BANNER } from './util/authorization.js';

interface Args {
  command: string;
  target?: string;
  flags: Map<string, string | boolean>;
}

function parseArgs(argv: string[]): Args {
  const [command = 'help', ...rest] = argv;
  let target: string | undefined;
  const flags = new Map<string, string | boolean>();
  for (let i = 0; i < rest.length; i += 1) {
    const tok = rest[i];
    if (tok.startsWith('--')) {
      const key = tok.slice(2);
      const next = rest[i + 1];
      if (next && !next.startsWith('--')) {
        flags.set(key, next);
        i += 1;
      } else {
        flags.set(key, true);
      }
    } else if (!target) {
      target = tok;
    }
  }
  return { command, target, flags };
}

const C = {
  reset: '\u001b[0m',
  dim: '\u001b[2m',
  bold: '\u001b[1m',
  red: '\u001b[31m',
  orange: '\u001b[38;5;208m',
  yellow: '\u001b[33m',
  green: '\u001b[32m',
  blue: '\u001b[34m',
  cyan: '\u001b[36m',
  mag: '\u001b[35m',
};

function colorize(severity: Severity, text: string): string {
  const map: Record<Severity, string> = { critical: C.red, high: C.orange, medium: C.yellow, low: C.green, info: C.blue };
  return `${map[severity]}${text}${C.reset}`;
}

function banner(): void {
  console.log(`${C.cyan}${C.bold}
  ███████╗██╗  ██╗████████╗██████╗ ███████╗███╗   ███╗███████╗
  ██╔════╝╚██╗██╔╝╚══██╔══╝██╔══██╗██╔════╝████╗ ████║██╔════╝
  █████╗   ╚███╔╝    ██║   ██████╔╝█████╗  ██╔████╔██║█████╗
  ██╔══╝   ██╔██╗    ██║   ██╔══██╗██╔══╝  ██║╚██╔╝██║██╔══╝
  ███████╗██╔╝ ██╗   ██║   ██║  ██║███████╗██║ ╚═╝ ██║███████╗
  ╚══════╝╚═╝  ╚═╝   ╚═╝   ╚═╝  ╚═╝╚══════╝╚═╝     ╚═╝╚══════╝
  ${C.mag}V U L N   F I N D E R${C.reset}${C.dim}  · autonomous security intelligence · v1.0.0${C.reset}
`);
}

function printFindings(record: ScanRecord, minSeverity: Severity): number {
  const threshold = SEVERITY_ORDER[minSeverity];
  const shown = record.findings.filter((f) => SEVERITY_ORDER[f.severity] <= threshold);
  console.log(`\n${C.bold}Findings (${shown.length}/${record.findings.length})${C.reset}\n`);
  if (shown.length === 0) {
    console.log(`${C.green}  No findings at or above "${minSeverity}".${C.reset}\n`);
    return 0;
  }
  for (const f of shown) {
    const loc = f.location ? `${f.location.file}:${f.location.line}` : f.target;
    console.log(`${colorize(f.severity, `[${f.severity.toUpperCase().padEnd(8)}]`)} ${C.bold}${f.title}${C.reset}`);
    console.log(`   ${C.dim}CVSS ${f.cvss} · ${f.confidence} · ${f.module}${f.cwe ? ` · ${f.cwe}` : ''}${C.reset}`);
    console.log(`   ${C.dim}${loc}${C.reset}`);
    if (f.flow && f.flow.length > 2) {
      console.log(`   ${C.dim}flow: ${f.flow.map((s) => `${s.file.split('/').pop()}:${s.line}`).join(' → ')}${C.reset}`);
    }
    console.log('');
  }
  return shown.length;
}

export async function runCli(argv: string[] = process.argv.slice(2)): Promise<number> {
  const args = parseArgs(argv);
  const noColor = args.flags.has('no-color');
  if (noColor) for (const k of Object.keys(C)) (C as Record<string, string>)[k] = '';

  if (args.command === 'help' || args.command === '--help' || args.command === '-h') {
    banner();
    console.log(`Usage:
  evf web <url>   [--authorized] [--by name] [--depth 2] [--aggressive]
                  [--min-severity low] [--json out.json] [--md out.md] [--sarif out.sarif]
  evf code <path> [--min-severity low] [--json out.json] [--md out.md] [--sarif out.sarif]
  evf serve       [--port 4310]

Authorization: local targets (localhost/127.0.0.1) are allowed by default.
External targets REQUIRE --authorized and should include --by for the audit trail.

Exit codes: 0 = no findings at/above --min-severity, 1 = findings present, 2 = error.
`);
    return 0;
  }

  if (args.command === 'serve') {
    // The console is started by the entry point (main.ts) so the packaged
    // binary can launch the GUI without a CommonJS dynamic import.
    const port = args.flags.get('port');
    if (typeof port === 'string') process.env.PORT = port;
    const { startServer } = await import('./server/app.js');
    startServer();
    return 0;
  }

  if (args.command !== 'web' && args.command !== 'code') {
    console.error(`Unknown command "${args.command}". Run "evf help".`);
    return 2;
  }
  if (!args.target) {
    console.error('A target is required.');
    return 2;
  }

  const minSeverity = (String(args.flags.get('min-severity') ?? 'low') as Severity);
  const authorized = args.flags.has('authorized');
  const authorizedBy = typeof args.flags.get('by') === 'string' ? String(args.flags.get('by')) : undefined;

  banner();
  const timer = setInterval(() => {
    const spent = Math.round(process.uptime());
    process.stdout.write(`\r${C.dim}elapsed ${spent}s…${C.reset}   `);
  }, 1000);

  const onEvent = (ev: EngineEvent): void => {
    if (ev.type === 'progress') {
      const p = ev.payload as { phase: string; percent: number; message: string };
      process.stdout.write(`\r${C.dim}[${String(p.percent).padStart(3)}%] ${p.phase.padEnd(11)} ${p.message.slice(0, 90).padEnd(90)}${C.reset}`);
    } else if (ev.type === 'log') {
      const p = ev.payload as { level: string; message: string };
      if (p.level === 'finding') return;
    }
  };

  let record: ScanRecord;
  try {
    if (args.command === 'web') {
      record = createWebScan({
        target: args.target,
        authorized,
        authorizedBy,
        depth: Number(args.flags.get('depth') ?? 2),
        aggressive: args.flags.has('aggressive'),
        concurrency: Number(args.flags.get('concurrency') ?? 6),
        maxRequests: Number(args.flags.get('max-requests') ?? 900),
      });
      record = await runWebScan(record, { emit: onEvent }, () => false);
    } else {
      record = createCodeScan({ target: args.target, authorized: true, authorizedBy }, authorizedBy);
      record = await runCodeScan(record, { emit: onEvent }, () => false);
    }
  } catch (err) {
    clearInterval(timer);
    console.error(`\n${C.red}${(err as Error).message}${C.reset}`);
    return 2;
  }
  clearInterval(timer);
  process.stdout.write('\r' + ' '.repeat(120) + '\r');

  if (record.status === 'failed') {
    console.error(`${C.red}Scan failed: ${record.error}${C.reset}`);
    return 2;
  }

  const s = record.progress.stats;
  console.log(`${C.dim}target ${record.target} · ${s.requests} requests · ${s.endpointsTested} endpoints · ${record.findings.length} findings${C.reset}`);
  const shown = printFindings(record, minSeverity);

  const outputs: Array<[string, string | undefined]> = [
    ['json', typeof args.flags.get('json') === 'string' ? String(args.flags.get('json')) : undefined],
    ['md', typeof args.flags.get('md') === 'string' ? String(args.flags.get('md')) : undefined],
    ['sarif', typeof args.flags.get('sarif') === 'string' ? String(args.flags.get('sarif')) : undefined],
  ];
  for (const [fmt, out] of outputs) {
    if (!out) continue;
    const content = fmt === 'json' ? toJson(record) : fmt === 'md' ? toMarkdown(record) : toSarif(record);
    writeFileSync(out, content);
    console.log(`${C.green}✓${C.reset} wrote ${fmt} report → ${out}`);
  }

  if (record.findings.some((f) => f.severity === 'critical')) {
    console.log(`\n${C.mag}${AUTHORIZATION_BANNER.split('\n')[0]}${C.reset}`);
  }
  return shown > 0 ? 1 : 0;
}

// Preserve `node dist/src/cli.js …` as a working entry point while letting
// main.ts import runCli without triggering a scan.
const isDirectRun =
  typeof require !== 'undefined' && typeof module !== 'undefined'
    ? require.main === module
    : process.argv[1] !== undefined && process.argv[1].endsWith('cli.js');

if (isDirectRun) {
  runCli()
    .then((code) => process.exit(code))
    .catch((err) => {
      console.error(err);
      process.exit(2);
    });
}
