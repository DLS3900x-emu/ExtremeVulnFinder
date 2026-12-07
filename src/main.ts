/**
 * ExtremeVulnFinder — packaged binary entry point.
 *
 * The Windows `.exe` (and Linux binary) is a single file with no CLI wrapper
 * script, so this module owns three behaviours:
 *
 *   1. `evf.exe` with no arguments  → boot the console GUI (double-click friendly)
 *   2. `evf.exe serve`              → boot the console GUI explicitly
 *   3. `evf.exe web|code …`         → run the assessment CLI
 *
 * It stays dependency-free and synchronous at the top level so it survives
 * `pkg`'s snapshot packaging.
 */
import { runCli } from './cli.js';
import { startServer } from './server/app.js';

const args = process.argv.slice(2);
const first = args[0];

const GUI_COMMANDS = new Set(['serve', 'gui', 'console', 'ui', '--gui']);
const WANTS_GUI = args.length === 0 || (first !== undefined && GUI_COMMANDS.has(first));

if (WANTS_GUI) {
  // `--port` / `PORT` are honoured by the server module itself.
  const portFlag = args.indexOf('--port');
  if (portFlag !== -1 && args[portFlag + 1]) {
    process.env.PORT = args[portFlag + 1];
  }

  console.log('');
  console.log('  ExtremeVulnFinder — autonomous vulnerability assessment');
  console.log('  Proprietary software. Authorized security testing only.');
  console.log('');
  startServer();

  const port = Number(process.env.PORT ?? 4310);
  setTimeout(() => {
    console.log(`  Console:  http://localhost:${port}`);
    console.log('  Press Ctrl+C to stop.');
    console.log('');
  }, 50);
} else {
  // Everything else is an assessment command; `runCli` handles help/errors and
  // returns the process exit code (0 = clean, 1 = findings, 2 = error).
  void runCli(args).then((code) => process.exit(code));
}
