#!/usr/bin/env node
/**
 * Inline the contents of public/ into src/server/assets.ts.
 *
 * Why: the packaged Windows .exe must be a single self-contained file. Reading
 * the GUI from disk at runtime would require shipping a folder next to the
 * binary. Embedding the three assets (~47 KB) costs nothing and makes the
 * executable trivially distributable.
 *
 * Run: npm run embed:assets
 */
import { readdir, readFile, writeFile } from 'node:fs/promises';
import { join, extname, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const publicDir = join(root, 'public');
const outFile = join(root, 'src', 'server', 'assets.ts');

const TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.json': 'application/json; charset=utf-8',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
};

const entries = await readdir(publicDir, { withFileTypes: true });
const assets = {};
let total = 0;

for (const entry of entries.sort((a, b) => a.name.localeCompare(b.name))) {
  if (!entry.isFile()) continue;
  const type = TYPES[extname(entry.name)];
  if (!type) {
    console.warn(`  ! skipped ${entry.name} (unknown asset type)`);
    continue;
  }
  const body = await readFile(join(publicDir, entry.name), 'utf8');
  total += Buffer.byteLength(body);
  assets[`/${entry.name}`] = { contentType: type, body };
  console.log(`  + /${entry.name}  (${Buffer.byteLength(body)} bytes)`);
}

if (!assets['/index.html']) {
  throw new Error('public/index.html is required: the GUI entry point must be embeddable.');
}

const literal = JSON.stringify(assets, null, 2)
  // Keep the generated file readable and diff-friendly on one string per line.
  .replace(/\\n/g, '\\n');

const source = `/**
 * Embedded GUI assets — GENERATED FILE, DO NOT EDIT.
 * Regenerate with: npm run embed:assets
 *
 * Inlining the console assets makes the packaged .exe a single self-contained
 * binary with no adjacent asset directory.
 */

export interface EmbeddedAsset {
  contentType: string;
  body: string;
}

export const EMBEDDED_ASSETS: Record<string, EmbeddedAsset> = ${literal};

export const EMBEDDED_INDEX = '/index.html';

export function embeddedAssetFor(pathname: string): EmbeddedAsset | undefined {
  return EMBEDDED_ASSETS[pathname] ?? EMBEDDED_ASSETS[EMBEDDED_INDEX];
}
`;

await writeFile(outFile, source);
const rel = relative(root, outFile);
console.log(`\n  embedded ${Object.keys(assets).length} asset(s), ${total} bytes -> ${rel}`);
