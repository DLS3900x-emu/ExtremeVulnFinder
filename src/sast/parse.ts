import { readFileSync, statSync } from 'node:fs';
import { readdir } from 'node:fs/promises';
import { join, relative, resolve } from 'node:path';
import { languageFor, type LanguageSpec } from './languages.js';

export interface SourceFile {
  path: string;
  relPath: string;
  text: string;
  lines: string[];
  language: LanguageSpec;
}

export interface FunctionUnit {
  file: string;
  relPath: string;
  name: string;
  params: string[];
  startLine: number;
  endLine: number;
  bodyLines: string[];
  language: LanguageSpec;
  /** Enclosing class or object name when detectable. */
  owner?: string;
}

const DEFAULT_EXCLUDES = [
  'node_modules',
  '.git',
  'dist',
  'build',
  'target',
  'vendor',
  '__pycache__',
  '.venv',
  'venv',
  'bin',
  'obj',
  '.next',
  'coverage',
];

const MAX_FILES = 3000;

export async function collectFiles(root: string, exclude: string[] = [], maxBytes = 1_500_000): Promise<string[]> {
  const abs = resolve(root);
  const excludes = [...DEFAULT_EXCLUDES, ...exclude];
  const out: string[] = [];

  async function walk(dir: string): Promise<void> {
    if (out.length >= MAX_FILES) return;
    let entries;
    try {
      entries = await readdir(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (out.length >= MAX_FILES) return;
      const full = join(dir, entry.name);
      const rel = relative(abs, full).replaceAll('\\', '/');
      if (excludes.some((ex) => rel === ex || rel.startsWith(ex) || entry.name === ex.replace(/\/$/, ''))) continue;
      if (entry.isDirectory()) {
        await walk(full);
      } else if (entry.isFile()) {
        const lang = languageFor(entry.name);
        if (!lang) continue;
        try {
          if (statSync(full).size > maxBytes) continue;
        } catch {
          continue;
        }
        out.push(full);
      }
    }
  }

  const st = statSync(abs);
  if (st.isFile()) {
    if (languageFor(abs)) return [abs];
    return [];
  }
  await walk(abs);
  return out;
}

export function loadFile(path: string): SourceFile | null {
  const language = languageFor(path);
  if (!language) return null;
  let text: string;
  try {
    text = readFileSync(path, 'utf8');
  } catch {
    return null;
  }
  if (text.includes('\u0000')) return null;
  return {
    path,
    relPath: path,
    text,
    lines: text.split('\n'),
    language,
  };
}

/**
 * Brace-matching body extractor. Skips strings and comments so nested
 * braces inside literals don't corrupt the balance.
 */
function extractBraceBody(lines: string[], startIdx: number, startCol: number): number {
  let depth = 0;
  let seenOpen = false;
  for (let i = startIdx; i < lines.length; i += 1) {
    const line = lines[i];
    let inStr: string | null = null;
    let inLineComment = false;
    let inBlockComment = false;
    for (let c = i === startIdx ? startCol : 0; c < line.length; c += 1) {
      const ch = line[c];
      const next = line[c + 1];
      if (inLineComment) break;
      if (inBlockComment) {
        if (ch === '*' && next === '/') {
          inBlockComment = false;
          c += 1;
        }
        continue;
      }
      if (inStr) {
        if (ch === '\\') {
          c += 1;
        } else if (ch === inStr) {
          inStr = null;
        }
        continue;
      }
      if (ch === '/' && next === '/') {
        inLineComment = true;
        continue;
      }
      if (ch === '/' && next === '*') {
        inBlockComment = true;
        c += 1;
        continue;
      }
      if (ch === '"' || ch === "'" || ch === '`') {
        inStr = ch;
        continue;
      }
      if (ch === '{') {
        depth += 1;
        seenOpen = true;
      } else if (ch === '}') {
        depth -= 1;
        if (seenOpen && depth === 0) return i;
      }
    }
  }
  return Math.min(lines.length - 1, startIdx + 400);
}

function extractIndentBody(lines: string[], startIdx: number, indent: string): number {
  const baseLen = indent.length;
  let last = startIdx;
  for (let i = startIdx + 1; i < lines.length; i += 1) {
    const line = lines[i];
    if (line.trim() === '') continue;
    const lead = line.length - line.trimStart().length;
    if (lead <= baseLen && !line.trimStart().startsWith('#')) break;
    last = i;
  }
  return last;
}


/**
 * Split a parameter list on top-level commas (ignoring commas inside
 * generics/array brackets or default values) and extract the identifier.
 *
 * name-first  : `x`, `$x`, `a int`, `a: i32`, `x = 0`
 * type-first  : `String id`, `int a`, `char *buf`, `final List<A,B> xs`
 */
export function parseParams(raw: string, style: 'name-first' | 'type-first'): string[] {
  const parts: string[] = [];
  let depth = 0;
  let cur = '';
  for (const ch of raw) {
    if (ch === '(' || ch === '<' || ch === '[' || ch === '{') depth += 1;
    if (ch === ')' || ch === '>' || ch === ']' || ch === '}') depth = Math.max(0, depth - 1);
    if (ch === ',' && depth === 0) {
      parts.push(cur);
      cur = '';
    } else {
      cur += ch;
    }
  }
  if (cur.trim()) parts.push(cur);

  const out: string[] = [];
  for (const part of parts) {
    const decl = part.split('=')[0] ?? '';
    let ident = '';
    if (style === 'type-first') {
      // Drop annotations/generics, then the identifier is the last word
      // (`String id` -> id, `char *buf` -> buf, `List<A,B> xs` -> xs).
      const cleaned = decl
        .replace(/\[[^\]]*\]/g, ' ')
        .replace(/<[^>]*>/g, ' ')
        .replace(/@\w+(?:\([^)]*\))?/g, ' ')
        .trim();
      const words = cleaned.split(/[\s*&?]+/).filter(Boolean);
      ident = words.length ? words[words.length - 1] : '';
    } else {
      const first = decl.trim().split(/[:\s]/)[0] ?? '';
      ident = first;
    }
    ident = ident.replace(/^\$/, '').replace(/^\.\.\./, '').trim();
    if (!ident || ident === 'self' || ident === 'this' || ident === 'cls') continue;
    if (!/^[A-Za-z_]\w*$/.test(ident)) continue;
    if (out.includes(ident)) continue;
    out.push(ident);
  }
  return out;
}

export function parseFunctions(file: SourceFile): FunctionUnit[] {
  const units: FunctionUnit[] = [];
  const { lines, language } = file;
  const seen = new Set<string>();

  // Track the enclosing class for owner attribution (braced languages only).
  let currentClass: string | undefined;
  const classRe = /\b(?:class|struct|interface|object)\s+([A-Za-z_]\w*)/;

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const classMatch = classRe.exec(line);
    if (classMatch) currentClass = classMatch[1];

    for (const pattern of language.functionPatterns) {
      const match = pattern.exec(line);
      if (!match || !match.groups?.name) continue;
      const name = match.groups.name;
      if (!name || ['if', 'for', 'while', 'switch', 'catch', 'return', 'else', 'do', 'try'].includes(name)) continue;
      const paramsRaw = match.groups.params ?? '';
      if (paramsRaw.length > 600) continue;

      const key = `${name}:${i}`;
      if (seen.has(key)) continue;
      seen.add(key);

      let endIdx: number;
      if (language.body === 'indent') {
        const indent = /^\s*/.exec(line)?.[0] ?? '';
        endIdx = extractIndentBody(lines, i, indent);
      } else {
        endIdx = extractBraceBody(lines, i, Math.max(0, line.indexOf('{')));
      }
      const bodyLines = lines.slice(i, endIdx + 1);
      const params = parseParams(paramsRaw, language.paramsStyle ?? 'name-first');

      units.push({
        file: file.path,
        relPath: file.relPath,
        name,
        params,
        startLine: i + 1,
        endLine: endIdx + 1,
        bodyLines,
        language,
        owner: currentClass,
      });
      break;
    }
  }
  return units;
}

export interface IndexedProject {
  files: SourceFile[];
  functions: FunctionUnit[];
  byName: Map<string, FunctionUnit[]>;
  callGraph: Map<string, Set<string>>;
  callers: Map<string, Set<string>>;
}

/** Build a project index with a name-resolved call graph. */
export function indexProject(files: SourceFile[]): IndexedProject {
  const functions: FunctionUnit[] = [];
  for (const f of files) functions.push(...parseFunctions(f));

  const byName = new Map<string, FunctionUnit[]>();
  for (const fn of functions) {
    const bucket = byName.get(fn.name) ?? [];
    bucket.push(fn);
    byName.set(fn.name, bucket);
  }

  // Call edges: any `name(` occurrence inside a body resolves to candidate fns.
  const callGraph = new Map<string, Set<string>>();
  const callers = new Map<string, Set<string>>();
  const names = [...byName.keys()];
  const callRe = new RegExp(`(?:^|[^\\w$.])(?:this\\.|self\\.|\\$this->|\\w+\\.|\\w+::)?(${names.map((n) => n.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|')})\\s*\\(`, 'g');

  for (const fn of functions) {
    const id = functionId(fn);
    const joined = fn.bodyLines.join('\n');
    const edges = new Set<string>();
    let m: RegExpExecArray | null;
    callRe.lastIndex = 0;
    while ((m = callRe.exec(joined))) {
      const calleeName = m[1];
      if (calleeName === fn.name) continue;
      const candidates = byName.get(calleeName) ?? [];
      // Resolve in priority order so a call never leaps across languages:
      //  1. same file + same language
      //  2. same language anywhere in the project
      //  3. (only if the file's language has no definition) nothing
      const sameLang = candidates.filter((t) => t.language.id === fn.language.id);
      const sameFile = sameLang.filter((t) => t.relPath === fn.relPath);
      const targets = sameFile.length > 0 ? sameFile : sameLang;
      if (targets.length === 0) continue;
      for (const t of targets) {
        const tid = functionId(t);
        edges.add(tid);
        const back = callers.get(tid) ?? new Set<string>();
        back.add(id);
        callers.set(tid, back);
      }
    }
    callGraph.set(id, edges);
  }

  return { files, functions, byName, callGraph, callers };
}

function idOfRef(fn: FunctionUnit): string {
  return `${fn.relPath}:${fn.name}:${fn.startLine}`;
}

export const functionId = idOfRef;
