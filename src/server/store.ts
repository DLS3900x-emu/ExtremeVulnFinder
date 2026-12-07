import { mkdirSync, readFileSync, writeFileSync, existsSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import type { ScanRecord } from '../types.js';

/**
 * Resolve the writable data directory.
 *
 * Packaged binaries must never write next to themselves: an .exe launched from
 * `C:\\Program Files` or a read-only share would fail, and it would also write
 * into the pkg snapshot virtual filesystem. In that environment we use the OS
 * per-user application data directory instead.
 *
 * Precedence: EVF_DATA_DIR → per-user app data (packaged) → ./data (source run).
 */
function resolveDataDir(): string {
  const override = process.env.EVF_DATA_DIR;
  if (override) return override;

  const packaged = typeof (process as unknown as { pkg?: unknown }).pkg !== 'undefined';
  if (packaged) {
    const home = process.env.LOCALAPPDATA ?? process.env.APPDATA ?? process.env.HOME ?? process.cwd();
    const vendor = process.platform === 'win32' ? 'ExtremeVulnFinder' : '.extremevulnfinder';
    return join(home, vendor, 'data');
  }
  return join(process.cwd(), 'data');
}

/**
 * Persistent scan store. JSON-per-scan under data/scans so the dashboard
 * survives restarts and reports can be generated offline.
 */
const DATA_DIR = resolveDataDir();
const SCAN_DIR = join(DATA_DIR, 'scans');
export const DATA_LOCATION = DATA_DIR;

function ensureDirs(): void {
  mkdirSync(SCAN_DIR, { recursive: true });
}

export class ScanStore {
  private cache = new Map<string, ScanRecord>();

  constructor() {
    ensureDirs();
    this.loadFromDisk();
  }

  private loadFromDisk(): void {
    try {
      for (const file of readdirSync(SCAN_DIR)) {
        if (!file.endsWith('.json')) continue;
        try {
          const raw = readFileSync(join(SCAN_DIR, file), 'utf8');
          const rec = JSON.parse(raw) as ScanRecord;
          if (rec.id) this.cache.set(rec.id, rec);
        } catch {
          /* skip corrupt */
        }
      }
    } catch {
      /* dir missing */
    }
  }

  save(record: ScanRecord): void {
    this.cache.set(record.id, record);
    ensureDirs();
    try {
      writeFileSync(join(SCAN_DIR, `${record.id}.json`), JSON.stringify(record, null, 2));
    } catch {
      /* best-effort persistence */
    }
  }

  get(id: string): ScanRecord | undefined {
    return this.cache.get(id);
  }

  list(): ScanRecord[] {
    return [...this.cache.values()].sort((a, b) => (a.startedAt < b.startedAt ? 1 : -1));
  }

  delete(id: string): boolean {
    this.cache.delete(id);
    const p = join(SCAN_DIR, `${id}.json`);
    if (existsSync(p)) {
      try {
        writeFileSync(p, '');
      } catch {
        /* ignore */
      }
    }
    return true;
  }
}
