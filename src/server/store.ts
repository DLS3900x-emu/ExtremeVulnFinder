import { mkdirSync, readFileSync, writeFileSync, existsSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import type { ScanRecord } from '../types.js';

/**
 * Persistent scan store. JSON-per-scan under data/scans so the desktop
 * dashboard survives restarts and reports can be generated offline.
 */
const DATA_DIR = process.env.EVF_DATA_DIR ?? join(process.cwd(), 'data');
const SCAN_DIR = join(DATA_DIR, 'scans');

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
