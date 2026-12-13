import { constants } from 'node:fs';
import fs from 'node:fs/promises';
import path from 'node:path';
import { reject } from './errors.js';
import { readSafe, safePath } from './fsSafe.js';
import type { Entry } from './schemas.js';

/**
 * Storage/delivery abstraction for signed context releases and packages.
 * External or proprietary cloud transports implement this interface outside open core.
 */
export interface Transport {
  listReleases(): Promise<{ releases: { sha256: string; bytes: Buffer }[]; complete: boolean }>;
  probe(entry: Entry): Promise<void>;
  readPackage(entry: Entry): Promise<{ manifest: Buffer; snapshot: Buffer }>;
}

/**
 * Hardened local filesystem transport storing releases under `releases/`
 * and content-addressed packages under `packages/sha256-<hash>/`.
 */
export class LocalTransport implements Transport {
  constructor(readonly root: string) {}

  async listReleases(): Promise<{ releases: { sha256: string; bytes: Buffer }[]; complete: boolean }> {
    const dir = path.join(this.root, 'releases');
    await safePath(dir, 'directory');
    const releases: { sha256: string; bytes: Buffer }[] = [];
    for (const name of (await fs.readdir(dir)).sort()) {
      if (!/^sha256-[a-f0-9]{64}\.json$/.test(name)) {
        reject('UNKNOWN_CATALOG_ENTRY');
      }
      releases.push({
        sha256: name.slice(7, -5),
        bytes: await readSafe(path.join(dir, name), 1024 * 1024),
      });
    }
    return { releases, complete: true };
  }

  packageDir(entry: Pick<Entry, 'manifest_sha256'>): string {
    return path.join(this.root, 'packages', `sha256-${entry.manifest_sha256}`);
  }

  async probe(entry: Entry): Promise<void> {
    for (const name of ['manifest.json', 'CANONICAL_CONTEXT_SNAPSHOT.md']) {
      const file = path.join(this.packageDir(entry), name);
      await safePath(file, 'file');
      const handle = await fs.open(file, constants.O_RDONLY | constants.O_NOFOLLOW);
      try {
        await handle.read(Buffer.alloc(1), 0, 1, 0);
      } finally {
        await handle.close();
      }
    }
  }

  async readPackage(entry: Entry): Promise<{ manifest: Buffer; snapshot: Buffer }> {
    return {
      manifest: await readSafe(path.join(this.packageDir(entry), 'manifest.json')),
      snapshot: await readSafe(path.join(this.packageDir(entry), 'CANONICAL_CONTEXT_SNAPSHOT.md')),
    };
  }
}
