import crypto from 'node:crypto';
import { constants } from 'node:fs';
import fs from 'node:fs/promises';
import path from 'node:path';
import { reject } from './errors.js';

/**
 * Validates every segment of an absolute, normalized filesystem path, rejecting
 * symlinks, hardlinked files (nlink !== 1), NUL bytes, and unexpected file types.
 */
export async function safePath(
  target: string,
  kind: 'file' | 'directory',
  missing = false
): Promise<void> {
  if (!path.isAbsolute(target) || path.normalize(target) !== target || target.includes('\0')) {
    reject('UNSAFE_PATH');
  }
  let current = path.parse(target).root;
  const parts = target.split(path.sep).filter(Boolean);
  for (let i = 0; i < parts.length; i++) {
    current = path.join(current, parts[i]);
    const stat = await fs.lstat(current).catch((e: NodeJS.ErrnoException) =>
      e.code === 'ENOENT' && missing && i === parts.length - 1 ? null : Promise.reject(e)
    );
    if (!stat) return;
    if (
      stat.isSymbolicLink() ||
      (i < parts.length - 1 || kind === 'directory'
        ? !stat.isDirectory()
        : !stat.isFile() || stat.nlink !== 1)
    ) {
      reject('UNSAFE_PATH');
    }
  }
}

/**
 * Reads a bounded regular file using O_NOFOLLOW and re-verifies path invariants.
 */
export async function readSafe(file: string, limit = 2 * 1024 * 1024): Promise<Buffer> {
  await safePath(file, 'file');
  const handle = await fs.open(file, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const stat = await handle.stat();
    if (!stat.isFile() || stat.nlink !== 1 || stat.size > limit) {
      reject('UNSAFE_FILE');
    }
    const bytes = await handle.readFile();
    if (bytes.length > limit) {
      reject('UNSAFE_FILE');
    }
    await safePath(file, 'file');
    return bytes;
  } finally {
    await handle.close();
  }
}

/**
 * Creates a private directory (0700) if missing and validates path safety.
 */
export async function ensureDirectory(dir: string): Promise<void> {
  await safePath(dir, 'directory', true);
  await fs
    .mkdir(dir, { mode: 0o700 })
    .catch((e: NodeJS.ErrnoException) => (e.code === 'EEXIST' ? undefined : Promise.reject(e)));
  await safePath(dir, 'directory');
}

/**
 * Writes an immutable file (0600) via an exclusive temp stage and atomic hardlink.
 * If the destination already exists with different bytes, fails with IMMUTABLE_COLLISION.
 */
export async function writeImmutable(file: string, bytes: Buffer): Promise<void> {
  await safePath(path.dirname(file), 'directory');
  await safePath(file, 'file', true);
  const temp = path.join(path.dirname(file), `.stage-${crypto.randomUUID()}`);
  await fs.writeFile(temp, bytes, { flag: 'wx', mode: 0o600 });
  try {
    await fs.link(temp, file);
  } catch (e: unknown) {
    const err = e as NodeJS.ErrnoException;
    if (err.code !== 'EEXIST') throw e;
    if (!(await readSafe(file)).equals(bytes)) {
      reject('IMMUTABLE_COLLISION');
    }
  } finally {
    await fs.unlink(temp);
  }
}
