// Append-only submission storage behind one interface:
//  * VercelBlobStore: private Vercel Blob (production; authenticated by
//    Vercel OIDC inside Functions, so no long-lived secret in the project).
//  * FsStore: simulated private storage on the local filesystem, for tests
//    and the local end-to-end server only (refused on Vercel by env.ts).
//
// putIfAbsent never overwrites: Blob refuses overwrites by default and the
// filesystem store uses an exclusive create.

export interface StoredObject {
  pathname: string;
  uploadedAt: string; // ISO
  size: number;
}

export interface SubmissionStore {
  readonly kind: 'vercel-blob' | 'fs';
  putIfAbsent(pathname: string, body: string): Promise<'created' | 'exists'>;
  get(pathname: string): Promise<{ body: string; uploadedAt: string } | null>;
  list(prefix: string): Promise<StoredObject[]>;
}

const PATH_RE = /^(submissions|receipts)\/[A-Za-z0-9_-]{2,24}\/[A-Za-z0-9_.:-]{1,160}$|^(submissions|receipts)\/[A-Za-z0-9_-]{2,24}\/$/;

export function assertSafePath(p: string) {
  if (!PATH_RE.test(p) || p.includes('..')) throw new Error('unsafe storage path');
}

export class VercelBlobStore implements SubmissionStore {
  readonly kind = 'vercel-blob' as const;
  async putIfAbsent(pathname: string, body: string): Promise<'created' | 'exists'> {
    assertSafePath(pathname);
    const { put, head } = await import('@vercel/blob');
    try {
      await put(pathname, body, {
        access: 'private',
        addRandomSuffix: false,
        allowOverwrite: false,
        contentType: 'application/json; charset=utf-8',
      });
      return 'created';
    } catch (err) {
      // Either it already exists (refused overwrite / concurrent duplicate) or a real failure.
      try {
        await head(pathname);
        return 'exists';
      } catch {
        throw err;
      }
    }
  }
  async get(pathname: string) {
    assertSafePath(pathname);
    const { get } = await import('@vercel/blob');
    const r = await get(pathname, { access: 'private', useCache: false });
    if (!r || r.statusCode !== 200) return null;
    const body = await new Response(r.stream).text();
    return { body, uploadedAt: new Date(r.blob.uploadedAt).toISOString() };
  }
  async list(prefix: string) {
    assertSafePath(prefix);
    const { list } = await import('@vercel/blob');
    const out: StoredObject[] = [];
    let cursor: string | undefined;
    do {
      const page = await list({ prefix, cursor, limit: 1000 });
      for (const b of page.blobs) out.push({ pathname: b.pathname, uploadedAt: new Date(b.uploadedAt).toISOString(), size: b.size });
      cursor = page.hasMore ? page.cursor : undefined;
    } while (cursor);
    return out;
  }
}

export class FsStore implements SubmissionStore {
  readonly kind = 'fs' as const;
  constructor(private readonly dir: string) {}
  private async fs() {
    return { fs: await import('node:fs/promises'), path: await import('node:path') };
  }
  /** Test hook: make the next N writes fail (simulated storage outage). */
  failNextWrites = 0;
  failWritesMatching: RegExp | null = null;

  async putIfAbsent(pathname: string, body: string): Promise<'created' | 'exists'> {
    assertSafePath(pathname);
    if (this.failNextWrites > 0 || this.failWritesMatching?.test(pathname)) {
      if (this.failNextWrites > 0) this.failNextWrites--;
      throw new Error('simulated storage failure');
    }
    const { fs, path } = await this.fs();
    const file = path.join(this.dir, pathname);
    await fs.mkdir(path.dirname(file), { recursive: true });
    // Write the complete content to a private temp file, then publish it with
    // link(), which is atomic and fails if the target exists: readers never
    // see a partial object and nothing is ever overwritten.
    const tmp = `${file}.tmp-${process.pid}-${Math.random().toString(36).slice(2)}`;
    await fs.writeFile(tmp, body, { encoding: 'utf8', flag: 'wx' });
    try {
      await fs.link(tmp, file);
      return 'created';
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === 'EEXIST') return 'exists';
      throw e;
    } finally {
      await fs.unlink(tmp).catch(() => undefined);
    }
  }
  async get(pathname: string) {
    assertSafePath(pathname);
    const { fs, path } = await this.fs();
    const file = path.join(this.dir, pathname);
    try {
      const [body, st] = await Promise.all([fs.readFile(file, 'utf8'), fs.stat(file)]);
      return { body, uploadedAt: st.birthtime.toISOString() };
    } catch {
      return null;
    }
  }
  async list(prefix: string) {
    assertSafePath(prefix);
    const { fs, path } = await this.fs();
    const base = path.join(this.dir, prefix);
    try {
      const names = await fs.readdir(base);
      const out: StoredObject[] = [];
      for (const n of names.filter((n) => !n.includes('.tmp-')).sort()) {
        const st = await fs.stat(path.join(base, n));
        if (st.isFile()) out.push({ pathname: prefix + n, uploadedAt: st.birthtime.toISOString(), size: st.size });
      }
      return out;
    } catch {
      return [];
    }
  }
}

let shared: SubmissionStore | null = null;
export function storeFor(cfg: { store: { kind: 'vercel-blob' } | { kind: 'fs'; dir: string } }): SubmissionStore {
  if (shared) return shared;
  shared = cfg.store.kind === 'fs' ? new FsStore(cfg.store.dir) : new VercelBlobStore();
  return shared;
}
/** Tests only. */
export function setStoreForTests(s: SubmissionStore | null) {
  shared = s;
}
