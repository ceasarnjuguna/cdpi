#!/usr/bin/env node
// RESEARCHER-ONLY, LOCAL-ONLY retrieval of submitted reviews.
//
//   fetch:  node researcher/scripts/fetch_submissions.mjs fetch  --source <blob|fs:DIR> [--out DIR] [--deadline ISO]
//   purge:  node researcher/scripts/fetch_submissions.mjs purge  --source <blob|fs:DIR> [--out DIR] --confirm "DELETE VERIFIED REMOTE COPIES"
//
// * --source blob uses Vercel Blob with BLOB_READ_WRITE_TOKEN taken ONLY from
//   the environment (never from a file). Do not `vercel env pull` all project
//   secrets: copy just the Blob token into the shell for the session.
// * --source fs:DIR reads the simulated store used for local testing.
// * Files are written once (never overwritten), made read-only, verified with
//   researcher/analysis/compare_reviews.py (integrity, dataset, completeness)
//   and against the receipt's body_sha256. The authoritative version per
//   reviewer is chosen with the same rule as the server.
// * purge deletes remote objects only when an identical, verified local copy
//   exists, and only with the exact confirmation phrase.
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, readFileSync, readdirSync, statSync, unlinkSync, writeFileSync, appendFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

const PROJECT = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const DATASET_SHA = '2cbe44b81c8ca0079dfae1be314988e03f0dc3f7aa27135fa2629e00f1d2474e';
const PURGE_PHRASE = 'DELETE VERIFIED REMOTE COPIES';
const sha256 = (s) => createHash('sha256').update(s, 'utf8').digest('hex');

/** Same rule as server/submission.ts `authoritative`. */
export function authoritative(receipts, deadline) {
  const eligible = receipts.filter((r) => !deadline || Date.parse(r.received_at) <= Date.parse(deadline));
  eligible.sort((a, b) =>
    a.received_at === b.received_at ? (a.integrity_sha256 < b.integrity_sha256 ? -1 : 1) : a.received_at < b.received_at ? -1 : 1,
  );
  return eligible.length ? eligible[eligible.length - 1] : null;
}

// ------------------------------------------------------------------ sources
function fsSource(dir) {
  const walk = (d) => (existsSync(d) ? readdirSync(d).flatMap((f) => (statSync(join(d, f)).isDirectory() ? walk(join(d, f)) : [join(d, f)])) : []);
  return {
    async list(prefix) {
      return walk(join(dir, prefix))
        .filter((f) => !f.includes('.tmp-'))
        .map((f) => ({ pathname: relative(dir, f).split('\\').join('/'), uploadedAt: statSync(f).birthtime.toISOString() }));
    },
    async get(pathname) {
      return readFileSync(join(dir, pathname), 'utf8');
    },
    async del(pathname) {
      unlinkSync(join(dir, pathname));
    },
  };
}

async function blobSource() {
  if (!process.env.BLOB_READ_WRITE_TOKEN) throw new Error('BLOB_READ_WRITE_TOKEN is not set in the environment.');
  for (const k of ['SESSION_SECRET', 'ACCESS_PEPPER', 'REVIEWER_ACCESS'])
    if (process.env[k]) console.warn(`WARNING: ${k} is set in this shell. Retrieval does not need it; unset it.`);
  const require = createRequire(join(PROJECT, 'app', 'package.json'));
  const blob = await import(require.resolve('@vercel/blob'));
  return {
    async list(prefix) {
      const out = [];
      let cursor;
      do {
        const page = await blob.list({ prefix, cursor, limit: 1000 });
        for (const b of page.blobs) out.push({ pathname: b.pathname, uploadedAt: new Date(b.uploadedAt).toISOString() });
        cursor = page.hasMore ? page.cursor : undefined;
      } while (cursor);
      return out;
    },
    async get(pathname) {
      const r = await blob.get(pathname, { access: 'private', useCache: false });
      if (!r || r.statusCode !== 200) throw new Error(`could not read ${pathname}`);
      return await new Response(r.stream).text();
    },
    async del(pathname) {
      await blob.del(pathname);
    },
  };
}

function verifyWithPython(file) {
  const code = `
import sys
sys.path.insert(0, ${JSON.stringify(join(PROJECT, 'researcher', 'analysis'))})
import compare_reviews as cr
r = cr.load_review(${JSON.stringify(file)}, ${JSON.stringify(DATASET_SHA)})
print(r["reviewer_code"])
`;
  const p = spawnSync('python3', ['-I', '-c', code], { encoding: 'utf8' });
  return { ok: p.status === 0, detail: (p.stdout + p.stderr).trim().split('\n').pop() };
}

function arg(k, d) {
  const i = process.argv.indexOf(k);
  return i > -1 ? process.argv[i + 1] : d;
}

async function main() {
  const cmd = process.argv[2];
  const sourceSpec = arg('--source');
  const out = arg('--out', join(PROJECT, 'researcher', 'evidence', 'received'));
  const deadline = arg('--deadline', null);
  if (!['fetch', 'purge'].includes(cmd) || !sourceSpec) {
    console.error('usage: fetch_submissions.mjs fetch|purge --source blob|fs:DIR [--out DIR] [--deadline ISO] [--confirm PHRASE]');
    process.exit(2);
  }
  if (out.startsWith(join(PROJECT, 'app'))) throw new Error('refusing to write inside app/');
  const src = sourceSpec === 'blob' ? await blobSource() : fsSource(sourceSpec.replace(/^fs:/, ''));
  mkdirSync(out, { recursive: true });

  const subs = await src.list('submissions/');
  const recs = await src.list('receipts/');
  const receipts = [];
  for (const r of recs) {
    try {
      receipts.push({ ...JSON.parse(await src.get(r.pathname)), _path: r.pathname });
    } catch {
      console.warn(`unreadable receipt ${r.pathname}`);
    }
  }

  if (cmd === 'purge') {
    if (arg('--confirm') !== PURGE_PHRASE) {
      console.error(`Refusing to purge. Pass --confirm "${PURGE_PHRASE}" after verifying local copies.`);
      process.exit(2);
    }
    let deleted = 0;
    for (const s of subs) {
      const local = join(out, s.pathname);
      const remote = await src.get(s.pathname);
      if (existsSync(local) && readFileSync(local, 'utf8') === remote && verifyWithPython(local).ok) {
        await src.del(s.pathname);
        const rp = s.pathname.replace(/^submissions\//, 'receipts/');
        if (recs.some((r) => r.pathname === rp) && existsSync(join(out, rp))) await src.del(rp);
        deleted++;
      } else console.warn(`kept ${s.pathname}: no identical verified local copy`);
    }
    console.log(`purged ${deleted} verified submission(s)`);
    return;
  }

  const rows = [];
  const manifest = { fetched_at: new Date().toISOString(), source: sourceSpec === 'blob' ? 'vercel-blob' : 'simulated-fs', deadline, reviewers: {} };
  for (const s of subs) {
    const body = await src.get(s.pathname);
    const local = join(out, s.pathname);
    mkdirSync(dirname(local), { recursive: true });
    if (existsSync(local)) {
      if (readFileSync(local, 'utf8') !== body) throw new Error(`local copy differs from remote: ${local} (never overwritten)`);
    } else {
      writeFileSync(local, body, { flag: 'wx' });
      chmodSync(local, 0o444);
    }
    const sha = s.pathname.split('/').pop().replace(/\.json$/, '');
    const reviewer = s.pathname.split('/')[1];
    let receipt = receipts.find((r) => r.reviewer === reviewer && r.integrity_sha256 === sha);
    const derived = !receipt;
    if (!receipt) receipt = { reviewer, integrity_sha256: sha, received_at: s.uploadedAt, body_sha256: sha256(body), derived: true };
    else {
      const lr = join(out, receipt._path);
      mkdirSync(dirname(lr), { recursive: true });
      if (!existsSync(lr)) {
        const { _path, ...clean } = receipt;
        writeFileSync(lr, JSON.stringify(clean, null, 2) + '\n', { flag: 'wx' });
        chmodSync(lr, 0o444);
      }
    }
    const bodyOk = receipt.body_sha256 === sha256(body);
    const v = verifyWithPython(local);
    (manifest.reviewers[reviewer] ??= { versions: [] }).versions.push({
      file: relative(PROJECT, local),
      integrity_sha256: sha,
      body_sha256: sha256(body),
      received_at: receipt.received_at,
      receipt_derived: derived,
      body_matches_receipt: bodyOk,
      verified: v.ok,
      verify_detail: v.detail,
    });
    rows.push(`| ${receipt.received_at} | ${reviewer} | ${relative(PROJECT, local)} | ${sha256(body)} | ${manifest.source} | ${v.ok && bodyOk ? 'verified' : 'NOT VERIFIED: ' + v.detail}${derived ? '; receipt derived' : ''} |`);
  }
  for (const [rev, info] of Object.entries(manifest.reviewers)) {
    const a = authoritative(info.versions.filter((x) => x.verified && x.body_matches_receipt), deadline);
    info.authoritative_integrity_sha256 = a ? a.integrity_sha256 : null;
    info.rule = 'latest server received_at among verified versions at or before the deadline; ties -> larger integrity_sha256';
  }
  const mpath = join(out, `retrieval-manifest-${manifest.fetched_at.replace(/[:.]/g, '')}.json`);
  writeFileSync(mpath, JSON.stringify(manifest, null, 2) + '\n', { flag: 'wx' });
  const log = join(out, 'RECEIPTS-retrieval-log.md');
  if (!existsSync(log)) writeFileSync(log, '| Received (UTC) | Reviewer | File | SHA-256 | Source | Status |\n| --- | --- | --- | --- | --- | --- |\n');
  appendFileSync(log, rows.join('\n') + (rows.length ? '\n' : ''));
  console.log(JSON.stringify(manifest, null, 2));
  console.log(`\nmanifest: ${mpath}`);
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  main().catch((e) => {
    console.error('error:', e.message);
    process.exit(1);
  });
}
