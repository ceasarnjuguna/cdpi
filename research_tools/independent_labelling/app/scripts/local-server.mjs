// LOCAL TEST SERVER: emulates Vercel routing for end-to-end testing.
// Never deployed (scripts/ is not an API route or part of dist).
//
//   node scripts/local-server.mjs --store <dir> [--port 4310]
//
// * Bundles the REAL middleware.ts and api/*.ts entry points with esbuild.
// * Every request passes through the middleware first (like Vercel), then
//   /api/* is routed to the Function's method export, else static files from
//   dist/ are served with the headers from vercel.json.
// * Uses TEST-ONLY identities (printed on start) and simulated private
//   storage in --store. COOKIE_SECURE=false because this is http://localhost.
// * Local-only fault injection: POST /__local/fault {"failNextWrites":1} or
//   {"failReceipts":true} or {"reset":true}.
import { createHmac } from 'node:crypto';
import { mkdirSync, readFileSync, existsSync, statSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { dirname, extname, join, normalize } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { build } from 'vite';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const arg = (k, d) => {
  const i = process.argv.indexOf(k);
  return i > -1 ? process.argv[i + 1] : d;
};
const PORT = Number(arg('--port', '4310'));
const STORE = arg('--store');
if (!STORE) {
  console.error('usage: node scripts/local-server.mjs --store <dir> [--port 4310]');
  process.exit(2);
}
mkdirSync(STORE, { recursive: true });

export const TEST_CODES = { 'RV-TEST-A': 'TEST-ONLY-ALPHA-7Q2M-9KXP-4HDV', 'RV-TEST-B': 'TEST-ONLY-BRAVO-3ZN8-6WJC-1FTR' };
const PEPPER = 'local-test-pepper-not-a-secret-0123456789';
const norm = (c) => c.toUpperCase().replace(/[\s-]/g, '');
Object.assign(process.env, {
  SESSION_SECRET: 'local-test-session-secret-not-a-secret-01234',
  ACCESS_PEPPER: PEPPER,
  REVIEWER_ACCESS: JSON.stringify(Object.entries(TEST_CODES).map(([id, code]) => ({ id, hash: createHmac('sha256', PEPPER).update(norm(code)).digest('hex') }))),
  SUBMISSION_STORE: `fs:${STORE}`,
  COOKIE_SECURE: 'false',
  SUBMISSION_DEADLINE: process.env.SUBMISSION_DEADLINE ?? '',
});
delete process.env.VERCEL;
delete process.env.VERCEL_ENV;

// Bundle the real entry points with Vite (SSR build, node target).
const outdir = join(root, 'node_modules/.cdpi-local-server');
mkdirSync(outdir, { recursive: true });
const entry = join(outdir, 'entry.ts');
writeFileSync(
  entry,
  `export { default as middleware } from '../../middleware.ts';
export * as session from '../../api/session.ts';
export * as me from '../../api/me.ts';
export * as submit from '../../api/submit.ts';
export { FsStore, setStoreForTests } from '../../server/storage.ts';
`,
);
await build({
  configFile: false,
  root,
  logLevel: 'error',
  build: { ssr: entry, outDir: outdir, emptyOutDir: false, rollupOptions: { output: { entryFileNames: 'bundle.mjs', format: 'es' } } },
});
const mod = await import(pathToFileURL(join(outdir, 'bundle.mjs')).href + `?t=${Date.now()}`);
const store = new mod.FsStore(STORE);
mod.setStoreForTests(store);
const routes = { '/api/session': mod.session, '/api/me': mod.me, '/api/submit': mod.submit };

const vercel = JSON.parse(readFileSync(join(root, 'vercel.json'), 'utf8'));
const staticHeaders = Object.fromEntries(vercel.headers[0].headers.map((h) => [h.key, h.value]));
const TYPES = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.txt': 'text/plain', '.json': 'application/json', '.svg': 'image/svg+xml' };
const dist = join(root, 'dist');

function staticFile(pathname) {
  let p = decodeURIComponent(pathname);
  if (p === '/' || p === '') p = '/index.html';
  if (p === '/login' || p === '/login/') p = '/login/index.html';
  const file = normalize(join(dist, p));
  if (!file.startsWith(dist)) return null;
  if (!existsSync(file) || !statSync(file).isFile()) return null;
  return file;
}

async function toWebRequest(req) {
  const chunks = [];
  for await (const c of req) chunks.push(c);
  const body = chunks.length ? Buffer.concat(chunks) : undefined;
  const headers = new Headers();
  for (const [k, v] of Object.entries(req.headers)) if (v !== undefined) headers.set(k, Array.isArray(v) ? v.join(', ') : v);
  headers.set('x-forwarded-for', req.socket.remoteAddress ?? '127.0.0.1');
  return new Request(`http://localhost:${PORT}${req.url}`, { method: req.method, headers, body: ['GET', 'HEAD'].includes(req.method) ? undefined : body });
}

async function send(res, response) {
  const headers = {};
  response.headers.forEach((v, k) => (headers[k] = v));
  const setCookie = response.headers.getSetCookie?.() ?? [];
  if (setCookie.length) headers['set-cookie'] = setCookie;
  res.writeHead(response.status, headers);
  res.end(Buffer.from(await response.arrayBuffer()));
}

createServer(async (req, res) => {
  try {
    if (req.url === '/__local/fault' && req.method === 'POST') {
      const r = await toWebRequest(req);
      const f = await r.json();
      if (f.reset) {
        store.failNextWrites = 0;
        store.failWritesMatching = null;
      }
      if (f.failNextWrites) store.failNextWrites = f.failNextWrites;
      if (f.failReceipts) store.failWritesMatching = /^receipts\//;
      return send(res, Response.json({ ok: true }));
    }
    const request = await toWebRequest(req);
    const mw = await mod.middleware(request);
    if (mw.headers.get('x-middleware-next') !== '1') return send(res, mw);
    const url = new URL(request.url);
    const route = routes[url.pathname];
    if (route) {
      const handler = route[request.method];
      return send(res, handler ? await handler(request) : new Response('Method not allowed', { status: 405 }));
    }
    const file = staticFile(url.pathname);
    if (!file) return send(res, new Response('Not found', { status: 404 }));
    res.writeHead(200, { 'content-type': TYPES[extname(file)] ?? 'application/octet-stream', ...staticHeaders });
    res.end(readFileSync(file));
  } catch (e) {
    console.error('local server error:', e?.message);
    res.writeHead(500);
    res.end('error');
  }
}).listen(PORT, '127.0.0.1', () => {
  console.log(`local test server on http://localhost:${PORT}  store=${STORE}`);
  console.log('TEST-ONLY access codes:', JSON.stringify(TEST_CODES));
});
