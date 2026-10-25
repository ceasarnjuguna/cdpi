// Access-gate decision used by middleware.ts (and the local test server).

// Deliberately minimal imports: configuration, session verification and HTTP
// helpers only. No case data, validation or storage code enters middleware.
import { ConfigError, getConfig } from './env.js';
import { json } from './http.js';
import { requireSession } from './session.js';

/** Exact public paths (after URL normalisation). Nothing else is public. */
export const PUBLIC_GET = new Set(['/login', '/login/', '/login/index.html', '/login/login.js', '/login/login.css', '/robots.txt']);
export const PUBLIC_API = new Map<string, Set<string>>([['/api/session', new Set(['POST', 'DELETE'])]]);

const SECURITY_HEADERS = {
  'cache-control': 'no-store',
  'x-robots-tag': 'noindex, nofollow, noarchive',
  'referrer-policy': 'no-referrer',
};

export async function gate(request: Request): Promise<Response | 'next'> {
  const url = new URL(request.url); // WHATWG parsing resolves dot segments, including %2e
  const path = url.pathname;
  const method = request.method.toUpperCase();
  const suspicious = /%2f|%5c|\\|\/\/|\0/i.test(path);

  if (!suspicious) {
    if ((method === 'GET' || method === 'HEAD') && PUBLIC_GET.has(path)) return 'next';
    if (PUBLIC_API.get(path)?.has(method)) return 'next';
  }

  let session = null;
  try {
    session = await requireSession(getConfig(), request);
  } catch (e) {
    if (e instanceof ConfigError) return json(503, { error: 'The service is not configured.' }); // fail closed
    throw e;
  }
  if (session && !suspicious) return 'next';

  if (path.startsWith('/api/')) return json(401, { error: 'Not signed in.' }, SECURITY_HEADERS);
  const accept = request.headers.get('accept') ?? '';
  if ((method === 'GET' || method === 'HEAD') && accept.includes('text/html')) {
    return new Response(null, { status: 302, headers: { location: '/login/', ...SECURITY_HEADERS } });
  }
  return new Response('Not signed in.', { status: 401, headers: { 'content-type': 'text/plain', ...SECURITY_HEADERS } });
}
