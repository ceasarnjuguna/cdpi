// Small HTTP helpers shared by Functions and middleware.

export function json(status: number, body: unknown, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
      'x-content-type-options': 'nosniff',
      ...headers,
    },
  });
}

/** CSRF defence for state-changing requests (with SameSite=Strict cookies). */
export function sameOriginWrite(request: Request): boolean {
  const url = new URL(request.url);
  const origin = request.headers.get('origin');
  const site = request.headers.get('sec-fetch-site');
  if (site && site !== 'same-origin') return false;
  if (origin && origin !== url.origin) return false;
  if (!origin && !site) return false; // browsers send at least one for fetch POSTs
  const ct = request.headers.get('content-type') ?? '';
  return ct.toLowerCase().startsWith('application/json');
}

/** Read a request body as text with a hard size limit. */
export async function readLimited(request: Request, limit: number): Promise<string | null> {
  const len = Number(request.headers.get('content-length') ?? '0');
  if (len > limit) return null;
  if (!request.body) return '';
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > limit) {
      await reader.cancel();
      return null;
    }
    chunks.push(value);
  }
  const all = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    all.set(c, off);
    off += c.length;
  }
  return new TextDecoder().decode(all);
}
