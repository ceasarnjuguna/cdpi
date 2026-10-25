// Vercel Routing Middleware: server-side access gate for the whole site.
//
// No `matcher` is exported, so this runs on EVERY request, including static
// files (built JavaScript containing the research cases, CSS, index.html,
// any source map, robots.txt) and every /api route. Deny by default: only
// the exact public paths below are served without a valid session.

import { next } from '@vercel/functions';
import { gate } from './server/gate.js';

// Node.js runtime (Vercel otherwise defaults this file convention to the
// deprecated edge runtime).
export const config = { runtime: 'nodejs' };

export default async function middleware(request: Request): Promise<Response> {
  const decision = await gate(request);
  return decision === 'next' ? next() : decision;
}
