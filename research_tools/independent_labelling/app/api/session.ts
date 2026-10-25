// POST /api/session {code} → sign in;  DELETE /api/session → sign out.
import { sessionDelete, sessionPost } from '../server/handlers.js';

export const config = { runtime: 'nodejs', maxDuration: 10 };
export const POST = (request: Request) => sessionPost(request);
export const DELETE = (request: Request) => sessionDelete(request);
