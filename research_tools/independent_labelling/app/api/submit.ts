// POST /api/submit {export_json, consent} → validated, append-only private storage + receipt.
import { submitPost } from '../server/handlers.js';

export const config = { runtime: 'nodejs', maxDuration: 30 };
export const POST = (request: Request) => submitPost(request);
