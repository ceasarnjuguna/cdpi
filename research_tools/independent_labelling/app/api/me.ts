// GET /api/me → the signed-in reviewer's pseudonym and OWN submission receipts.
import { meGet } from '../server/handlers.js';

export const config = { runtime: 'nodejs', maxDuration: 10 };
export const GET = (request: Request) => meGet(request);
