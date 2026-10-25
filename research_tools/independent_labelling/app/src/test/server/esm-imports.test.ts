// @vitest-environment node
// Regression guard (Report 005): Vercel compiles server files individually as
// native ES modules, where extensionless relative imports fail at runtime with
// ERR_MODULE_NOT_FOUND (bundled tests and the local emulator cannot see this).
// Every relative import reachable from middleware/api must be explicit, and
// JSON imports need import attributes.
import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

const APP = join(__dirname, '..', '..', '..');
const IMPORT_RE = /(?:import|export)[^'"]*?from\s+(['"])(\.{1,2}\/[^'"]+)\1([^;\n]*)/g;

function reachable(): Map<string, string> {
  const seen = new Map<string, string>();
  const queue = ['middleware.ts', 'api/me.ts', 'api/session.ts', 'api/submit.ts'].map((f) => join(APP, f));
  while (queue.length) {
    const file = queue.shift()!;
    if (seen.has(file)) continue;
    const src = readFileSync(file, 'utf8');
    seen.set(file, src);
    for (const m of src.matchAll(IMPORT_RE)) {
      const spec = m[2];
      if (spec.endsWith('.json')) continue;
      queue.push(resolve(dirname(file), spec.replace(/\.js$/, '.ts')));
    }
  }
  return seen;
}

describe('server modules are loadable as native ESM on Vercel', () => {
  const files = reachable();
  it('covers the whole server graph', () => {
    expect(files.size).toBeGreaterThanOrEqual(15);
  });
  for (const [file, src] of files) {
    it(`explicit specifiers in ${file.slice(APP.length + 1)}`, () => {
      for (const m of src.matchAll(IMPORT_RE)) {
        const [, , spec, rest] = m;
        if (spec.endsWith('.json')) expect(rest, `${spec} needs with { type: 'json' }`).toMatch(/with\s*\{\s*type:\s*'json'\s*\}/);
        else expect(spec, `extensionless import ${spec}`).toMatch(/\.js$/);
      }
    });
  }
});
