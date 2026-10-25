// Integrity and blinding checks on the bundled (public) dataset.
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { PRACTICE } from '../data/practice';
import { canonicalJson, sha256Hex } from '../lib/canonical';
import { DATASET, verifyDataset } from '../lib/dataset';
import { datasetErrors } from '../lib/validation';

const SRC = join(__dirname, '..');
const raw = readFileSync(join(SRC, 'data', 'cases.json'), 'utf8');

const LEAK_TERMS = [
  'cdpi-', 'cdpipair', 'cdpipartition', 'pair_', 'conflict', 'drift', 'shadow', 'mirror', 'intended',
  'heldout', 'held-out', 'sandbox', 'eu-north-1', 'base permit', 'permit/deny', 'category', 'arn:',
  'rationale', 'ground_truth', 'label', 'stratum', 'expected', 'prediction', 'answer',
];
const FORBIDDEN_IDS = ['A02', 'A03', 'B04', 'B22', 'C11', 'C15', 'C23', 'D07', 'D08', 'D12'];

function walk(dir: string): string[] {
  return readdirSync(dir).flatMap((f) => {
    const p = join(dir, f);
    return statSync(p).isDirectory() ? walk(p) : [p];
  });
}

describe('bundled dataset', () => {
  it('has a valid shape with 20 anonymised cases', () => {
    expect(datasetErrors(DATASET)).toEqual([]);
    expect(DATASET.cases).toHaveLength(20);
    expect(DATASET.cases.map((c) => c.case_id)).toEqual(
      Array.from({ length: 20 }, (_, i) => `CASE-${String(i + 1).padStart(3, '0')}`),
    );
  });

  it('matches its recorded hash (Python and TypeScript canonical forms agree)', async () => {
    expect(await verifyDataset()).toEqual([]);
  });

  it('detects tampering', async () => {
    const copy = JSON.parse(raw);
    copy.cases[3].cisco.lines[4].text += ' log';
    expect(await verifyDataset(copy)).toEqual(['dataset hash does not match its recorded value']);
  });

  it('contains no labels, intent strings, pair ids or cloud identifiers', () => {
    const low = raw.toLowerCase();
    for (const t of LEAK_TERMS) expect(low, t).not.toContain(t);
    expect(raw).not.toMatch(/(?<![A-Za-z0-9])[A-D]\d{2}(?![0-9])/);
    for (const id of FORBIDDEN_IDS) expect(raw).not.toContain(id);
    expect(raw).not.toMatch(/\b(sg|vpc)-[0-9a-f]{8,}\b/);
    expect(raw).not.toMatch(/(?<!\d)\d{12}(?!\d)/);
    expect(raw).not.toMatch(/AKIA[0-9A-Z]{16}/);
  });

  it('exposes only whitelisted per-case fields', () => {
    for (const c of DATASET.cases) {
      expect(Object.keys(c).sort()).toEqual(['aws', 'case_id', 'cisco', 'context']);
      expect(Object.keys(c.context).sort()).toEqual(['acl_direction', 'acl_interface', 'protected_cidr']);
      expect(Object.keys(c.aws).sort()).toEqual(['egress_rules', 'export', 'filename', 'ingress_rules']);
      const sg = (c.aws.export as { SecurityGroups: Record<string, unknown>[] }).SecurityGroups;
      expect(sg).toHaveLength(1);
      expect(Object.keys(sg[0]).sort()).toEqual(
        ['Description', 'GroupId', 'GroupName', 'IpPermissions', 'IpPermissionsEgress', 'OwnerId', 'VpcId'].sort(),
      );
    }
  });

  it('numbers ACL entries in order and SG rows consistently with the export', () => {
    for (const c of DATASET.cases) {
      const refs = c.cisco.lines.filter((l) => l.rule).map((l) => l.rule);
      expect(refs).toEqual(refs.map((_, i) => `R${i + 1}`));
      expect(refs).toHaveLength(c.cisco.rule_count);
      const perms = (c.aws.export as { SecurityGroups: { IpPermissions: { IpRanges: unknown[] }[] }[] }).SecurityGroups[0]
        .IpPermissions;
      const total = perms.reduce((n, p) => n + p.IpRanges.length, 0);
      expect(c.aws.ingress_rules).toHaveLength(total);
    }
  });

  it('keeps practice examples separate from research cases', () => {
    const ids = new Set(DATASET.cases.map((c) => c.case_id));
    for (const p of PRACTICE) expect(ids.has(p.case.case_id)).toBe(false);
    const researchCidrs = new Set(DATASET.cases.map((c) => c.context.protected_cidr));
    for (const p of PRACTICE) expect(researchCidrs.has(p.case.context.protected_cidr)).toBe(false);
  });

  it('canonical JSON sorts keys and rejects non-integers', async () => {
    expect(canonicalJson({ b: 1, a: [true, null, 'x"y'] })).toBe('{"a":[true,null,"x\\"y"],"b":1}');
    expect(() => canonicalJson({ a: 1.5 })).toThrow();
    expect(await sha256Hex('abc')).toBe('ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  });
});

describe('reviewer-facing documents', () => {
  const docs = ['REVIEWER_GUIDE.md', 'RUBRIC-v1.0.md', 'ESSENTIALS.md'].map((f) => readFileSync(join(SRC, '..', f), 'utf8'));
  const RESEARCHER_ONLY = [
    /proposal/i, /drift/i, /temporal/i, /implementation/i, /reconcil/i, /generator/i, /corpus/i, /held-?out/i,
    /intended/i, /expected (outcome|label|answer)/i, /ground truth/i, /researcher'?s? labels?/i, /5 (pairs|cases) per/i,
    /stratum|strata/i, /cross-domain shadow/i,
  ];
  it('contain no researcher-only methodology, history or expected outcomes', () => {
    for (const d of docs) for (const re of RESEARCHER_ONLY) expect(d, String(re)).not.toMatch(re);
  });
  it('do not describe category frequencies', () => {
    for (const d of docs) expect(d).not.toMatch(/five (pairs|cases)|equal numbers|balanced/i);
  });
});

describe('application source', () => {
  const files = walk(SRC).filter((f) => /\.(ts|tsx)$/.test(f) && !f.includes(`${join('src', 'test')}`));

  it('makes network requests only to its own same-origin API, from one module', () => {
    for (const f of files) {
      const text = readFileSync(f, 'utf8');
      expect(text, f).not.toMatch(/XMLHttpRequest|WebSocket|sendBeacon|EventSource|navigator\.sendBeacon/);
      expect(text, f).not.toMatch(/https?:\/\/(?!openapi\.vercel\.sh)/);
      if (!f.endsWith(join('lib', 'api.ts'))) expect(text, f).not.toMatch(/\bfetch\s*\(/);
    }
    const api = readFileSync(join(SRC, 'lib', 'api.ts'), 'utf8');
    for (const m of api.matchAll(/fetch\(\s*'([^']+)'/g)) expect(m[1]).toMatch(/^\/api\/(me|submit|session)$/);
  });

  it('never imports server-only modules or secrets into the client bundle', () => {
    for (const f of files) {
      const text = readFileSync(f, 'utf8');
      expect(text, f).not.toMatch(/from ['"][./]*server\/|@vercel\/blob|@vercel\/functions|process\.env|SESSION_SECRET|ACCESS_PEPPER|REVIEWER_ACCESS/);
    }
  });

  it('does not reference answer keys, mappings or researcher material', () => {
    for (const f of files) {
      const text = readFileSync(f, 'utf8');
      expect(text, f).not.toMatch(/case_mapping|redaction_log|label_final|label_step1|intended\.json|researcher\/private/);
    }
  });
});
