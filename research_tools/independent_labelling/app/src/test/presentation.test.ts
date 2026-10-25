// Presentation aids must be exact and neutral (no answer hints).
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { aceAddresses, wildcardToCidr } from '../lib/cidr';
import { tokenizeCiscoLine } from '../lib/ciscoTokens';
import { DATASET } from '../lib/dataset';
import { PRACTICE } from '../data/practice';
import { sha256Hex } from '../lib/canonical';
import { consentText } from '../content/consent';
import { consentHash } from '../../server/submission';
import { CATEGORY_TEXT } from '../content/wording';

describe('wildcard → CIDR', () => {
  it('converts contiguous wildcards exactly', () => {
    expect(wildcardToCidr('10.2.51.0', '0.0.0.255')).toEqual({ kind: 'cidr', cidr: '10.2.51.0/24', hostBitsIgnored: false });
    expect(wildcardToCidr('10.0.0.0', '0.0.255.255')).toMatchObject({ cidr: '10.0.0.0/16' });
    expect(wildcardToCidr('10.2.156.0', '0.0.0.127')).toMatchObject({ cidr: '10.2.156.0/25' });
    expect(wildcardToCidr('10.1.1.1', '0.0.0.0')).toMatchObject({ cidr: '10.1.1.1/32' });
    expect(wildcardToCidr('0.0.0.0', '255.255.255.255')).toMatchObject({ cidr: '0.0.0.0/0' });
  });
  it('flags host bits that the wildcard ignores instead of hiding them', () => {
    expect(wildcardToCidr('10.2.51.7', '0.0.0.255')).toEqual({ kind: 'cidr', cidr: '10.2.51.0/24', hostBitsIgnored: true });
  });
  it('refuses to invent a CIDR for non-contiguous wildcards', () => {
    const r = wildcardToCidr('10.0.0.0', '0.0.255.0');
    expect(r.kind).toBe('noncontiguous');
    expect(wildcardToCidr('10.0.0.0', '0.255.0.255').kind).toBe('noncontiguous');
    expect(wildcardToCidr('10.0.0', '0.0.0.255').kind).toBe('invalid');
  });
  it('agrees with every address pair in the research and practice cases', () => {
    const cases = [...DATASET.cases, ...PRACTICE.map((p) => p.case)];
    let n = 0;
    for (const c of cases)
      for (const l of c.cisco.lines.filter((x) => x.rule)) {
        const a = aceAddresses(l.text)!;
        expect(a, l.text).toBeTruthy();
        for (const spec of [a.source, a.destination]) {
          expect(spec.result.kind, l.text).toBe('cidr');
          n++;
        }
        expect(a.destination.result).toMatchObject({ cidr: c.context.protected_cidr });
      }
    expect(n).toBeGreaterThan(300);
  });
});

describe('neutral syntax emphasis', () => {
  it('reproduces every line exactly', () => {
    for (const c of DATASET.cases) for (const l of c.cisco.lines) expect(tokenizeCiscoLine(l.text).map((t) => t.text).join('')).toBe(l.text);
  });
  it('styles permit and deny identically and depends only on lexical type', () => {
    const p = tokenizeCiscoLine(' permit tcp 10.0.0.0 0.0.0.255 172.16.1.0 0.0.0.255 eq 22');
    const d = tokenizeCiscoLine(' deny tcp 10.0.0.0 0.0.0.255 172.16.1.0 0.0.0.255 eq 22');
    expect(p.map((t) => t.cls)).toEqual(d.map((t) => t.cls));
    expect(p.find((t) => t.text === 'permit')!.cls).toBe(d.find((t) => t.text === 'deny')!.cls);
  });
  it('classifies addresses, masks, host addresses and ports', () => {
    const t = tokenizeCiscoLine(' deny tcp host 10.0.5.5 172.16.1.0 0.0.0.255 range 1 1024').filter((x) => x.cls !== 'ws');
    expect(t.map((x) => x.cls)).toEqual(['kw', 'proto', 'kw', 'addr', 'addr', 'mask', 'kw', 'port', 'port']);
  });
  it('defines identical styling for permit/deny tokens in CSS (no red/green actions)', () => {
    const css = readFileSync(join(__dirname, '..', 'styles.css'), 'utf8');
    expect(css).not.toMatch(/t-permit|t-deny|\.permit|\.deny/);
  });
});

describe('instrument text', () => {
  it('client and server compute the same consent hash', async () => {
    expect(await sha256Hex(consentText())).toBe(await consentHash());
  });
  it('category names match RUBRIC-v1.0 exactly', () => {
    const rubric = readFileSync(join(__dirname, '..', '..', 'RUBRIC-v1.0.md'), 'utf8');
    const rubricNames: Record<string, string> = {
      A: 'No B, C or D finding',
      B: 'Explicit permit/deny disagreement',
      C: 'Intra-ACL opposing-action shadow',
      D: 'Cloud-permitted traffic denied by the ACL implicit deny',
    };
    for (const [k, name] of Object.entries(rubricNames)) {
      expect(rubric).toContain(`| ${k} | ${name} |`);
      expect(CATEGORY_TEXT[k as 'A'].name).toBe(`${k}: ${name}`);
    }
  });
});
