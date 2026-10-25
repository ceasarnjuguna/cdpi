// Mechanical conversion of Cisco address/wildcard pairs to CIDR notation.
// Presentation aid only: it never interprets policy. Non-contiguous
// wildcards have no single CIDR equivalent and are reported as such.

export type CidrResult =
  | { kind: 'cidr'; cidr: string; hostBitsIgnored: boolean }
  | { kind: 'noncontiguous'; note: string }
  | { kind: 'invalid' };

function toInt(ip: string): number | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let n = 0;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const v = Number(p);
    if (v > 255) return null;
    n = n * 256 + v;
  }
  return n >>> 0;
}

function toIp(n: number): string {
  return [24, 16, 8, 0].map((s) => (n >>> s) & 255).join('.');
}

/** Convert `address wildcard` to CIDR when the wildcard is contiguous (0…01…1). */
export function wildcardToCidr(address: string, wildcard: string): CidrResult {
  const a = toInt(address);
  const w = toInt(wildcard);
  if (a === null || w === null) return { kind: 'invalid' };
  // Contiguous wildcard: w + 1 is a power of two (all ones in the low bits).
  if ((w & (w + 1)) !== 0) {
    return {
      kind: 'noncontiguous',
      note: `wildcard ${wildcard} is non-contiguous: no single CIDR equivalent`,
    };
  }
  let hostBits = 0;
  while (hostBits < 32 && ((w >>> hostBits) & 1) === 1) hostBits++;
  const prefix = 32 - hostBits;
  const mask = prefix === 0 ? 0 : (0xffffffff << hostBits) >>> 0;
  const network = (a & mask) >>> 0;
  return { kind: 'cidr', cidr: `${toIp(network)}/${prefix}`, hostBitsIgnored: network !== a };
}

export interface AddressSpec {
  text: string; // as written, e.g. "10.2.51.0 0.0.0.255", "any", "host 10.0.0.1"
  result: CidrResult;
}

/** Parse source and destination address specs from an extended ACE. */
export function aceAddresses(ace: string): { source: AddressSpec; destination: AddressSpec } | null {
  const t = ace.trim().split(/\s+/);
  if (!/^(permit|deny)$/.test(t[0] ?? '')) return null;
  let i = 2;
  const take = (): AddressSpec | null => {
    const tok = t[i];
    if (tok === undefined) return null;
    if (tok === 'any') {
      i += 1;
      return { text: 'any', result: { kind: 'cidr', cidr: '0.0.0.0/0', hostBitsIgnored: false } };
    }
    if (tok === 'host') {
      const ip = t[i + 1];
      i += 2;
      return ip && toInt(ip) !== null
        ? { text: `host ${ip}`, result: { kind: 'cidr', cidr: `${ip}/32`, hostBitsIgnored: false } }
        : null;
    }
    const spec = { text: `${tok} ${t[i + 1]}`, result: wildcardToCidr(tok, t[i + 1] ?? '') };
    i += 2;
    return spec;
  };
  const skipPort = () => {
    if (['eq', 'neq', 'gt', 'lt'].includes(t[i] ?? '')) i += 2;
    else if (t[i] === 'range') i += 3;
  };
  const source = take();
  if (!source) return null;
  skipPort();
  const destination = take();
  if (!destination) return null;
  return { source, destination };
}

export function describeCidr(r: CidrResult): string {
  if (r.kind === 'cidr') return r.hostBitsIgnored ? `${r.cidr} (host bits ignored)` : r.cidr;
  if (r.kind === 'noncontiguous') return r.note;
  return 'not a recognised address';
}
