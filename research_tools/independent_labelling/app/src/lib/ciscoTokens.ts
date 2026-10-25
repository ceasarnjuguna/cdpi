// Lexical tokenisation of Cisco configuration lines for display.
//
// Classes depend ONLY on the lexical type of each token, never on the case,
// the line's position or any finding. permit and deny share one class so
// neither action is visually emphasised over the other. Concatenating the
// token texts always reproduces the original line exactly.

export type TokenClass = 'kw' | 'proto' | 'addr' | 'mask' | 'port' | 'name' | 'plain' | 'ws';

export interface Token {
  text: string;
  cls: TokenClass;
}

const KEYWORDS = new Set([
  'permit', 'deny', 'any', 'host', 'eq', 'neq', 'gt', 'lt', 'range',
  'ip', 'access-list', 'extended', 'interface', 'description', 'access-group', 'hostname', 'in', 'out',
]);
const PROTOCOLS = new Set(['tcp', 'udp', 'icmp']);
const IPV4 = /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/;

export function tokenizeCiscoLine(line: string): Token[] {
  const parts = line.split(/(\s+)/).filter((p) => p !== '');
  const out: Token[] = [];
  const words: Token[] = []; // non-whitespace tokens seen so far
  for (const p of parts) {
    const prev = words[words.length - 1];
    const prev2 = words[words.length - 2];
    let cls: TokenClass;
    if (/^\s+$/.test(p)) cls = 'ws';
    else if (PROTOCOLS.has(p)) cls = 'proto';
    else if (KEYWORDS.has(p)) cls = 'kw';
    else if (IPV4.test(p)) {
      // A wildcard follows an address, unless that address was introduced by 'host'.
      cls = prev?.cls === 'addr' && prev2?.text !== 'host' ? 'mask' : 'addr';
    } else if (/^\d+$/.test(p) && prev && (['eq', 'neq', 'gt', 'lt', 'range'].includes(prev.text) || (prev.cls === 'port' && prev2?.text === 'range')))
      cls = 'port';
    else if (prev && ['extended', 'access-group', 'hostname', 'interface'].includes(prev.text)) cls = 'name';
    else cls = 'plain';
    const tok = { text: p, cls };
    out.push(tok);
    if (cls !== 'ws') words.push(tok);
  }
  return out;
}
