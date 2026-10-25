import { useEffect, useId, useState } from 'react';
import { aceAddresses, describeCidr } from '../lib/cidr';
import { tokenizeCiscoLine } from '../lib/ciscoTokens';
import type { PolicyCase, SgRuleRow } from '../lib/types';
import { ACL_IMPLICIT, SG_IMPLICIT } from '../lib/types';
import { Icon } from './Icon';

export function protoLabel(p: string): string {
  return p === '-1' ? 'all' : p;
}

export function portLabel(r: Pick<SgRuleRow, 'protocol' | 'from_port' | 'to_port'>): string {
  if (r.protocol === '-1' || r.from_port === null || r.from_port === undefined || r.from_port === -1) return 'all';
  return r.from_port === r.to_port ? String(r.from_port) : `${r.from_port}–${r.to_port}`;
}

const CIDR_PREF = 'cdpi-labelling:pref:cidr';
function useCidrPref(): [boolean, (v: boolean) => void] {
  const [on, setOn] = useState(() => {
    try {
      return localStorage.getItem(CIDR_PREF) !== 'off';
    } catch {
      return true;
    }
  });
  useEffect(() => {
    try {
      localStorage.setItem(CIDR_PREF, on ? 'on' : 'off');
    } catch {
      /* per-viewer convenience only */
    }
  }, [on]);
  return [on, setOn];
}

interface SelectProps {
  selected: Set<string>;
  onToggle: (ref: string) => void;
  readOnly: boolean;
}

function RuleToggle({ refId, text, selected, onToggle, readOnly }: SelectProps & { refId: string; text: string }) {
  const on = selected.has(refId);
  return (
    <button
      type="button"
      className={`rule-toggle${on ? ' on' : ''}`}
      aria-pressed={on}
      aria-label={`${refId}${text ? ` (${text})` : ''}: ${on ? 'marked as relevant. Activate to unmark' : 'mark as relevant'}`}
      title={on ? `${refId} is marked as relevant (O5)` : `Mark ${refId} as relevant (O5)`}
      disabled={readOnly}
      onClick={() => onToggle(refId)}
    >
      <Icon name={on ? 'check' : 'plus'} size={14} />
    </button>
  );
}

export function NetworkContext({ c }: { c: PolicyCase }) {
  return (
    <section className="ctx" aria-label="Network context">
      <div className="ctx-items">
        <div>
          <span className="ctx-label">Protected subnet (cloud workloads)</span>
          <code className="ctx-value">{c.context.protected_cidr}</code>
        </div>
        <div>
          <span className="ctx-label">Cisco ACL applied</span>
          <span className="ctx-value">
            <code>{c.context.acl_interface}</code> · inbound (<code>{c.context.acl_direction}</code>)
          </span>
        </div>
        <div>
          <span className="ctx-label">In scope</span>
          <span className="ctx-value">Traffic to the protected subnet: ACL lines and SG ingress rules</span>
        </div>
      </div>
      <details className="ctx-model">
        <summary>How the two policies are compared</summary>
        <p>
          For any packet addressed to the protected subnet, compare the decision the Cisco ACL would make with the decision the AWS
          Security Group would make. The physical network path is not shown and should not be inferred. SG egress and return traffic
          are out of scope.
        </p>
      </details>
    </section>
  );
}

export function CiscoPanel({ c, ...sel }: { c: PolicyCase } & SelectProps) {
  const [cidr, setCidr] = useCidrPref();
  const titleId = useId();
  return (
    <section className="panel panel-onprem" aria-labelledby={titleId}>
      <header className="panel-head">
        <span className="domain-badge onprem">
          <Icon name="server" size={15} /> On-premises
        </span>
        <h2 id={titleId}>
          Cisco IOS ACL <span className="file">cisco.cfg</span>
        </h2>
        <label className="switch">
          <input type="checkbox" checked={cidr} onChange={(e) => setCidr(e.target.checked)} />
          <span>CIDR equivalents</span>
        </label>
      </header>
      <p className="panel-note">Read top to bottom: the first matching line decides. Use ＋ to mark a line as relevant (O5).</p>
      <div className="code-scroll" tabIndex={0} role="region" aria-label="Cisco configuration (scrolls horizontally)">
        <table className="code">
          <thead className="sr-only">
            <tr>
              <th scope="col">Relevant</th>
              <th scope="col">Line</th>
              <th scope="col">Rule</th>
              <th scope="col">Configuration text</th>
            </tr>
          </thead>
          <tbody>
            {c.cisco.lines.map((l) => {
              const on = !!l.rule && sel.selected.has(l.rule);
              const addrs = l.rule && cidr ? aceAddresses(l.text) : null;
              return (
                <tr key={l.n} className={`${l.rule ? 'ace' : 'meta'}${on ? ' sel' : ''}`}>
                  <td className="sel-cell">{l.rule && <RuleToggle refId={l.rule} text={l.text.trim()} {...sel} />}</td>
                  <td className="ln">{l.n}</td>
                  <td className="tag">{l.rule ?? ''}</td>
                  <td className="txt">
                    <code>
                      {tokenizeCiscoLine(l.text).map((t, i) => (
                        <span key={i} className={`t-${t.cls}`}>
                          {t.text}
                        </span>
                      ))}
                    </code>
                    {addrs && (
                      <span className="cidr-note">
                        source {describeCidr(addrs.source.result)} · destination {describeCidr(addrs.destination.result)}
                      </span>
                    )}
                  </td>
                </tr>
              );
            })}
            <tr className={`implicit${sel.selected.has(ACL_IMPLICIT) ? ' sel' : ''}`}>
              <td className="sel-cell">
                <RuleToggle refId={ACL_IMPLICIT} text="implicit deny" {...sel} />
              </td>
              <td className="ln">
                <span aria-hidden="true">—</span>
                <span className="sr-only">no line</span>
              </td>
              {/* Spans the rule and text columns so the long "R-implicit" label does not widen the
                  rule column (and indent every configuration line) on narrow screens. */}
              <td className="txt implicit-cell" colSpan={2}>
                <span className="tag">{ACL_IMPLICIT}</span>{' '}
                <span className="not-config">Not written in configuration</span>{' '}
                <code className="implicit-text">implicit deny of every packet not matched above</code>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <p className="panel-foot">
        {c.cisco.rule_count} written lines (R1–R{c.cisco.rule_count}) plus the implicit deny.
      </p>
    </section>
  );
}

export function AwsPanel({ c, ...sel }: { c: PolicyCase } & SelectProps) {
  const titleId = useId();
  const json = JSON.stringify(c.aws.export, null, 2).split('\n');
  return (
    <section className="panel panel-cloud" aria-labelledby={titleId}>
      <header className="panel-head">
        <span className="domain-badge cloud">
          <Icon name="cloud" size={15} /> Cloud
        </span>
        <h2 id={titleId}>
          AWS Security Group <span className="file">ingress rules</span>
        </h2>
      </header>
      <p className="panel-note">A packet is allowed if any rule matches; order has no meaning. Use ＋ to mark a rule as relevant (O5).</p>
      <div className="code-scroll" tabIndex={0} role="region" aria-label="Security Group ingress rules (scrolls horizontally)">
        <table className="rules">
          <thead>
            <tr>
              <th scope="col">
                <span className="sr-only">Relevant</span>
              </th>
              <th scope="col">Rule</th>
              <th scope="col">Protocol</th>
              <th scope="col">Ports</th>
              <th scope="col">Source</th>
            </tr>
          </thead>
          <tbody>
            {c.aws.ingress_rules.map((r) => (
              <tr key={r.ref} className={sel.selected.has(r.ref) ? 'sel' : undefined}>
                <td className="sel-cell">
                  <RuleToggle refId={r.ref} text={`${protoLabel(r.protocol)} ${portLabel(r)} from ${r.source}`} {...sel} />
                </td>
                <td className="tag">{r.ref}</td>
                <td>
                  <code>{protoLabel(r.protocol)}</code>
                </td>
                <td>
                  <code>{portLabel(r)}</code>
                </td>
                <td>
                  <code>{r.source}</code>
                </td>
              </tr>
            ))}
            <tr className={`implicit${sel.selected.has(SG_IMPLICIT) ? ' sel' : ''}`}>
              <td className="sel-cell">
                <RuleToggle refId={SG_IMPLICIT} text="implicit deny" {...sel} />
              </td>
              {/* As in the Cisco table: the long "S-implicit" label spans the columns so it does
                  not widen the Rule column on narrow screens. Same text as before. */}
              <td className="implicit-cell" colSpan={4}>
                <span className="tag">{SG_IMPLICIT}</span>{' '}
                <span className="not-config">Not a written rule</span>{' '}
                <code className="implicit-text">implicit deny of anything no ingress rule allows</code>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
      <details className="sub-details">
        <summary>Egress rules (out of scope)</summary>
        <table className="rules muted">
          <tbody>
            {c.aws.egress_rules.map((r) => (
              <tr key={r.ref}>
                <td>
                  <code>{protoLabel(r.protocol)}</code>
                </td>
                <td>
                  <code>{portLabel(r)}</code>
                </td>
                <td>
                  <code>to {r.source}</code>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </details>
      <details className="sub-details">
        <summary>Raw export JSON (sanitised)</summary>
        <div className="code-scroll" tabIndex={0} role="region" aria-label="Sanitised Security Group export JSON">
          <table className="code">
            <tbody>
              {json.map((t, i) => (
                <tr key={i}>
                  <td className="ln">{i + 1}</td>
                  <td className="txt">
                    <code>{t}</code>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </details>
      <p className="panel-foot">Identifiers and descriptions are redacted; protocols, ports and CIDRs are unchanged.</p>
    </section>
  );
}

export function Evidence({ c, ...sel }: { c: PolicyCase } & SelectProps) {
  return (
    <div className="evidence">
      <NetworkContext c={c} />
      <CiscoPanel c={c} {...sel} />
      <AwsPanel c={c} {...sel} />
    </div>
  );
}
