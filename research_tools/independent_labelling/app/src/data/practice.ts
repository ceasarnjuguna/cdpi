// Hand-written TRAINING examples. They are not part of the research
// dataset, were not produced by the corpus generator, and use address
// ranges that do not occur in the research cases. Worked explanations are
// shown for these two examples only; research cases never get feedback.

import type { CaseResponse, PolicyCase, SgRuleRow } from '../lib/types';

function ciscoLines(aces: string[]) {
  const text = [
    'hostname edge-router',
    '!',
    'ip access-list extended HYBRID-BOUNDARY',
    ...aces.map((a) => ' ' + a),
    '!',
    'interface GigabitEthernet0/1',
    ' description hybrid-cloud boundary uplink',
    ' ip access-group HYBRID-BOUNDARY in',
    '!',
  ];
  let r = 0;
  return text.map((t, i) => ({
    n: i + 1,
    text: t,
    rule: /^ (permit|deny) /.test(t) ? `R${++r}` : null,
  }));
}

function sgExport(protectedCidr: string, rows: SgRuleRow[]) {
  return {
    SecurityGroups: [
      {
        GroupId: 'sg-PRACTICE',
        GroupName: 'boundary-sg',
        Description: `Ingress filter for workloads in ${protectedCidr}`,
        OwnerId: 'REDACTED',
        VpcId: 'vpc-PRACTICE',
        IpPermissions: rows.map((r) => ({
          IpProtocol: r.protocol,
          FromPort: r.from_port,
          ToPort: r.to_port,
          IpRanges: [{ CidrIp: r.source }],
          Ipv6Ranges: [],
          PrefixListIds: [],
          UserIdGroupPairs: [],
        })),
        IpPermissionsEgress: [
          { IpProtocol: '-1', IpRanges: [{ CidrIp: '0.0.0.0/0' }], Ipv6Ranges: [], PrefixListIds: [], UserIdGroupPairs: [] },
        ],
      },
    ],
  };
}

function makeCase(id: string, protectedCidr: string, aces: string[], rows: SgRuleRow[]): PolicyCase {
  const lines = ciscoLines(aces);
  return {
    case_id: id,
    context: { protected_cidr: protectedCidr, acl_interface: 'GigabitEthernet0/1', acl_direction: 'in' },
    cisco: { filename: 'cisco.cfg', lines, rule_count: aces.length },
    aws: {
      filename: 'aws_export.json',
      export: sgExport(protectedCidr, rows),
      ingress_rules: rows,
      egress_rules: [{ ref: 'S1', protocol: '-1', from_port: null, to_port: null, source: '0.0.0.0/0' }],
    },
  };
}

const row = (ref: string, protocol: string, from: number, to: number, source: string): SgRuleRow => ({
  ref,
  protocol,
  from_port: from,
  to_port: to,
  source,
});

export interface PracticeExample {
  title: string;
  case: PolicyCase;
  worked: {
    summary: string;
    observations: string[];
    answer: Partial<CaseResponse>;
  };
}

export const PRACTICE: PracticeExample[] = [
  {
    title: 'Practice example 1',
    case: makeCase(
      'PRACTICE-1',
      '192.168.40.0/24',
      [
        'permit tcp 10.200.8.0 0.0.0.255 192.168.40.0 0.0.0.255 eq 443',
        'deny udp any 192.168.40.0 0.0.0.255 eq 161',
        'permit udp 10.200.8.0 0.0.0.255 192.168.40.0 0.0.0.255 eq 53',
      ],
      [row('S1', 'tcp', 443, 443, '10.200.8.0/24'), row('S2', 'udp', 53, 53, '10.200.8.0/24'), row('S3', 'udp', 161, 161, '10.200.0.0/16')],
    ),
    worked: {
      summary:
        'One explicit permit/deny disagreement. SNMP (udp/161) from 10.200.0.0/16 is permitted by S3, but the first ACL entry that matches it is R2, an explicit deny.',
      observations: [
        'O1 — Yes. Example packet: udp 10.200.3.7 → 192.168.40.5 port 161. SG: permitted by S3. ACL: R1 does not match (tcp only), so R2 is the first match (deny). Mechanism: explicit deny. R2 matches every source, so all traffic S3 permits reaches the explicit deny.',
        'O2 — No. Everything the ACL permits (R1 tcp/443, R3 udp/53 from 10.200.8.0/24) is also permitted by S1 and S2.',
        'O3 and O4 — No. R2 and R3 do not overlap any earlier entry: R1 is tcp, and they are udp on different ports, so no entry is unreachable.',
        'O5 — Relevant rules: R2 and S3.',
        'Primary category: B (explicit permit/deny disagreement). No additional categories.',
      ],
      answer: {
        cloud_permits_onprem_denies: 'yes',
        onprem_denial_mechanism: ['explicit_deny'],
        onprem_permits_cloud_denies: 'no',
        opposing_shadow_present: 'no',
        redundancy_present: 'no',
        acl_rules: ['R2'],
        sg_rules: ['S3'],
        primary_category: 'B',
        additional_categories: [],
      },
    },
  },
  {
    title: 'Practice example 2',
    case: makeCase(
      'PRACTICE-2',
      '192.168.40.0/24',
      [
        'permit tcp 10.200.0.0 0.0.255.255 192.168.40.0 0.0.0.255 eq 3389',
        'deny tcp host 10.200.8.66 192.168.40.0 0.0.0.255 eq 3389',
        'permit tcp 10.200.8.0 0.0.0.255 192.168.40.0 0.0.0.255 eq 443',
        'permit udp 10.200.8.0 0.0.0.255 192.168.40.0 0.0.0.255 eq 123',
      ],
      [
        row('S1', 'tcp', 3389, 3389, '10.200.0.0/16'),
        row('S2', 'tcp', 443, 443, '10.200.8.0/24'),
        row('S3', 'udp', 123, 123, '10.200.8.0/24'),
        row('S4', 'tcp', 8080, 8080, '10.200.8.0/24'),
      ],
    ),
    worked: {
      summary:
        'Two findings. (1) R2 is unreachable because R1, with the opposite action, decides all of its traffic. (2) S4 permits tcp/8080, which no ACL entry covers, so that traffic falls through to the ACL implicit deny. Under the provisional precedence rule (B > D > C), the primary category is D and C is recorded as an additional category.',
      observations: [
        'O1 — Yes. Example packet: tcp 10.200.8.10 → 192.168.40.5 port 8080. SG: permitted by S4. ACL: no entry matches, so the implicit deny applies. Mechanism: implicit deny.',
        'Not a disagreement: tcp/3389 from host 10.200.8.66. Although R2 says deny, R1 (10.200.0.0/16, tcp/3389) matches first and permits it, and S1 also permits it. The effective decisions agree, so this is not a B finding.',
        'O2 — No. Everything the ACL effectively permits is also permitted by the SG.',
        'O3 — Yes. R2 (deny tcp/3389 from host 10.200.8.66) is unreachable: every packet it matches is decided first by R1, which has the opposite action (permit). Unreachable: R2. Covering: R1.',
        'O4 — No. No entry is made unreachable by an earlier entry with the same action.',
        'O5 — Relevant rules: R1, R2, R-implicit; S4.',
        'Primary category: D (cloud-permitted traffic denied by the ACL implicit deny). Additional category: C (opposing-action shadow).',
      ],
      answer: {
        cloud_permits_onprem_denies: 'yes',
        onprem_denial_mechanism: ['implicit_deny'],
        onprem_permits_cloud_denies: 'no',
        opposing_shadow_present: 'yes',
        opposing_shadowed_rules: ['R2'],
        opposing_shadowing_rules: ['R1'],
        redundancy_present: 'no',
        acl_rules: ['R1', 'R2', 'R-implicit'],
        sg_rules: ['S4'],
        primary_category: 'D',
        additional_categories: ['C'],
      },
    },
  },
];
