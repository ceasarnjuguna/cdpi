"""Prepared 50/100-rule, seed-6892 checkpoint; existing execution gates apply."""
import argparse
import hashlib
import json
from pathlib import Path

import campaign

ROOT = Path(__file__).resolve().parent


def selection():
    protocol = json.loads((ROOT / 'checkpoint-protocol.json').read_text())
    plan = json.loads((ROOT / 'workload-plan.json').read_text())['workloads']
    chosen = [entry for entry in plan
              if entry['size_per_domain'] in (50, 100) and entry['seed'] == 6892]
    expected = {(size, density, scenario) for size in (50, 100)
                for density in ('sparse', 'dense')
                for scenario in ('clean', 'boundary', 'shadow', 'drift')}
    assert {(e['size_per_domain'], e['density'], e['scenario']) for e in chosen} == expected
    assert len(chosen) == 16
    assert campaign.ARCHITECTURES == ('two_pass', 'smt_only')
    for entry in chosen:
        for name, digest in entry['input_sha256'].items():
            path = ROOT / 'workloads' / entry['id'] / name
            if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
                raise ValueError(f'checkpoint input hash mismatch: {path}')
    return chosen, protocol


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=('plan', 'run'))
    parser.add_argument('--out', type=Path)
    args = parser.parse_args()
    chosen, protocol = selection()
    if args.command == 'plan':
        print(json.dumps({'workloads': [e['id'] for e in chosen],
                          'architectures': list(campaign.ARCHITECTURES),
                          'warmups_per_architecture': protocol['warmups_per_architecture'],
                          'timed_runs_per_architecture': protocol['timed_runs_per_architecture'],
                          'process_deadline_seconds': protocol['process_deadline_seconds'],
                          'checkpoint_deadline_seconds': protocol['campaign_deadline_seconds'],
                          'execution_authorised': False, 'checkpoint_executed': False}, indent=2))
    else:
        if args.out is None:
            parser.error('run requires --out pointing to a new directory inside this benchmark copy')
        campaign.execute_plan(chosen, args.out, protocol)


if __name__ == '__main__':
    main()
