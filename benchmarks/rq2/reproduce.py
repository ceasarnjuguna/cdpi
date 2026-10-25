"""Verify curated evidence or rebuild summaries; never run timed verification."""
import argparse
import gzip
import hashlib
import json
from pathlib import Path

import campaign
from workloads import payload

ROOT = Path(__file__).resolve().parent


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def generated_bytes(entry):
    config, export, manifest = payload(entry['size_per_domain'], entry['scenario'],
                                       entry['density'], entry['seed'])
    files = {'cisco.cfg': config.encode(),
             'aws_export.json': (json.dumps(export, indent=2, sort_keys=True)+'\n').encode()}
    manifest['input_sha256'] = {n: hashlib.sha256(v).hexdigest() for n, v in files.items()}
    files['manifest.json'] = json.dumps(manifest, indent=2, sort_keys=True).encode()
    return files


def verify():
    inventory = ROOT / 'BENCHMARK-SHA256SUMS'
    entries = [line.split('  ', 1) for line in inventory.read_text().splitlines()]
    for expected, name in entries:
        path = (ROOT / name).resolve()
        if not path.is_relative_to(ROOT) or digest(path) != expected:
            raise ValueError(f'inventory mismatch: {name}')
    plan = json.loads((ROOT/'workload-plan.json').read_text())['workloads']
    if len(plan) != 96 or len({e['id'] for e in plan}) != 96:
        raise ValueError('expected 96 distinct primary workloads')
    for entry in plan:
        for name, expected in generated_bytes(entry).items():
            if (ROOT/'workloads'/entry['id']/name).read_bytes() != expected:
                raise ValueError(f'generator mismatch: {entry["id"]}/{name}')
    if campaign.EXECUTION_AUTHORISED:
        raise ValueError('publication execution gate must remain disabled')
    for name in ('protocol.json', 'checkpoint-protocol.json'):
        if json.loads((ROOT/name).read_text())['execution_authorised']:
            raise ValueError('publication protocol gate must remain disabled')
    return {'inventory_files_verified': len(entries), 'generated_workloads_identical': len(plan),
            'execution_authorised': False}


def summarise(output):
    verify()
    execution = json.loads((ROOT/'results/execution-plan.json').read_text())
    with gzip.open(ROOT/'results/raw-primary.jsonl.gz', 'rt') as f:
        records = [json.loads(line) for line in f]
    if len(records) != 2112:
        raise ValueError('expected every primary execution, including warmups')
    summaries, comparisons = campaign.summarise_records(execution['workloads'], records,
                                                       execution['protocol'])
    for name, observed in [('summary.json', summaries), ('comparisons.json', comparisons)]:
        if observed != json.loads((ROOT/'results'/name).read_text()):
            raise ValueError(f'regeneration differs: {name}')
    output.mkdir(parents=True, exist_ok=False)
    campaign.write(output/'summary.json', summaries)
    campaign.write(output/'comparisons.json', comparisons)
    receipt = {'raw_executions': len(records), 'architecture_groups': len(summaries),
               'comparisons': len(comparisons), 'matches_accepted_summaries': True,
               'performance_executed': False}
    campaign.write(output/'verification.json', receipt)
    return receipt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=('verify', 'summarise', 'generate'))
    parser.add_argument('--out', type=Path)
    args = parser.parse_args()
    if args.command == 'verify':
        result = verify()
    else:
        if args.out is None:
            parser.error('--out must name a new output directory')
        if args.command == 'summarise':
            result = summarise(args.out)
        else:
            verify()
            args.out.mkdir(parents=True, exist_ok=False)
            plan = json.loads((ROOT/'workload-plan.json').read_text())['workloads']
            for entry in plan:
                directory = args.out/entry['id']; directory.mkdir()
                for name, data in generated_bytes(entry).items():
                    with (directory/name).open('xb') as f:
                        f.write(data)
            result = {'generated_workloads': len(plan), 'performance_executed': False}
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
