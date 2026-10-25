"""Deterministic, literal per-domain policy-entry scaling inputs."""
import hashlib
import ipaddress
import json
import random
from pathlib import Path

SIZES = (10, 25, 50, 75, 100, 150, 200)
SCENARIOS = ('clean', 'boundary', 'shadow', 'drift')
DENSITIES = ('sparse', 'dense')
SEEDS = (6892, 19019, 42005)


def payload(size, scenario, density, seed):
    if size not in SIZES or scenario not in SCENARIOS or density not in DENSITIES:
        raise ValueError('unsupported workload specification')
    rng = random.Random(seed)
    second = rng.randrange(1, 240)
    base_port = rng.randrange(2000, 20000)
    stride = rng.randrange(1, 4)
    protected = f'172.16.{rng.randrange(1, 250)}.0'
    src = [ipaddress.ip_network(f'10.{second}.{i if density == "sparse" else 0}.0/24') for i in range(size)]
    intervals = [(base_port + stride*i,
                  base_port + stride*i + (max(2,size//2)*stride if density == 'dense' else 0))
                 for i in range(size)]
    actions = ['deny' if scenario == 'boundary' and i % 4 == 0 else 'permit' for i in range(size)]
    cloud_src = list(src)
    cloud_intervals = list(intervals)
    if scenario == 'shadow':
        # One deliberate masked deny. All other ACL rules retain distinct reachable tails.
        src[-1] = src[0]
        intervals[-1] = (intervals[0][0], intervals[0][0])
        actions[-1] = 'deny'
        cloud_src[-1] = next(src[0].subnets(new_prefix=25))
        cloud_intervals[-1] = intervals[-1]
    if scenario == 'drift':
        cloud_src[-1] = cloud_src[-1].supernet(prefixlen_diff=1)
    def acl_address(net):
        return f'{net.network_address} {ipaddress.IPv4Address(0xffffffff ^ int(net.netmask))}'
    def ports(interval):
        lo, hi = interval
        return f'eq {lo}' if lo == hi else f'range {lo} {hi}'
    lines = [f'{actions[i]} tcp {acl_address(src[i])} {protected} 0.0.0.255 {ports(intervals[i])}' for i in range(size)]
    config = ('hostname rq2-synthetic\n!\nip access-list extended RQ2-SCALING\n'
              + '\n'.join(' '+line for line in lines)
              + '\n!\ninterface GigabitEthernet0/1\n ip access-group RQ2-SCALING in\n!\n')
    permissions = [{'IpProtocol': 'tcp', 'FromPort': cloud_intervals[i][0],
                    'ToPort': cloud_intervals[i][1],
                    'IpRanges': [{'CidrIp': str(cloud_src[i])}]} for i in range(size)]
    export = {'SecurityGroups': [{'GroupId': 'sg-rq2-synthetic', 'GroupName': 'rq2-synthetic',
                                 'IpPermissions': permissions, 'IpPermissionsEgress': []}]}
    manifest = {'size_per_domain': size, 'scenario': scenario, 'density': density,
                'seed': seed, 'expected_categories': [] if scenario == 'clean' else [dict(boundary='B',shadow='C',drift='D')[scenario]],
                'cisco_explicit_entries': size, 'aws_permission_entries': size,
                'aws_peer_entries': size, 'expected_onprem_cpm_rules': size+1,
                'expected_cloud_cpm_rules': size+2,
                'protocol_scope': 'TCP ingress; one IPv4 peer per AWS permission; no egress permits',
                'density_construction': 'distinct source /24s and singleton ports' if density=='sparse' else 'same source /24, shifted overlapping intervals with a reachable right tail',
                'control': scenario, 'unique_acl_entries': len(set(lines)),
                'unique_aws_entries': len({json.dumps(p,sort_keys=True) for p in permissions})}
    return config, export, manifest


def generate(root):
    root = Path(root)
    root.mkdir(exist_ok=False)
    entries = []
    for size in SIZES:
        for seed in SEEDS:
            for density in DENSITIES:
                for scenario in SCENARIOS:
                    name = f'n{size:03d}-{density}-{scenario}-s{seed}'
                    directory = root/name
                    directory.mkdir()
                    config, export, manifest = payload(size,scenario,density,seed)
                    contents = {'cisco.cfg': config,
                                'aws_export.json': json.dumps(export,indent=2,sort_keys=True)+'\n'}
                    manifest['input_sha256'] = {key:hashlib.sha256(value.encode()).hexdigest() for key,value in contents.items()}
                    for key,value in contents.items():
                        with (directory/key).open('x') as handle:
                            handle.write(value)
                    with (directory/'manifest.json').open('x') as handle:
                        json.dump(manifest,handle,indent=2,sort_keys=True)
                    entries.append({'id':name,'path':str(directory),**manifest})
    return entries
