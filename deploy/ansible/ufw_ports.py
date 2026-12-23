"""Read-only UFW inspection. Only return fixed service names, never host rules."""
import json
import os
from pathlib import Path
import subprocess
import sys

RULES = {4: Path('/etc/ufw/user.rules'), 6: Path('/etc/ufw/user6.rules')}


def covers(ports, port):
    if ports == 'any':
        return True
    for entry in ports.split(','):
        start, _, end = entry.partition(':')
        if int(start) <= port <= int(end or start):
            return True
    return False


def plan(rules, family):
    # UFW stores expanded profiles as "### tuple ###" entries in user[6].rules.
    # Adding an allow to an explicitly managed port could overwrite a deny
    # or widen an existing source, destination or interface restriction.
    services = [(443, 'tcp'), (8443, 'tcp')]
    if family == 4:
        services.append((443, 'udp'))
    anywhere = '0.0.0.0/0' if family == 4 else '::/0'
    present, restricted = set(), set()
    for line in rules.splitlines():
        if not line.startswith('### tuple'):
            continue
        if not line.startswith('### tuple ### '):
            raise ValueError('Unrecognized UFW rule')
        action, proto, ports, dest, sport, src, direction, *_ = line.split()[3:]
        if direction.startswith('out') or action.startswith('route:'):
            continue
        for port, protocol in services:
            if proto not in (protocol, 'any') or not covers(ports, port):
                continue
            service = f'{port}/{protocol}'
            present.add(service)
            if (action != 'allow' or dest != anywhere or src != anywhere or
                    sport != 'any' or direction != 'in'):
                restricted.add(service)
    # HTTP/3 exposes both services. Do not introduce a public path around
    # a policy that limits either TCP listener.
    if family == 4 and restricted and '443/udp' not in present:
        restricted.add('443/udp')
    protected = present | restricted
    return {'state': 'active', 'restricted': sorted(restricted),
            'missing': [f'{p}/{proto}' for p, proto in services if f'{p}/{proto}' not in protected]}


def inspect(family=None):
    try:
        status = subprocess.run(['/usr/sbin/ufw', 'status'], check=True, capture_output=True,
                                text=True, env=dict(os.environ, LC_ALL='C'), timeout=15).stdout
    except FileNotFoundError:
        return {'state': 'absent'}
    if status.startswith('Status: inactive\n'):
        # A disabled firewall can retain rules that would block the first SSH login.
        if family is None:
            for path in RULES.values():
                if path.exists() and '### tuple' in path.read_text():
                    return {'state': 'saved-rules'}
        return {'state': 'inactive'}
    if not status.startswith('Status: active\n'):
        raise ValueError('Unrecognized UFW status')
    if family is None:
        return {'state': 'active'}
    return plan(RULES[family].read_text(), family)


if __name__ == '__main__':
    try:
        if sys.argv[1] == 'bootstrap':
            print(inspect()['state'])
        else:
            print(json.dumps(inspect(int(sys.argv[1]))))
    except (OSError, ValueError, subprocess.SubprocessError):
        sys.exit('Unable to verify UFW state and rules. Check UFW on the server.')
