import copy
import importlib.util
import json
import grp
import os
from pathlib import Path
import pwd
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

SCRIPT = Path(__file__).with_name('deploy-actions.py')
spec = importlib.util.spec_from_file_location('deploy_actions', SCRIPT)
deploy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(deploy)


class DeploymentSettingsTest(unittest.TestCase):
    def setUp(self):
        self.env = {'VPS_HOST': '8.8.8.8', 'VPS_USERNAME': 'root',
                    'VPS_PASSWORD': 'opaque \' " $() {{example}}\npassword'}

    def test_missing_secrets_fail_without_disclosing_values(self):
        env = dict(os.environ, **self.env)
        env.pop('VPS_USERNAME')
        result = subprocess.run([sys.executable, str(SCRIPT)], env=env, capture_output=True, text=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn('VPS_USERNAME', result.stderr)
        self.assertNotIn(self.env['VPS_PASSWORD'], result.stdout + result.stderr)
        self.assertNotIn(self.env['VPS_HOST'], result.stdout + result.stderr)

    def test_password_is_not_modified_or_interpreted(self):
        original = self.env.copy()
        self.assertEqual(deploy.settings(self.env), ('8.8.8.8', 22))
        self.assertEqual(self.env, original)

    def test_rejects_address_and_username_injection(self):
        for key, value in [('VPS_HOST', 'root@8.8.8.8'), ('VPS_HOST', '8.8.8.8;whoami'),
                           ('VPS_HOST', '127.0.0.1'), ('VPS_USERNAME', '-oProxyCommand=x')]:
            with self.subTest(key=key, value=value), self.assertRaises(ValueError):
                deploy.settings(dict(self.env, **{key: value}))

    def test_ipv6_and_custom_port(self):
        self.assertEqual(deploy.settings(dict(self.env, VPS_HOST='2606:4700:4700::1111',
                                             VPS_PORT='2222')), ('2606:4700:4700::1111', 2222))

    def test_rejects_bad_port_and_multibyte_admin_password(self):
        for port in ['0', '65536', '22 -oTest', 'invalid']:
            with self.subTest(port=port), self.assertRaises(ValueError):
                deploy.settings(dict(self.env, VPS_PORT=port))
        with self.assertRaises(ValueError):
            deploy.settings(dict(self.env, VPN_ADMIN_PASSWORD='я' * 40))

    def test_preflight_does_not_probe_the_previous_release(self):
        with mock.patch.dict(os.environ, self.env, clear=True), \
             mock.patch.object(sys, 'argv', [str(SCRIPT)]), \
             mock.patch.object(deploy, 'verify') as verify, mock.patch('builtins.print'):
            self.assertEqual(deploy.main(), 0)
            verify.assert_not_called()

    def test_healthy_api_and_tls_cannot_substitute_for_readiness(self):
        def respond(request, timeout):
            if isinstance(request, deploy.urllib.request.Request):
                request = request.full_url
            response = mock.MagicMock()
            response.__enter__.return_value = response
            response.status = 200
            response.headers = {'Content-Type': 'application/json'}
            if request.endswith('/healthz'):
                response.read.return_value = b'{"status":"ok"}'
            elif request.endswith('/readyz'):
                if status >= 400:
                    raise deploy.urllib.error.HTTPError(request, status, 'failed', {}, None)
                response.status = status
                response.read.return_value = body
            else:
                response.headers = {'Content-Type': 'text/html'}
                response.read.return_value = b'<form id="login-form"></form>'
            return response

        with mock.patch.object(deploy.ssl, 'create_default_context'), \
             mock.patch.object(deploy.urllib.request, 'build_opener') as opener, \
             mock.patch.object(deploy.socket, 'create_connection'), mock.patch('time.sleep') as sleep:
            opener.return_value.open.side_effect = respond
            for status, body in [(503, b''), (404, b''), (202, b'{"ok":true}'),
                                 (200, b'{"status":"ok"}'), (200, b'{"ok":false}'),
                                 (200, b'{"ok":1}'), (200, b'<html>admin</html>')]:
                with self.subTest(status=status, body=body), self.assertRaisesRegex(RuntimeError, 'readiness'):
                    deploy.verify('8.8.8.8', 'trusted.pem', public_admin=False)
                if status == 503:
                    self.assertGreater(sleep.call_count, 0)
                    self.assertLessEqual(sleep.call_count, 15)
                else:
                    sleep.assert_not_called()
                sleep.reset_mock()

    @unittest.skipUnless(shutil.which('ansible-playbook'), 'requires deployment tools')
    def test_firewall_preserves_actual_ssh_and_bootstraps_only_once(self):
        import yaml
        root = SCRIPT.parent.parent / 'deploy/ansible'
        play = yaml.safe_load((root / 'deploy.yml').read_text())[0]
        pre = play['pre_tasks']
        port = next(t for t in pre if t.get('register') == 'vpn_access_port')
        self.assertFalse(port['become'])
        self.assertNotIn('vpn_ssh_port', yaml.safe_load((root / 'group_vars/all.yml').read_text()))
        code = port['ansible.builtin.command']['argv'][2]
        for mode, connection, override, expected in (
                ('ssh', '192.0.2.1 55555 192.0.2.2 22', '', '22'),
                ('smart', '2001:db8::1 55555 2001:db8::2 2222', '2222', '2222'),
                ('local', '', '2222', '2222'),
                ('local', '', '', None),
                ('ssh', '', '22', None),
                ('ssh', '192.0.2.1 55555 192.0.2.2 22', '2200', None),
                ('ssh', '192.0.2.1 55555 192.0.2.2 22 extra', '', None),
                *(('ssh', '192.0.2.1 55555 192.0.2.2 ' + v, '', None)
                  for v in ['-1', '0', '65536', '443', '8443', '8444', '22/tcp'])):
            with self.subTest(mode=mode, connection=connection, override=override):
                result = subprocess.run([sys.executable, '-c', code, mode, override],
                                        env={'SSH_CONNECTION': connection}, text=True, capture_output=True)
                self.assertEqual(result.returncode == 0, expected is not None)
                self.assertEqual(result.stdout.strip(), expected or '')
                self.assertNotIn('192.0.2', result.stderr)
        install = next(t for t in pre if 'ansible.builtin.apt' in t)
        self.assertLess(pre.index(port), pre.index(install))
        self.assertIn("vpn_install_kind.stdout == 'new'", install['ansible.builtin.apt']['name'])
        firewall = next(t for t in pre if 'block' in t and 'community.general.ufw' in str(t))
        self.assertEqual(firewall['when'], ["vpn_install_kind.stdout == 'new'", "vpn_ufw_initial.stdout | trim == 'inactive'"])
        rules = [t['community.general.ufw'] for t in firewall['block']]
        self.assertEqual(rules[0], {'rule': 'allow', 'port': '{{ vpn_access_port.stdout }}', 'proto': 'tcp'})
        self.assertTrue(all(t.get('no_log') for t in firewall['block']))
        self.assertEqual(rules[1], {'rule': 'allow', 'port': '{{ item }}', 'proto': 'tcp'})
        self.assertEqual(firewall['block'][1]['loop'], ['443', '8443'])
        self.assertEqual(rules[-2], {'default': 'deny', 'direction': 'incoming'})
        self.assertEqual(rules[-1], {'state': 'enabled'})

    def test_plan_missing_public_ports(self):
        import yaml
        root = SCRIPT.parent.parent
        play = yaml.safe_load((root / 'deploy/ansible/deploy.yml').read_text())[0]
        inspect = next(t for t in play['tasks'] if t.get('register') == 'vpn_ufw_plan')
        self.assertFalse(inspect['changed_when'])
        path = 'deploy/ansible/ufw_ports.py'
        self.assertIn(path, (root / 'deploy/source-files.txt').read_text().splitlines())
        spec = importlib.util.spec_from_file_location('ufw_ports', root / path)
        planner = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(planner)
        tcp = '### tuple ### allow tcp {} 0.0.0.0/0 any 0.0.0.0/0 in\n'
        installed = tcp.format(2222) + tcp.format(443) + tcp.format(8443)
        udp = tcp.format(443).replace('tcp', 'udp')
        for rules, missing in [
                ('', ['443/tcp', '8443/tcp', '443/udp']),
                (installed, ['443/udp']),
                (installed + udp, []),
                (installed.replace(tcp.format(8443), ''), ['8443/tcp', '443/udp']),
                (installed + udp.replace('allow', 'deny'), []),
                (installed + udp.replace('in\n', 'in_eth0\n'), []),
                (installed.replace('tcp 443 ', 'tcp 443,444 '), ['443/udp']),
                (installed.replace('allow tcp 8443', 'limit tcp 8443'), []),
                (installed.replace('tcp 8443 0.0.0.0/0 any 0.0.0.0/0', 'tcp 8440:8450 0.0.0.0/0 any 192.0.2.0/24'), []),
                (installed + udp.replace('in\n', 'out\n'), ['443/udp']),
                (installed + udp.replace('udp', 'any'), []),
        ]:
            with self.subTest(rules=rules):
                self.assertEqual(planner.plan(rules, 4)['missing'], missing)
        self.assertEqual(planner.plan('', 6)['missing'], ['443/tcp', '8443/tcp'])
        with self.assertRaises(ValueError):
            planner.plan('### tuple ### unrecognized', 4)
        with mock.patch.object(planner.subprocess, 'run', side_effect=FileNotFoundError):
            self.assertEqual(planner.inspect(4), {'state': 'absent'})
        with mock.patch.object(planner.subprocess, 'run') as command:
            command.return_value.stdout = 'Status: inactive\n'
            self.assertEqual(planner.inspect(4), {'state': 'inactive'})
            with tempfile.TemporaryDirectory() as tmp:
                files = {4: Path(tmp) / 'user.rules', 6: Path(tmp) / 'user6.rules'}
                with mock.patch.object(planner, 'RULES', files):
                    self.assertEqual(planner.inspect()['state'], 'inactive')
                    files[6].write_text('### tuple ### deny tcp 22 ::/0 any ::/0 in\n')
                    self.assertEqual(planner.inspect()['state'], 'saved-rules')
                    self.assertEqual(planner.inspect(4)['state'], 'inactive')
            command.return_value.stdout = 'unknown'
            with self.assertRaises(ValueError):
                planner.inspect(4)
            command.return_value.stdout = 'Status: active\n'
            with mock.patch.object(Path, 'read_text', autospec=True, return_value=installed) as read:
                self.assertEqual(planner.inspect(4)['missing'], ['443/udp'])
                read.assert_called_once_with(Path('/etc/ufw/user.rules'))

    @unittest.skipUnless(shutil.which('ansible-playbook'), 'requires deployment tools')
    def test_apply_only_missing_ufw_rules_for_effective_config(self):
        import yaml
        root = SCRIPT.parent.parent / 'deploy/ansible'
        play = yaml.safe_load((root / 'deploy.yml').read_text())[0]
        tasks = play['tasks']
        rules = [t for t in tasks if 'community.general.ufw' in t]
        self.assertEqual(len(rules), 1)
        rule = rules[0]
        self.assertTrue(rule['no_log'])
        self.assertNotIn('notify', rule)
        self.assertLess(next(i for i, t in enumerate(tasks) if t.get('register') == 'vpn_runtime'), tasks.index(rule))
        self.assertLess(tasks.index(rule), next(i for i, t in enumerate(tasks) if 'ansible.builtin.raw' in t))
        # Render the actual rule and conditions without invoking UFW on the test host.
        rule['ansible.builtin.debug'] = {'msg': rule.pop('community.general.ufw')}
        rule['register'] = 'observed'
        steps = []
        all_ports = ['443/tcp', '8443/tcp', '443/udp']
        for state, ip, quic, missing, expected in [
                ('active', '8.8.8.8', True, all_ports, all_ports),
                ('active', '8.8.8.8', False, all_ports, all_ports[:2]),
                ('active', '8.8.8.8', True, ['443/udp'], ['443/udp']),
                ('active', '8.8.8.8', False, ['443/udp'], []),
                ('active', '8.8.8.8', True, [], []),
                ('active', '2606:4700:4700::1111', False, all_ports, all_ports[:2]),
                ('inactive', '8.8.8.8', True, None, []),
                ('absent', '8.8.8.8', True, None, [])]:
            ufw = {'state': state}
            if missing is not None:
                ufw['missing'] = missing
            variables = {'vpn_public_ip': ip, 'vpn_ufw': ufw,
                         'vpn_runtime': {'stdout': json.dumps({'quic_enabled': quic})}}
            want = [{'rule': 'allow', 'direction': 'in', 'from_ip': '::/0' if ':' in ip else '0.0.0.0/0',
                     'port': item.split('/')[0], 'proto': item.split('/')[1]} for item in expected]
            steps.append(dict(rule, vars=variables))
            steps.append({'ansible.builtin.assert': {'that':
                "observed.results | selectattr('msg', 'defined') | map(attribute='msg') | list == expected"},
                'vars': {'expected': want}})
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'firewall.yml'
            path.write_text(yaml.safe_dump([{'hosts': 'localhost', 'connection': 'local',
                'gather_facts': False, 'tasks': steps}]))
            run = subprocess.run(['ansible-playbook', '-i', 'localhost,', str(path)],
                                 capture_output=True, text=True, timeout=90)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)

    def test_ci_only_commit_does_not_change_server_binaries(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'scripts').mkdir()
            shutil.copyfile(SCRIPT.with_name('build-server.sh'), root / 'scripts/build-server.sh')
            (root / 'go.mod').write_text('module example.org/fixture\n\ngo 1.24\n')
            for name in ('linevpn-server', 'linevpn-keygen'):
                target = root / 'cmd' / name
                target.mkdir(parents=True)
                (target / 'main.go').write_text('package main\nfunc main() { println("first") }\n')

            def run(*cmd):
                subprocess.run(cmd, cwd=root, check=True, stdout=subprocess.DEVNULL)

            def build():
                run('git', 'add', 'go.mod', 'scripts', 'cmd', 'workflow.yml')
                run('git', '-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.org',
                    '-c', 'commit.gpgsign=false', 'commit', '-qm', 'fixture')
                run('bash', 'scripts/build-server.sh')
                return (root / 'build/SHA256SUMS').read_text().splitlines()

            run('git', 'init', '-q')
            (root / 'workflow.yml').write_text('name: first\n')
            first = build()
            (root / 'workflow.yml').write_text('name: second\n')
            self.assertEqual(first, build())
            (root / 'cmd/linevpn-server/main.go').write_text('package main\nfunc main() { println("changed") }\n')
            changed = build()
            self.assertNotEqual(first[0], changed[0])
            self.assertEqual(first[1], changed[1])

    def test_access_diagnostics_only_report_fixed_categories(self):
        import yaml
        play = yaml.safe_load((SCRIPT.parent.parent / 'deploy/ansible/deploy.yml').read_text())[0]
        task = next(t for t in play['pre_tasks'] if t.get('register') == 'vpn_access_diagnostics')
        code = task['ansible.builtin.command']['argv'][2]
        self.assertTrue(task['no_log'])
        self.assertFalse(task['changed_when'])
        from contextlib import redirect_stdout
        import io
        for ssh, kernel, expected in [
            ('private from 192.0.2.1', 'private', 'clear'),
            ('beginning MaxStartups throttling 192.0.2.1', 'private', 'ssh-admission'),
            ('private', 'nf_conntrack: table full, dropping packet', 'connection-table'),
            ('private', 'Out of memory: Killed process 100 (private)', 'memory'),
            ('drop connection #8 from 192.0.2.1 past MaxStartups',
             'oom-kill:private', 'ssh-admission memory'),
            ('private', '[UFW BLOCK] IN=eth0 OUT= SRC=192.0.2.1 PROTO=TCP DPT=2222\n'
                        '[UFW BLOCK] IN=eth0 OUT= SRC=192.0.2.1 PROTO=TCP DPT=8443', 'firewall-both'),
            ('private', '[UFW BLOCK] IN=eth0 OUT= SRC=192.0.2.1 PROTO=TCP DPT=2222\n'
                        '[UFW BLOCK] IN=eth0 OUT= SRC=192.0.2.2 PROTO=TCP DPT=8443', 'clear'),
            ('private', '[UFW BLOCK] IN=eth0 OUT= SRC=192.0.2.1 PROTO=TCP DPT=2222\n'
                        '[UFW BLOCK] IN=eth0 OUT= SRC=192.0.2.1 PROTO=UDP DPT=8443', 'clear'),
            ('private', '[UFW BLOCK] IN=eth0 OUT= SRC=192.0.2.1 PROTO=UDP DPT=443', 'firewall-udp443'),
            ('private', '[UFW BLOCK] IN= OUT=eth0 DST=192.0.2.1 PROTO=UDP DPT=443', 'clear'),
            (None, None, 'incomplete'),
        ]:
            def read(args, **kw):
                self.assertIn('--since=-6h', args)
                self.assertIn('--lines=1500', args)
                self.assertLessEqual(kw['timeout'], 5)
                if ssh is None:
                    raise subprocess.TimeoutExpired(args, 5)
                return subprocess.CompletedProcess(args, 0, kernel if '-k' in args else ssh)
            stream = io.StringIO()
            with (mock.patch.object(subprocess, 'run', side_effect=read), redirect_stdout(stream),
                  mock.patch.object(sys, 'argv', ['-c', '2222'])):
                exec(code, {})
            self.assertEqual(stream.getvalue().strip(), expected)

    def test_external_ssh_and_web_checks_overlap_and_both_must_pass(self):
        import yaml
        workflow = SCRIPT.parent.parent / '.github/workflows/deploy.yml'
        steps = yaml.safe_load(workflow.read_text())['jobs']['deploy']['steps']
        commands = next(t['run'] for t in steps if 'inventory.github.yml' in t.get('run', ''))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            generated = root / 'deploy/ansible/generated'
            generated.mkdir(parents=True)
            (generated / 'vpn1-public-admin.txt').write_text('true')
            (generated / 'vpn1-reality-sni.txt').write_text('example.org')
            for name, peer in [('ansible', 'python'), ('python', 'ansible')]:
                path = root / name
                path.write_text(f'''#!/bin/bash
touch "$RUNNER_TEMP/{name}"
for i in {{1..100}}; do
    if test -e "$RUNNER_TEMP/{peer}"; then test "$FAIL" != "{name}"; exit $?; fi
    sleep 0.01
done
exit 2
''')
                path.chmod(0o700)
            (root / 'ansible-playbook').write_text('#!/bin/sh\nexit 0\n')
            (root / 'ansible-playbook').chmod(0o700)
            for failure in ['', 'python', 'ansible']:
                for name in ['ansible', 'python']:
                    (root / 'runner' / name).unlink(missing_ok=True)
                result = subprocess.run(['bash', '-e', '-c', commands], cwd=root,
                                        env={'PATH': str(root) + ':/usr/bin:/bin', 'FAIL': failure,
                                             'VPS_KNOWN_HOSTS': '', 'RUNNER_TEMP': str(root / 'runner')},
                                        text=True, capture_output=True, timeout=10)
                self.assertEqual(result.returncode == 0, not failure, result.stderr)
                self.assertTrue(all((root / 'runner' / n).exists() for n in ('ansible', 'python')))

    def test_external_http3_check_uses_public_identity_and_requires_success(self):
        import yaml
        workflow = SCRIPT.parent.parent / '.github/workflows/deploy.yml'
        steps = yaml.safe_load(workflow.read_text())['jobs']['deploy']['steps']
        commands = next(t['run'] for t in steps if 'linevpn-ssh -check' in t.get('run', ''))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            generated = root / 'deploy/ansible/generated'
            generated.mkdir(parents=True)
            pin = secrets.token_urlsafe(32)
            (generated / 'vpn1-bootstrap.txt').write_text(f'linevpn://8.8.8.8:8443?pin={pin}\n')
            (root / 'go').write_text('#!/bin/sh\nprintf "%s" "$*" > args\nexit "$STATUS"\n')
            (root / 'go').chmod(0o700)
            for mode, status, ok in [('true', 0, True), ('true', 1, False), ('false', 1, True), ('', 0, False)]:
                args = root / 'args'
                args.unlink(missing_ok=True)
                (generated / 'vpn1-quic-enabled.txt').write_text(mode + '\n')
                run = subprocess.run(['bash', '-e', '-c', commands], cwd=tmp, capture_output=True, text=True,
                                     env={'PATH': tmp + ':/usr/bin:/bin', 'VPS_HOST': '8.8.8.8', 'STATUS': str(status)})
                self.assertEqual(run.returncode == 0, ok)
                self.assertNotIn(pin, run.stdout + run.stderr)
                self.assertEqual(args.exists(), mode == 'true')
                if mode == 'true':
                    self.assertEqual(args.read_text(), 'run ./cmd/linevpn-ssh -check -endpoint 8.8.8.8:443 -pin ' + pin)

    def test_fresh_remote_ssh_after_restart(self):
        import yaml
        play = yaml.safe_load((SCRIPT.parent.parent / 'deploy/ansible/deploy.yml').read_text())[0]
        tasks = play['tasks']
        readiness = next(t for t in tasks if t.get('register') == 'vpn_readiness')
        fresh = next(t for t in tasks if t.get('ansible.builtin.raw') == 'true')
        self.assertFalse(fresh['changed_when'])
        self.assertGreater(tasks.index(fresh), tasks.index(readiness))
        self.assertIn("!= 'local'", fresh['when'])
        self.assertFalse(fresh['become'])
        self.assertIn('ControlPath=none', fresh['vars']['ansible_ssh_args'])
        self.assertNotIn('ansible_ssh_common_args', fresh['vars'])
        self.assertFalse(fresh.get('ignore_errors', False))

    def test_refuse_incomplete_existing_installation(self):
        import yaml
        play = yaml.safe_load((SCRIPT.parent.parent / 'deploy/ansible/deploy.yml').read_text())[0]
        task = next(t for t in play['pre_tasks'] if t['name'].startswith('Distinguish a fresh'))
        script = task['ansible.builtin.command']['argv'][2]
        initialize = next(t for t in play['tasks'] if '-init-db' in str(t))
        self.assertEqual(initialize['when'], 'vpn_bootstrap.changed')
        self.assertEqual(initialize['become_user'], 'linevpn')
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            config, data, unit = root / 'etc', root / 'state', root / 'service'
            db = data / 'server.db'

            def allowed(ip="8.8.8.8"):
                result = subprocess.run([sys.executable, '-c', script, config, data, unit, ip, ''],
                                        capture_output=True)
                if result.returncode == 0:
                    self.assertEqual(result.stdout.strip(), b'update' if db.exists() else b'new')
                return result.returncode == 0

            self.assertTrue(allowed())
            unit.touch()
            self.assertFalse(allowed())
            unit.unlink()
            config.mkdir()
            (config / 'api-key.pem').touch()
            self.assertFalse(allowed())
            (config / 'server.json').write_text(json.dumps({'database': str(db), 'public_ip': '8.8.8.8'}))
            self.assertFalse(allowed())
            self.assertFalse(data.exists())
            data.mkdir()
            db.touch()
            self.assertFalse(allowed())
            db.write_bytes(b'fixture')
            self.assertTrue(allowed())
            self.assertFalse(allowed("2606:4700:4700::1111"))
            self.assertFalse(allowed("1.1.1.1"))
            identity = config / 'bootstrap.txt'
            identity.write_text('linevpn://1.1.1.1:8443?pin=test')
            self.assertFalse(allowed())
            identity.write_text('linevpn://8.8.8.8:8443?pin=test')
            self.assertTrue(allowed())
            # Simulate another service on UDP 443 without touching a host port.
            with mock.patch('socket.socket') as udp, mock.patch('builtins.print'), mock.patch.object(
                    sys, 'argv', ['-c', str(config), str(data), str(unit), '8.8.8.8', 'true']):
                bind = udp.return_value.__enter__.return_value.bind
                bind.side_effect = OSError('busy')
                with self.assertRaisesRegex(SystemExit, 'UDP 443'):
                    exec(script, {})
                bind.assert_called_once_with(('0.0.0.0', 443))
                sys.argv[5] = 'false'
                exec(script, {})
                sys.argv[5] = 'true'
                settings = json.loads((config / 'server.json').read_text())
                settings['quic_enabled'] = True
                (config / 'server.json').write_text(json.dumps(settings))
                exec(script, {})
                self.assertEqual(bind.call_count, 1)
            db.chmod(0o400)
            self.assertFalse(allowed())

    @unittest.skipUnless(shutil.which('ansible-playbook'), 'requires deployment tools')
    def test_http3_update_on_github_ipv4(self):
        import yaml
        root = SCRIPT.parent.parent
        ansible = root / 'deploy/ansible'
        play = yaml.safe_load((ansible / 'deploy.yml').read_text())[0]
        tasks = [t for t in play['tasks'] if t.get('register') == 'vpn_quic']
        self.assertEqual(len(tasks), 1)
        task = tasks[0]
        self.assertEqual(task.pop('notify'), 'Restart LineVPN')
        inventory = yaml.safe_load((ansible / 'inventory.github.yml').read_text())
        host = inventory['all']['children']['vpn']['hosts']['vpn1']
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'server.json'
            original = {'address': ':8443', 'public_ip': '8.8.8.8', 'public_admin': True,
                        'transport': {'port': 443, 'listen': '0.0.0.0', 'path': '/synthetic'},
                        'quic_ssh_key_hash': 'a' * 64, 'future_field': {'retain': True}}
            path.write_text(json.dumps(original))
            keygen = os.environ.get('LINEVPN_TEST_KEYGEN')
            if not keygen:
                keygen = str(Path(tmp) / 'linevpn-keygen')
                subprocess.run(['go', 'build', '-o', keygen, './cmd/linevpn-keygen'], cwd=root, check=True)
            argv = task['ansible.builtin.command']['argv']
            self.assertEqual(argv[:3], ['/usr/local/bin/linevpn-keygen', '-dir', '/etc/linevpn'])
            argv[0], argv[2] = keygen, tmp
            steps = []
            for kind, ip, choice, result in [
                ('new', '8.8.8.8', host['vpn_quic_enabled'], 'skipped'),
                ('update', '2606:4700:4700::1111', host['vpn_quic_enabled'], 'skipped'),
                ('update', '8.8.8.8', None, 'skipped'),
                ('update', '8.8.8.8', host['vpn_quic_enabled'], 'changed'),
                ('update', '8.8.8.8', host['vpn_quic_enabled'], 'not changed'),
            ]:
                variables = {'vpn_install_kind': {'stdout': kind}, 'vpn_public_ip': ip}
                if choice is not None:
                    variables['vpn_quic_enabled'] = choice
                steps.extend([dict(task, vars=variables), {'ansible.builtin.assert': {'that': 'vpn_quic is ' + result}}])
            playbook = Path(tmp) / 'quic.yml'
            for value, expected in [('', True), ('false', False)]:
                playbook.write_text(yaml.safe_dump([{'hosts': 'localhost', 'connection': 'local',
                    'gather_facts': False, 'vars': {'ansible_python_interpreter': sys.executable}, 'tasks': steps}]))
                run = subprocess.run(['ansible-playbook', '-i', 'localhost,', str(playbook)],
                                     env=dict(os.environ, VPN_QUIC_ENABLED=value), capture_output=True, text=True, timeout=120)
                self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
                self.assertEqual(json.loads(path.read_text()), dict(original, quic_enabled=expected))
            original['transport']['listen'] = '127.0.0.1'
            path.write_text(json.dumps(original))
            run = subprocess.run([keygen, '-dir', tmp, '-quic-enabled=true'], capture_output=True)
            self.assertNotEqual(run.returncode, 0)
            self.assertEqual(path.read_text(), json.dumps(original))

    @unittest.skipUnless(shutil.which('ansible-playbook'), 'requires deployment tools')
    def test_public_admin_requires_explicit_deployment_choice(self):
        import yaml
        play = yaml.safe_load((SCRIPT.parent.parent / 'deploy/ansible/deploy.yml').read_text())[0]
        task = next(t for t in play['tasks'] if t.get('register') == 'vpn_admin_visibility')
        task.pop('notify')
        # Render the actual command locally, replacing only the binary with an argument recorder.
        argv = task['ansible.builtin.command']['argv']
        argv[:1] = [sys.executable, '-c', 'import sys; print(sys.argv[-1])']
        tasks = []
        for choice in (None, '', False, 'false', True, 'true'):
            step = copy.deepcopy(task)
            if choice is not None:
                step['vars'] = {'vpn_public_admin': choice}
            expected = ('vpn_admin_visibility is skipped' if choice in (None, '') else
                        f"vpn_admin_visibility.stdout == '-public-admin={str(choice).lower()}'")
            tasks.extend([step, {'ansible.builtin.assert': {'that': expected}}])
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'visibility.yml'
            path.write_text(yaml.safe_dump([{'hosts': 'localhost', 'connection': 'local',
                'gather_facts': False, 'vars': {'ansible_python_interpreter': sys.executable},
                'tasks': tasks}]))
            result = subprocess.run(['ansible-playbook', '-i', 'localhost,', str(path)],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_public_admin_input(self):
        for value in ('', 'true', 'false'):
            deploy.settings(dict(self.env, VPN_PUBLIC_ADMIN=value))
        for value in ('yes', '1', 'FALSE', ' true ', 'invalid'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                deploy.settings(dict(self.env, VPN_PUBLIC_ADMIN=value))

    def test_verification_matches_configured_admin_visibility(self):
        host = '2606:4700:4700::1111'
        base = 'https://[' + host + ']:8443'
        protected = [('GET', '/panel.html'), ('GET', '/api/admin/accounts'),
                     ('GET', '/api/admin/bootstrap'), ('POST', '/api/admin/bootstrap/rotate'),
                     ('POST', '/api/admin/account'), ('POST', '/api/admin/access-key'),
                     ('POST', '/api/admin/revoke'), ('POST', '/api/admin/logout')]
        assets = {'/': 'text/html', '/style.css': 'text/css',
                  '/app.js': 'text/javascript', '/icon.png': 'image/png'}
        for enabled in (False, True):
            seen = set()
            expected = {('GET', '/healthz'): 200, ('GET', '/readyz'): 200, ('GET', '/api/sync'): 401}
            expected.update({('GET', path): 200 if enabled else 404 for path in assets})
            expected.update({route: 401 if enabled else 404 for route in protected})
            if not enabled:
                expected['POST', '/api/admin/login'] = 404

            def respond(request, timeout):
                self.assertEqual(timeout, 5 if request.full_url.endswith('/readyz') else 20)
                self.assertTrue(request.full_url.startswith(base + '/'))
                self.assertIsNone(request.get_header('Authorization'))
                route = request.get_method(), request.full_url[len(base):]
                seen.add(route)
                code = statuses[route]
                if code != 200:
                    raise deploy.urllib.error.HTTPError(request.full_url, code, 'fixture', {}, None)
                response = mock.MagicMock()
                response.__enter__.return_value = response
                response.status = code
                response.headers = {'Content-Type': assets.get(route[1], 'application/json') + '; charset=utf-8'}
                response.read.return_value = page if route[1] == '/' else b'{"status":"ok"}'
                if route[1] == '/readyz':
                    response.read.return_value = b'{"ok":true}'
                return response

            with mock.patch.object(deploy.ssl, 'create_default_context') as context, \
                 mock.patch.object(deploy.urllib.request, 'build_opener') as opener, \
                 mock.patch.object(deploy.socket, 'create_connection') as tcp:
                statuses = expected.copy()
                page = b'<form id="login-form"></form>'
                opener.return_value.open.side_effect = respond
                deploy.verify(host, 'trusted.pem', public_admin=enabled)
                self.assertEqual(seen, set(expected))
                self.assertEqual(context.call_args_list[0], mock.call(cafile='trusted.pem'))
                self.assertEqual(context.return_value.minimum_version, deploy.ssl.TLSVersion.TLSv1_3)
                self.assertTrue(any(isinstance(h, deploy.NoRedirect) for h in opener.call_args.args))
                tcp.assert_called_once_with((host, 443), timeout=20)
                context.return_value.wrap_socket.assert_called_once()
                for route, want in expected.items():
                    for status in (200, 401, 403, 404, 500):
                        if status == want:
                            continue
                        with self.subTest(enabled=enabled, route=route, status=status):
                            statuses[route] = status
                            with self.assertRaises(RuntimeError):
                                deploy.verify(host, 'trusted.pem', public_admin=enabled)
                            statuses[route] = want
                if enabled:
                    for page in (b'wrong application', b'{"status":"ok"}',
                                 b'<form id="login-form"></form><section id="accounts">'):
                        with self.assertRaises(RuntimeError):
                            deploy.verify(host, 'trusted.pem', public_admin=True)

    @unittest.skipUnless(shutil.which('ansible-playbook'), 'requires deployment tools')
    def test_admin_hash_survives_redeploy(self):
        import yaml
        root = SCRIPT.parent.parent
        with tempfile.TemporaryDirectory() as tmp:
            password_file = Path(tmp) / 'admin-password'
            marker = Path(tmp) / 'restarts'
            keygen = os.environ.get('LINEVPN_TEST_KEYGEN')
            if not keygen:
                keygen = str(Path(tmp) / 'linevpn-keygen')
                subprocess.run(['go', 'build', '-o', keygen, './cmd/linevpn-keygen'],
                               cwd=root, check=True)

            play = yaml.safe_load((root / 'deploy/ansible/deploy.yml').read_text())[0]
            names = ['Ensure administrator password hash', 'Make configuration files read-only for service']
            tasks = [t for t in play['tasks'] if t['name'] in names]
            self.assertEqual([t['name'] for t in tasks], names)
            ensure, permissions = tasks
            self.assertTrue(ensure['no_log'])
            cmd = ensure['ansible.builtin.command']
            self.assertEqual(cmd['argv'], ['/usr/local/bin/linevpn-keygen', '-ensure-admin-password',
                                           '/etc/linevpn/admin-password'])
            cmd['argv'][0], cmd['argv'][2] = keygen, str(password_file)
            self.assertIn('admin-password', permissions['loop'])
            permissions['loop'] = ['admin-password']
            attrs = permissions['ansible.builtin.file']
            self.assertEqual((attrs['owner'], attrs['group']), ('root', 'linevpn'))
            attrs.update(path=str(Path(tmp) / '{{ item }}'), owner=pwd.getpwuid(os.getuid()).pw_name,
                         group=grp.getgrgid(os.getgid()).gr_name)
            # Exercise the actual notification, substituting a counter for systemd.
            handler = next(h for h in play['handlers'] if h['name'] == 'Restart LineVPN')
            self.assertEqual(handler.pop('ansible.builtin.systemd')['state'], 'restarted')
            handler['ansible.builtin.command'] = {
                'argv': [sys.executable, '-c', 'import sys; open(sys.argv[1], "a").write("1")', str(marker)]}
            local_play = [{'hosts': 'localhost', 'gather_facts': False, 'connection': 'local',
                           'vars': {'vpn_admin_password': "{{ lookup('ansible.builtin.env', 'VPN_ADMIN_PASSWORD') }}",
                                    'ansible_python_interpreter': sys.executable},
                           'tasks': tasks, 'handlers': [handler]}]
            playbook = Path(tmp) / 'test.yml'
            playbook.write_text(yaml.safe_dump(local_play))
            command = ['ansible-playbook', '-i', 'localhost,', str(playbook)]

            def run_playbook(password, restarts, success=True):
                marker.write_text('')
                result = subprocess.run(command, env=dict(os.environ, VPN_ADMIN_PASSWORD=password),
                                        capture_output=True, text=True, timeout=180)
                output = result.stdout + result.stderr
                self.assertFalse(password and password in output, 'password in playbook output')
                self.assertFalse('$2' in output, 'hash in playbook output')
                self.assertEqual(result.returncode == 0, success, f'Ansible exited with {result.returncode}')
                self.assertEqual(marker.read_text(), '1' * restarts)

            def snapshot():
                info = password_file.stat()
                self.assertEqual(stat.S_IMODE(info.st_mode), 0o640)
                self.assertEqual((info.st_uid, info.st_gid), (os.getuid(), os.getgid()))
                data = password_file.read_bytes()
                self.assertTrue(len(data) == 60 and data.startswith(b'$2'), 'expected bcrypt')
                return data, info.st_ino, info.st_mtime_ns

            run_playbook('', 0, success=False)
            self.assertFalse(password_file.exists())
            password = secrets.token_urlsafe(24)
            run_playbook(password, 1)
            first = snapshot()
            run_playbook(password, 0)
            self.assertTrue(snapshot() == first, 'identical password rewrote the file')
            run_playbook('', 0)
            self.assertTrue(snapshot() == first, 'omitted password rewrote the file')
            password_file.chmod(0o660)
            run_playbook(password, 0)
            self.assertTrue(snapshot() == first, 'permission repair rewrote the file')
            run_playbook(secrets.token_urlsafe(24), 1)
            rotated = snapshot()
            self.assertTrue(rotated[0] != first[0], 'password change was ignored')
            run_playbook('$2b$broken' + password, 0, success=False)
            self.assertTrue(snapshot() == rotated, 'invalid input overwrote the credential')

            password_file.write_text(password + '\n')
            run_playbook('', 1)
            migrated = snapshot()
            run_playbook(password, 0)
            self.assertTrue(snapshot() == migrated, 'legacy password failed to migrate')


if __name__ == '__main__':
    unittest.main()
