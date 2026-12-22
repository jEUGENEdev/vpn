import base64
import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
BASH = os.environ.get('TEST_BASH', 'bash')
spec = importlib.util.spec_from_file_location('remote', ROOT / 'scripts/deploy-remote.py')
remote = importlib.util.module_from_spec(spec)
spec.loader.exec_module(remote)


class RemoteDeploymentTest(unittest.TestCase):
    def test_admin_mode_roundtrip_from_pipe_to_inventory(self):
        admin = "Admin'$(){{literal}}\u2028password"
        for mode in ('', 'true', 'false'):
            with self.subTest(mode=mode):
                payload = f'8.8.8.8\n2222\n{admin}\n{mode}\n'.encode()
                self.assertEqual(remote.read_input(io.BytesIO(payload)), ('8.8.8.8', 2222, admin, mode))
                inventory = remote.local_inventory('8.8.8.8', 2222, mode)
                self.assertEqual(inventory['all']['children']['vpn']['hosts']['vpn1']['vpn_public_admin'], mode)
                self.assertEqual(inventory['all']['children']['vpn']['hosts']['vpn1']['vpn_ssh_port'], 2222)

    def test_invalid_remote_input(self):
        for host,port,admin in [('127.0.0.1','22','a'*20),('8.8.8.8','0','a'*20),('8.8.8.8','22','я'*40),('8.8.8.8','22',' '+'a'*20)]:
            with self.subTest(host=host), self.assertRaises(ValueError):
                remote.read_input(io.BytesIO(f'{host}\n{port}\n{admin}\nfalse\n'.encode()))
        for suffix in ('', '1\n', 'TRUE\n', 'false\ntrue\n'):
            with self.subTest(suffix=suffix), self.assertRaises(ValueError):
                remote.read_input(io.BytesIO(f'8.8.8.8\n22\n{"a"*20}\n{suffix}'.encode()))

    def test_verifier_uses_persisted_boolean_and_checks_explicit_choice(self):
        for fields, requested, expected in (({}, '', False), ({'public_admin': True}, '', True),
                                           ({'public_admin': False}, 'false', False),
                                           ({'public_admin': True}, 'false', None),
                                           ({'public_admin': 'false'}, '', None)):
            cfg = json.dumps({'transport': {'sni': 'example.org'}, **fields})
            with self.subTest(fields=fields, requested=requested), \
                 mock.patch.object(Path, 'read_text', return_value=cfg), \
                 mock.patch.object(remote.importlib.util, 'spec_from_file_location'), \
                 mock.patch.object(remote.importlib.util, 'module_from_spec') as actions:
                verify = actions.return_value.verify
                if expected is None:
                    with self.assertRaises(ValueError):
                        remote.verify_server('8.8.8.8', 'trusted.pem', requested)
                    verify.assert_not_called()
                else:
                    self.assertEqual(remote.verify_server('8.8.8.8', 'trusted.pem', requested),
                                     ('example.org', expected))
                    verify.assert_called_once_with('8.8.8.8', 'trusted.pem', 'example.org', public_admin=expected)

    def test_prebuilt_binary_checksums_reject_corruption_and_links(self):
        for failure in ('checksum','symlink',None):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as tmp:
                root=Path(tmp);build=root/'build';build.mkdir()
                names=['linevpn-server-linux-amd64','linevpn-keygen-linux-amd64']
                for name in names: (build/name).write_bytes(b'synthetic binary')
                manifest=''.join(hashlib.sha256(b'synthetic binary').hexdigest()+'  '+name+'\n' for name in names)
                (build/'SHA256SUMS').write_text(manifest)
                if failure=='checksum': (build/names[0]).write_bytes(b'corrupted')
                if failure=='symlink':
                    (build/names[0]).unlink();(build/names[0]).symlink_to(build/names[1])
                with mock.patch.object(remote,'ROOT',root):
                    if failure:
                        with self.assertRaises(RuntimeError): remote.verify_binaries()
                    else: remote.verify_binaries()

    def test_remote_failures_do_not_emit_success_or_secrets(self):
        for failure in ('binaries', 'ansible', 'health', None):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                output = io.StringIO()
                generated = root / 'deploy/ansible/generated'
                generated.mkdir(parents=True)
                (generated / 'vpn1-bootstrap.txt').write_text('linevpn://8.8.8.8:8443?pin=test')
                (generated / 'vpn1-api-cert.pem').write_text('test certificate')
                password = "admin'$(literal){{value}}"
                calls = []

                def fake_run(command, env=None):
                    command = [str(x) for x in command]
                    calls.append((command, (env or {}).copy()))
                    self.assertNotIn(password, ' '.join(command))
                    if command[0].endswith('ansible-playbook'):
                        self.assertEqual(env['VPN_ADMIN_PASSWORD'], password)
                        data = Path(command[2]).read_text()
                        self.assertNotIn(password, data)
                        self.assertEqual(json.loads(data)['all']['children']['vpn']['hosts']['vpn1']['ansible_connection'], 'local')
                        if failure == 'ansible':
                            raise RuntimeError('ansible failed')
                    else:
                        self.assertNotIn('VPN_ADMIN_PASSWORD', env or {})

                with mock.patch.object(remote, 'ROOT', root), mock.patch.object(remote, 'TOOLS', root / 'tools'), \
                     mock.patch.object(remote, 'verify_binaries', side_effect=RuntimeError('binary checksum failed') if failure == 'binaries' else None), mock.patch.object(remote,'prepare_tools'), \
                     mock.patch.object(remote, 'run', side_effect=fake_run), \
                     mock.patch.object(remote, 'verify_server', return_value=('example.org', False), side_effect=RuntimeError('health failed') if failure == 'health' else None) as verify, \
                     contextlib.redirect_stdout(output):
                    if failure:
                        with self.assertRaises(RuntimeError):
                            remote.deploy('8.8.8.8', 22, password)
                    else:
                        remote.deploy('8.8.8.8', 22, password)
                self.assertNotIn(password, output.getvalue())
                self.assertEqual('LINEVPN_REMOTE_OK=1' in output.getvalue(), failure is None)
                self.assertEqual('LINEVPN_PUBLIC_ADMIN=false' in output.getvalue(), failure is None)
                if failure in ('binaries', 'ansible'):
                    verify.assert_not_called()


class ShellLauncherTest(unittest.TestCase):
    def run_launcher(self, failure='', overrides=None):
        with tempfile.TemporaryDirectory(prefix='vpn source ') as tmp:
            tmp = Path(tmp)
            root = tmp / 'repo'
            root.mkdir()
            manifest = (ROOT / 'deploy/source-files.txt').read_text().splitlines()
            for entry in manifest + ['deploy/source-files.txt', 'deploy.sh', 'scripts/deploy-bootstrap.sh']:
                src, dest = ROOT / entry, root / entry
                dest.parent.mkdir(parents=True, exist_ok=True)
                if src.is_dir():
                    shutil.copytree(src, dest)
                else:
                    shutil.copy2(src, dest)
            tools = tmp / 'bin'
            tools.mkdir()
            stub = tools / 'ssh'
            stub.write_text('''#!/usr/bin/env python3
import base64,json,os,pathlib,subprocess,sys
state=pathlib.Path(os.environ['TEST_STATE'])
args=sys.argv[1:]
if args==['-V']:
 print('OpenSSH_9.9p1');sys.exit(0)
with (state/'args').open('a') as f:f.write(json.dumps(args)+'\\n')
answer=subprocess.check_output([os.environ['SSH_ASKPASS']],env=os.environ).decode().rstrip('\\n')
if answer!=os.environ['TEST_PASSWORD']:sys.exit(91)
cmd=args[-1]
if 'mktemp -d' in cmd:
 if os.environ['TEST_FAIL']=='ssh':sys.exit(1)
 print('/dev/shm/linevpn-deploy.1234abcd')
elif 'source.tar.gz' in cmd:(state/'archive.tar.gz').write_bytes(sys.stdin.buffer.read())
elif cmd.startswith('umask'):(state/'input').write_bytes(sys.stdin.buffer.read())
elif 'cat >' in cmd:sys.stdin.buffer.read()
elif cmd.startswith('bash '):
 if os.environ['TEST_FAIL']=='deploy':sys.exit(1)
 print('LINEVPN_PROFILE_B64='+base64.b64encode(b'linevpn://8.8.8.8:8443?pin=test\\n').decode())
 print('LINEVPN_CERT_B64='+base64.b64encode(b'certificate').decode())
 print('LINEVPN_REALITY_SNI_B64='+base64.b64encode(b'example.org').decode())
 if os.environ['TEST_MODE']:print('LINEVPN_PUBLIC_ADMIN='+os.environ['TEST_MODE'])
 print('LINEVPN_REMOTE_OK=1')
elif cmd=='true' and os.environ['TEST_FAIL']=='reconnect':sys.exit(255)
''')
            stub.chmod(0o755)
            password = "ssh' $() & {{password}}"
            admin = 'admin\" $() & {{password}}'
            env = dict(os.environ, PATH=str(tools) + os.pathsep + os.environ['PATH'],
                       VPS_HOST='8.8.8.8', VPS_PORT='22', VPS_USERNAME='root', VPS_PASSWORD=password, VPN_ADMIN_PASSWORD=admin,
                       TEST_STATE=str(tmp), TEST_PASSWORD=password, TEST_FAIL=failure, TEST_MODE='true')
            env.pop('VPN_PUBLIC_ADMIN', None)
            env.update(overrides or {})
            code = 'source ./deploy.sh; prepare_source() { tar -czf "$linevpn_tmp/source.tar.gz" -C "$linevpn_root" -T "$linevpn_root/deploy/source-files.txt"; }; verify_public() { [[ ${2:-} == example.org && ${3:-} == "$TEST_MODE" ]] || return 99; return ' + ('1' if failure == 'port' else '0') + '; }; main'
            result = subprocess.run([BASH, '-c', code], cwd=root, env=env, capture_output=True, text=True, timeout=45)
            combined = result.stdout + result.stderr
            self.assertNotIn(password, combined)
            self.assertNotIn(admin, combined)
            commands = (tmp / 'args').read_text() if (tmp / 'args').exists() else ''
            self.assertNotIn(password, commands)
            self.assertNotIn(admin, commands)
            if (tmp / 'input').exists():
                mode = env.get('VPN_PUBLIC_ADMIN', '')
                self.assertEqual((tmp / 'input').read_text(), f"8.8.8.8\n{env['VPS_PORT']}\n{password}\n{admin}\n{mode}\n")
            if (tmp / 'archive.tar.gz').exists():
                with tarfile.open(tmp / 'archive.tar.gz') as archive:
                    names = archive.getnames()
                    self.assertIn('go.mod', names)
                    self.assertIn('scripts/deploy-remote.py', names)
                    self.assertFalse(any('vault.yml' in n or n.endswith('/input') or '.git/' in n or 'generated/' in n for n in names))
            return result, commands

    def test_four_values_with_prebuilt_payload(self):
        result, commands = self.run_launcher()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('Deployment verified:', result.stdout)
        self.assertIn('Admin: https://8.8.8.8:8443/', result.stdout)
        self.assertIn('StrictHostKeyChecking=accept-new', commands)
        self.assertIn('PubkeyAuthentication=yes', commands)
        self.assertNotIn('LINEVPN_SSH_PASSWORD', commands)

    def test_local_mode_never_advertises_public_login(self):
        result, _ = self.run_launcher(overrides={'VPN_PUBLIC_ADMIN': 'false', 'TEST_MODE': 'false'})
        self.assertEqual(result.returncode, 0)
        self.assertNotIn('Admin: https://8.8.8.8:8443/', result.stdout)
        self.assertIn('https://127.0.0.1:8444/', result.stdout)

    def test_new_login_uses_external_port_and_known_key(self):
        result, calls = self.run_launcher(overrides={'VPS_PORT': '22022'})
        self.assertEqual(result.returncode, 0, result.stderr)
        commands = [json.loads(line) for line in calls.splitlines()]
        checks = [args for args in commands if args[-1] == 'true']
        self.assertEqual(len(checks), 1)
        check = checks[0]
        self.assertEqual(check[check.index('-p') + 1], '22022')
        self.assertEqual(check[check.index('-S') + 1], 'none')
        self.assertEqual(check[-2], 'root@8.8.8.8')
        self.assertIn('StrictHostKeyChecking=yes', check)
        self.assertNotIn('StrictHostKeyChecking=accept-new', check)
        self.assertTrue(any(args[-1].startswith('bash ') for args in commands[:commands.index(check)]))

    def test_invalid_or_mismatched_mode_never_reports_success(self):
        for mode in ('', 'yes', 'true'):
            with self.subTest(mode=mode):
                result, _ = self.run_launcher(overrides={'VPN_PUBLIC_ADMIN': 'false', 'TEST_MODE': mode})
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn('Deployment verified:', result.stdout)

    def test_failed_ssh_remote_deploy_or_public_port_never_report_success(self):
        for stage in ('ssh', 'deploy', 'port', 'reconnect'):
            with self.subTest(stage=stage):
                result, commands = self.run_launcher(stage)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn('Deployment verified:', result.stdout)
                if stage != 'ssh':
                    self.assertIn('rm -rf', commands)

    def test_invalid_inputs_stop_before_ssh(self):
        for overrides in ({'VPS_HOST': '8.8.8.8;whoami'}, {'VPS_USERNAME': '-oProxyCommand=id'},
                          {'VPN_PUBLIC_ADMIN': 'TRUE'}, {'VPS_PORT': '0'}, {'VPN_ADMIN_PASSWORD': 'я' * 40}, {'VPS_PASSWORD': 'a\nb'}):
            with self.subTest(overrides=overrides):
                result, commands = self.run_launcher(overrides=overrides)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(commands, '')


if __name__ == '__main__':
    unittest.main()
