"""Exercise the actual release preflight; never builds or publishes an installer."""
import json
import release_assets
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parent.parent


def workflow(name):
    return yaml.load((ROOT / '.github/workflows' / name).read_text(), Loader=yaml.BaseLoader)


class WorkflowTests(unittest.TestCase):
    def test_server_deployment_and_installer_release_have_separate_triggers(self):
        build = workflow('build.yml')
        self.assertEqual(set(build['on']), {'workflow_dispatch', 'push', 'pull_request'})
        self.assertEqual(build['on']['pull_request']['paths'], ['packaging/installer-release.txt'])
        self.assertEqual(build['on']['push'], {'branches': ['main'], 'paths': ['packaging/installer-release.txt']})
        publish = build['on']['workflow_dispatch']['inputs']['publish']
        self.assertEqual(publish['default'], 'false')
        self.assertEqual(publish['type'], 'boolean')
        checks = workflow('checks.yml')
        self.assertIn('pull_request', checks['on'])
        self.assertIn('push', checks['on'])
        self.assertEqual(set(checks['jobs']), {'security', 'test'})
        deploy = workflow('deploy.yml')
        for event in ('push', 'pull_request'):
            paths = deploy['on'][event]['paths']
            self.assertIn('deploy.sh', paths)
            self.assertIn('cmd/linevpn-server/**', paths)
            self.assertIn('internal/ui/admin/**', paths)
            self.assertNotIn('internal/ui/**', paths)
            self.assertNotIn('apps/**', paths)
        self.assertEqual(set(deploy['jobs']['deploy']['needs']),
                         {'security', 'validate'})
        self.assertEqual(set(deploy['jobs']), {'security', 'validate', 'deploy'})
        self.assertNotIn('always()', deploy['jobs']['deploy']['if'])
        self.assertIn("github.ref == 'refs/heads/main'", deploy['jobs']['deploy']['if'])
        self.assertIn("github.event_name != 'pull_request'", deploy['jobs']['deploy']['if'])
        launchers = workflow('deployment-launchers.yml')
        self.assertEqual(set(launchers['jobs']), {'validate-windows', 'validate-macos'})
        self.assertNotIn('secrets.', str(launchers))
        self.assertNotIn('linevpn-deploy-', str(launchers))
        self.assertNotIn('android', deploy['jobs']['deploy']['needs'])

    def test_actual_release_preflight_accepts_rebuilds_and_guards_publication(self):
        step = next(s for s in workflow('build.yml')['jobs']['prepare']['steps'] if s.get('id') == 'release')
        cases = [
            # Rebuild an already published version without publication or signing secrets.
            ('false', 'refs/heads/main', '0.4.0', '0.4.0-preview', True),
            ('false', 'refs/heads/feature', '0.4.0', '0.4.0-preview', True),
            ('true', 'refs/heads/main', '0.4.0', '0.4.0-preview', False),
            ('true', 'refs/heads/main', '0.3.0', '0.4.0-preview', False),
            ('true', 'refs/heads/feature', '0.4.1', '0.4.0-preview', False),
            ('true', 'refs/heads/main', '0.4.1', '0.4.0-preview', True),
        ]
        cases = [(*case, None) for case in cases] + [
            ('true', 'refs/heads/main', '0.4.1', '0.4.0-preview', True, '0.4.1'),
            ('true', 'refs/heads/main', '0.4.1', '0.4.0-preview', True, '0.4.1\nRetry after checks'),
            ('true', 'refs/heads/main', '0.4.1', '0.4.0-preview', False, '0.4.2'),
            ('true', 'refs/heads/feature', '0.4.1', '0.4.0-preview', False, '0.4.1'),
        ]
        for publish, ref, current, previous, success, marker in cases:
            with self.subTest(publish=publish, ref=ref, current=current), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root / 'scripts').mkdir()
                (root / 'apps/desktop').mkdir(parents=True)
                (root / 'installers/current').mkdir(parents=True)
                shutil.copy2(ROOT / 'scripts/package_version.py', root / 'scripts/package_version.py')
                (root / 'apps/desktop/package.json').write_text(json.dumps({'version': current}))
                (root / 'apps/desktop/package-lock.json').write_text(json.dumps({'version': current, 'packages': {'': {'version': current}}}))
                (root / 'installers/current/manifest.json').write_text(json.dumps({'version': previous}))
                if marker is not None:
                    (root / 'packaging').mkdir()
                    (root / 'packaging/installer-release.txt').write_text(marker + '\n')
                output = root / 'output'
                env = dict(os.environ, PUBLISH_REQUESTED=publish, GITHUB_REF=ref, GITHUB_OUTPUT=str(output),
                           GITHUB_EVENT_NAME='push' if marker is not None else 'workflow_dispatch')
                result = subprocess.run(['bash', '-e', '-o', 'pipefail', '-c', step['run']], cwd=root,
                                        env=env, text=True, capture_output=True, timeout=15)
                self.assertEqual(result.returncode == 0, success, result.stdout + result.stderr)
                if success:
                    self.assertEqual(output.read_text(), f'publish={publish}\n')
                else:
                    self.assertFalse(output.exists())

    def test_native_windows_go_flags_are_single_arguments(self):
        script = (ROOT / 'scripts/test-windows.ps1').read_text(encoding='utf-8-sig')
        invocations = [line for line in script.splitlines() if line.strip().startswith('& $wfpTest ')]
        self.assertEqual(len(invocations), 2)
        for line in invocations:
            self.assertRegex(line.strip(), r"^& \$wfpTest '-test\.run=[^']+' '-test\.v'$")

    def test_release_dependencies_and_credentials_stay_main_only(self):
        jobs = workflow('build.yml')['jobs']
        for job in ('android', 'windows', 'macos', 'test'):
            self.assertIn('security', jobs[job]['needs'])
            self.assertIn('prepare', jobs[job]['needs'])
        signing = [step for step in jobs['android']['steps'] if 'secrets.ANDROID_' in str(step)]
        self.assertEqual(len(signing), 1)
        self.assertNotIn('secrets.', str(jobs['android'].get('env', {})))
        self.assertIn("github.ref == 'refs/heads/main'", signing[0]['if'])
        self.assertIn("needs.prepare.outputs.publish == 'true'", signing[0]['if'])
        self.assertIn('app-release-unsigned.apk', signing[0]['run'])
        self.assertNotIn('app-debug.apk', signing[0]['run'])
        for name in ('ANDROID_STORE_PASSWORD', 'ANDROID_KEY_ALIAS', 'ANDROID_KEY_PASSWORD', 'ANDROID_KEYSTORE_BASE64'):
            self.assertIn('secrets.' + name, signing[0]['env'][name])
        publish = jobs['publish-current']
        for dependency in ('prepare', 'test', 'android', 'windows', 'macos'):
            self.assertIn(dependency, publish['needs'])
        self.assertIn("github.ref == 'refs/heads/main'", publish['if'])
        self.assertIn('inputs.publish', publish['if'])
        self.assertEqual(workflow('build.yml')['permissions']['contents'], 'read')
        self.assertEqual(publish['permissions']['contents'], 'write')

    def test_release_draft_rejects_missing_or_corrupt_assets(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            current, dest = root / 'current', root / 'release'
            current.mkdir()
            entries = []
            for suffix in release_assets.PLATFORMS:
                file = current / ('Сеть-0.4.3-' + suffix)
                file.write_bytes(suffix.encode())
                entries.append({'name': file.name, 'size': file.stat().st_size, 'sha256': release_assets.digest(file)})
            (current / 'manifest.json').write_text(json.dumps({'version': '0.4.3-preview',
                'source_commit': 'fixture', 'android_version_code': 4003, 'files': entries}))
            release_assets.stage(current, dest, '0.4.3', 'fixture', 'https://example.org')
            assets = [{'name': f.name, 'size': f.stat().st_size, 'state': 'uploaded',
                       'digest': 'sha256:' + release_assets.digest(f)} for f in dest.iterdir()]
            draft = {'tag_name': 'test', 'draft': True, 'target_commitish': 'fixture', 'assets': assets}
            release_assets.verify([draft], dest, 'test', 'fixture')
            for invalid in [dict(draft, draft=False), dict(draft, target_commitish='old'),
                            dict(draft, assets=assets[:-1]),
                            dict(draft, assets=[dict(assets[0], digest='bad')] + assets[1:])]:
                with self.assertRaises(ValueError):
                    release_assets.verify([invalid], dest, 'test', 'fixture')

    def test_macos_promotion_requires_explicit_artifact_and_main_security_gate(self):
        promotion = workflow('publish-macos.yml')
        self.assertEqual(set(promotion['on']), {'workflow_dispatch'})
        self.assertEqual(set(promotion['on']['workflow_dispatch']['inputs']), {'run_id', 'sha256'})
        self.assertEqual(promotion['permissions']['contents'], 'read')
        publish = promotion['jobs']['publish-current']
        self.assertEqual(publish['needs'], 'security')
        self.assertIn("github.ref == 'refs/heads/main'", publish['if'])
        self.assertEqual(publish['permissions'], {'contents': 'write', 'actions': 'read'})
        builds = workflow('build.yml')['concurrency']
        self.assertEqual(promotion['concurrency']['group'], builds['group'])
        self.assertEqual(promotion['concurrency']['cancel-in-progress'], 'false')
        self.assertEqual(builds['cancel-in-progress'], "${{ github.event_name == 'pull_request' }}")


if __name__ == '__main__':
    unittest.main()
