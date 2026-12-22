#!/usr/bin/env python3
"""Inspect the generated installer, rather than grep its generator source."""
import pathlib
import plistlib
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET

root = pathlib.Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory() as temporary:
    work = pathlib.Path(temporary)
    payload = work / 'payload'
    (payload / 'resources/agent').mkdir(parents=True)
    (payload / 'resources/agent/set-agent.exe').write_bytes(b'test payload')
    (payload / 'Сеть.exe').write_bytes(b'test UI')
    output = work / 'package.wxs'
    subprocess.run([sys.executable, str(root / 'packaging/windows/package.py'), str(payload), str(output)], check=True)
    ns = {'w': 'http://wixtoolset.org/schemas/v4/wxs'}
    tree = ET.parse(output)
    action = tree.find('.//w:CustomAction[@Id="RemoveClientState"]', ns)
    assert action is not None
    assert action.attrib['Execute'] == 'deferred' and action.attrib['Impersonate'] == 'no'
    assert action.attrib['Return'] == 'check', 'cleanup failure must retain recovery files'
    assert action.attrib['BinaryRef'] == 'InstallerAgent' and action.attrib['ExeCommand'] == '-uninstall-state'
    scheduled = tree.find('.//w:InstallExecuteSequence/w:Custom[@Action="RemoveClientState"]', ns)
    # Remove registration before WFP cleanup so the operator cannot start a
    # new worker between the service stop and the state removal.
    assert scheduled is not None and scheduled.attrib['After'] == 'DeleteServices'
    assert scheduled.attrib['Condition'] == 'REMOVE~="ALL" AND NOT UPGRADINGPRODUCTCODE', 'upgrades must retain protection'
    service = tree.find('.//w:ServiceControl', ns)
    assert service.attrib['Stop'] == 'both' and service.attrib['Wait'] == 'yes'
    assert service.attrib['Remove'] == 'uninstall'
    grant = tree.find('.//w:CustomAction[@Id="GrantServiceControl"]', ns)
    assert grant is not None and grant.get('FileRef') == 'Agent'
    assert grant.get('ExeCommand') == '-grant-service-control'
    assert (grant.get('Execute'), grant.get('Impersonate'), grant.get('Return')) == ('deferred', 'no', 'check')
    grant_step = tree.find('.//w:InstallExecuteSequence/w:Custom[@Action="GrantServiceControl"]', ns)
    assert grant_step.get('After') == 'CheckServiceReady'
    assert grant_step.get('Condition') == 'NOT Installed AND NOT REMOVE'
    upgrade = tree.find('.//w:MajorUpgrade', ns)
    assert upgrade.attrib['Schedule'] == 'afterInstallInitialize', 'failed upgrades must roll back the old product'
    assert upgrade.attrib.get('AllowSameVersionUpgrades', 'no') == 'no'

plist = plistlib.loads((root / 'packaging/macos/dev.linevpn.agent.plist').read_bytes())
assert plist['ProgramArguments'] == ['/Library/Application Support/LineVPN/service-wrapper.sh']
for script in ('service-wrapper.sh', 'uninstall.sh', 'service-account.sh', 'preinstall', 'postinstall', 'Uninstall-LineVPN.command'):
    subprocess.run(['bash', '-n', str(root / 'packaging/macos' / script)], check=True)
print('PASS: generated MSI removal ordering, checked elevated cleanup, clean-install gate and macOS supervisor packaging')
