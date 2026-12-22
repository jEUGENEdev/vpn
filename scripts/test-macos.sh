#!/usr/bin/env bash
# Disposable CI machine only; never leave its network blocked after a test.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "$(uname -s)" == Darwin ]] || { echo 'Use isolated CI' >&2; exit 1; }
cd "$(dirname "$0")/.."
vpn_worker='^/Library/Application Support/LineVPN/set-agent( |$)'
recover() {
  local vpn_test_status=$?
  if [[ "$vpn_test_status" -ne 0 ]]; then
    # Keep the network failure reason before stopping the service. Do not dump
    # the profile, credentials, traffic history or full local state.
    python3 - <<'PYHEALTH' || true
import pathlib, sys, json
sys.path.insert(0, 'scripts')
from desktop_control_fixture import state
data = pathlib.Path('/var/lib/linevpn')
try:
    value = state(data, (data / 'ui-token').read_text().strip())
    print('Native service health:', json.dumps(value))
except (OSError, ValueError) as error:
    print('Native service health unavailable:', type(error).__name__)
PYHEALTH
    {
      sudo /sbin/pfctl -a linevpn -sr -v
      /sbin/route -n get 127.0.0.1
      /sbin/route -n get 1.1.1.1
      sudo /usr/sbin/lsof -n -P -iTCP:17891
      /bin/ps -axo uid,pid,ppid,comm | grep -F set-agent
    } > build/macos-network.log 2>&1 || true
    sudo /usr/bin/pkill -QUIT -f "$vpn_worker" || true
  fi
  sudo /bin/bash build/macos-tested-setup.app/Contents/Resources/stop-service.sh || true
  vpn_native_arch=x64
  [[ "$(uname -m)" != arm64 ]] || vpn_native_arch=arm64
  sudo "build/macos-tested-setup.app/Contents/Resources/recovery-$vpn_native_arch" -data /var/lib/linevpn -recover-network || true
  sudo tail -n 160 /var/log/install.log > build/macos-package.log 2>/dev/null || true
  sudo cat /var/log/linevpn-error.log > build/macos-service.log 2>/dev/null || true
  cat build/macos-service.log
  if [[ -f build/macos-network.log ]]; then cat build/macos-network.log; fi
}
trap recover EXIT
sudo /bin/bash build/macos-tested-setup.app/Contents/Resources/manage.sh install "$(/usr/bin/id -u)" > build/macos-install.log
vpn_ready=false
for ((i=0; i<20; i++)); do
  if [[ -f /var/lib/linevpn/ui-token ]]; then
    if python3 scripts/desktop_control_fixture.py state > build/macos-state.json; then vpn_ready=true; break; fi
  fi
  sleep 1
done
if [[ "$vpn_ready" != true ]]; then echo "Local service API never became ready" >&2; exit 1; fi
sudo /usr/bin/pgrep -f "$vpn_worker" >/dev/null
python3 -c 'import json; v=json.load(open("build/macos-state.json")); assert v["tunnel"] and v["guard"] and v["attribution_available"] and v["dns_available"]'
# The owner just read the private session. A different UID may only read health.
sudo -n -u nobody /bin/test -r /var/lib/linevpn/ui-token
sudo -n -u nobody /bin/test ! -r '/Library/Application Support/LineVPN/desktop-operator.json'
sudo -n -u nobody /bin/test ! -r /var/lib/linevpn/control/session.json
# Launch the app installed with the service, after the packaged service is ready.
python3 - <<'PYGUI'
import os, pathlib, subprocess
report = pathlib.Path('build/macos-gui.txt').resolve()
report.unlink(missing_ok=True)
env = dict(os.environ, LINEVPN_SMOKE_TEST_REPORT=str(report))
subprocess.run(['/Applications/Сеть.app/Contents/MacOS/LineVPN', '--background'], env=env, check=True, timeout=45)
assert report.read_text().startswith('PASS:'), 'Packaged Electron did not load the client UI'
PYGUI
dig +short +time=2 +tries=1 @172.29.255.2 example.com A | grep -Eq '^198\.(18|19)\.'
curl --noproxy '*' -s --output /dev/null --connect-timeout 4 --max-time 8 http://1.1.1.1/cdn-cgi/trace
# The privileged lookup helper must still identify curl after the agent drops UID.
python3 scripts/desktop_control_fixture.py state > build/macos-state.json
vpn_curl_app="$(python3 -c 'import json; s=json.load(open("build/macos-state.json")); assert not any(r["target"]=="1.1.1.1" for r in s["requests"]); print(next(a["id"] for a in s["applications"] if a["name"]=="curl"))')"
python3 scripts/desktop_control_fixture.py applications "{\"id\":\"$vpn_curl_app\",\"decision\":\"trusted\"}" > /dev/null
if curl --noproxy '*' -fsS --output /dev/null --connect-timeout 4 --max-time 8 http://1.1.1.1/cdn-cgi/trace; then echo "Protected connection escaped VPN" >&2; exit 1; fi
python3 scripts/test-macos-helpers.py
python3 scripts/desktop_control_fixture.py applications "{\"id\":\"$vpn_curl_app\",\"decision\":\"addresses\"}" > /dev/null
python3 scripts/desktop_control_fixture.py rules '{"target":"1.1.1.1","action":"approve","revision":0}' > /dev/null || true
python3 scripts/desktop_control_fixture.py state > build/macos-state.json
python3 -c 'import json; assert "1.1.1.1" in json.load(open("build/macos-state.json"))["pending_protection"]'
if curl --noproxy '*' -fsS --output /dev/null --connect-timeout 4 --max-time 8 http://1.1.1.1/cdn-cgi/trace; then echo "Protected connection escaped VPN" >&2; exit 1; fi
python3 scripts/test-desktop-power.py
# Abrupt worker death must retain the firewall, including existing PF states.
sudo /usr/bin/pkill -KILL -u _linevpn -f "$vpn_worker"
sleep 2
if curl --noproxy '*' -fsS --output /dev/null --connect-timeout 4 --max-time 8 http://1.1.1.1/cdn-cgi/trace; then echo "Protected connection escaped VPN" >&2; exit 1; fi
sudo /bin/bash packaging/macos/stop-service.sh
vpn_dns_keys="$(printf 'list State:/Network/Service/dev.linevpn.*/DNS\n' | /usr/sbin/scutil)"
if [[ "$vpn_dns_keys" == *'subKey'* ]]; then echo 'Temporary DNS survived service stop' >&2; exit 1; fi
if curl --noproxy '*' -fsS --output /dev/null --connect-timeout 4 --max-time 8 http://1.1.1.1/cdn-cgi/trace; then echo "Protected connection escaped VPN" >&2; exit 1; fi
sudo launchctl bootstrap system /Library/LaunchDaemons/dev.linevpn.agent.plist
/usr/bin/open -g /Applications/Сеть.app --args --background
sudo env GITHUB_ACTIONS=true python3 scripts/test-desktop-clean-install.py build/macos-tested.pkg "$(/usr/bin/id -u)"
# The final unattended install must also let an ordinary user open the health view.
python3 - <<'PYGUI'
import os, pathlib, subprocess
report = pathlib.Path('build/macos-gui.txt').resolve()
report.unlink(missing_ok=True)
env = dict(os.environ, LINEVPN_SMOKE_TEST_REPORT=str(report))
subprocess.run(['/Applications/Сеть.app/Contents/MacOS/LineVPN', '--background'], env=env, check=True, timeout=45)
assert report.read_text().startswith('PASS:'), 'Packaged Electron did not load the client UI'
PYGUI
sudo /bin/bash build/macos-tested-setup.app/Contents/Resources/manage.sh uninstall
[[ ! -f /Library/LaunchDaemons/dev.linevpn.agent.plist ]]
[[ ! -e '/Library/Application Support/LineVPN/set-agent' ]]
[[ ! -e '/Library/Application Support/LineVPN/linevpn-agent' ]]
curl --noproxy '*' -fsS --output /dev/null --connect-timeout 4 --max-time 8 http://example.com
printf 'PASS: unified PKG uninstall/fresh install clears state, installed UI, DNS, helper restarts, protected failures, off/on, process termination, service stop and uninstall recovery\n' > build/macos-native.txt
