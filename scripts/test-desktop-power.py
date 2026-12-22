#!/usr/bin/env python3
"""Real native off/on and restart regression; disposable CI hosts only."""
import http.client
import ipaddress
import json
import os
import pathlib
import platform
import socket
import subprocess
import time
import urllib.request

from desktop_control_fixture import (
    operator_session, owner_state, pinned_call, public_certificate, public_opener,
    request as approve, state as public_state,
)

assert os.environ.get("GITHUB_ACTIONS") == "true", "Use an isolated CI machine"
mac = platform.system() == "Darwin"
assert mac or platform.system() == "Windows"
data = pathlib.Path("/var/lib/linevpn") if mac else pathlib.Path(os.environ["PROGRAMDATA"]) / "LineVPN"
token = (data / "ui-token").read_text().strip()
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

# Exercise the installed operator ACL and the real pinned service as the
# initiating user. A nonexistent ticket checks authorization without a dialog.
operator = operator_session(data)
certificate = public_certificate(data)
for bearer, expected in ((token, 403), (operator["status_token"], 403), (operator["token"], 409)):
    pinned_call(certificate, "https://127.0.0.1:17891/local/control/confirm", bearer,
                {"id": "missing", "receipt": "missing"}, expected=expected)


# Authorize once. The same scoped grant must survive every worker restart.
settings_grant = approve(data, token, 'settings-session', {})['token']


def api(body=None):
    if body is None:
        return public_state(data, (data / "ui-token").read_text().strip())
    req = urllib.request.Request(
        'https://127.0.0.1:17891/local/control/settings/vpn',
        data=json.dumps(body).encode(),
        headers={'Authorization': 'Bearer ' + settings_grant, 'Content-Type': 'application/json'})
    with public_opener(data).open(req, timeout=30) as response:
        return json.load(response)


def ready(enabled):
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        try:
            state = api()
            details = owner_state(data) if mac else None
        except (OSError, ValueError, RuntimeError):
            time.sleep(.25)
            continue
        # A failed startup can be retried by the next worker. Keep the
        # original deadline and require all views to confirm the final mode.
        views = (state, details) if mac else (state,)
        if time.monotonic() >= deadline:
            break
        if all(not view["power_error"] and not view["power_transition"]
               and view["vpn_enabled"] is enabled for view in views):
            assert state["tunnel"] == enabled and state["guard"] == enabled, "Inconsistent tunnel/guard status"
            if not mac and not enabled and os.environ.get("LINEVPN_NATIVE_RECOVERY_TEST") == "1":
                probe = pathlib.Path(os.environ["RUNNER_TEMP"]) / "linevpn-wfp.test.exe"
                subprocess.run([str(probe), "-test.run=^TestNativeWFPState$"], check=True,
                               env={**os.environ, "LINEVPN_WFP_EXPECT": "removed"})
            if mac:
                assert details["dns_available"] is enabled and details["attribution_available"] is enabled
            return
        time.sleep(.25)
    raise AssertionError("Native power transition did not finish")


def direct_works():
    addresses = socket.getaddrinfo("example.com", 443, type=socket.SOCK_STREAM)
    assert addresses
    fake = (ipaddress.ip_network("198.18.0.0/15"), ipaddress.ip_network("240.0.0.0/8"),
            ipaddress.ip_network("fd04:6c69:6e65::/96"))
    assert all(not any(ipaddress.ip_address(a[4][0]) in prefix for prefix in fake) for a in addresses), addresses
    with opener.open("http://1.1.1.1/cdn-cgi/trace", timeout=8) as response:
        assert response.status == 200


def tunnel_dns_works():
    # Use the OS resolver and an uncached name, not an explicit @TUN DNS query.
    addresses = socket.getaddrinfo("linevpn-probe-%d.example.com" % time.time_ns(), 443,
                                  family=socket.AF_INET, type=socket.SOCK_STREAM)
    assert addresses and all(ipaddress.ip_address(a[4][0]) in ipaddress.ip_network("198.18.0.0/15") for a in addresses), addresses


for cycle in range(2):
    api({"enabled": False, "confirm": True})
    ready(False)
    direct_works()
    if cycle == 0:
        pinned_call(public_certificate(data), "https://127.0.0.1:17891/local/state",
                    operator["status_token"], expected=401)
        assert owner_state(data)["vpn_enabled"] is False
        # Stopping an explicitly disabled service must leave ordinary internet.
        if mac:
            # bootout returns before launchd has finished reaping the job.
            # Use the shipped bounded stop/wait sequence before bootstrap.
            subprocess.run(["sudo", "bash", "packaging/macos/stop-service.sh"], check=True)
        else:
            subprocess.run(["powershell", "-NoProfile", "-Command", "Stop-Service LineVPN"], check=True)
        direct_works()
        if mac:
            subprocess.run(["sudo", "launchctl", "bootstrap", "system", "/Library/LaunchDaemons/dev.linevpn.agent.plist"], check=True)
        else:
            subprocess.run(["powershell", "-NoProfile", "-Command", "Start-Service LineVPN"], check=True)
        ready(False)
        direct_works()
    api({"enabled": True})
    ready(True)
    tunnel_dns_works()
    # The calling platform test pinned this IP without a configured server.
    # Do not follow redirects or treat an HTTP error status as a blocked socket.
    probe = http.client.HTTPConnection("1.1.1.1", timeout=4)
    try:
        probe.request("GET", "/cdn-cgi/trace")
        response = probe.getresponse()
    except OSError:
        pass
    else:
        raise AssertionError(f"Protected address returned HTTP {response.status} with VPN offline")
    finally:
        probe.close()
print("PASS: full off/on, restored DNS, off survives restart, offline enable blocks protected access")
