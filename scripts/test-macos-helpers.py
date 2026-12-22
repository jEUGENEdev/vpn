"""Inject faults only into the installed worker's children on disposable macOS CI."""
import ipaddress
import os
import pathlib
import socket
import subprocess
import sys
import time

from desktop_control_fixture import owner_state

if sys.platform != "darwin" or os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted" or not __debug__:
    raise SystemExit("Use isolated macOS CI with assertions enabled")

data = pathlib.Path("/var/lib/linevpn")
agent = "/Library/Application Support/LineVPN/set-agent"
owner = agent + " --lookup-owner"


def pids(uid, command, parent=None):
    args = ["sudo", "-n", "/usr/bin/pgrep", "-u", uid, "-f", "-x"]
    if parent is not None:
        args += ["-P", str(parent)]
    result = subprocess.run(args + [command], capture_output=True, text=True, timeout=5)
    if result.returncode == 1:  # no matching processes during launchd restart
        return []
    result.check_returncode()
    return [int(pid) for pid in result.stdout.split()]


def workers():
    return pids("_linevpn", agent + " -data " + str(data))


def blocked():
    # Keep the original trusted executable and unlisted IP, with no configured VPN.
    # Any HTTP response (including a 4xx or 5xx) means the connection escaped.
    probe = subprocess.run(["curl", "-q", "--noproxy", "*", "-s", "-o", os.devnull,
                            "-w", "%{http_code}", "--connect-timeout", "4", "--max-time", "6",
                            "http://1.1.1.1/cdn-cgi/trace"], capture_output=True, timeout=8)
    assert probe.returncode != 0 and probe.stdout == b"000", "Trusted curl bypassed VPN"


# Keep the original identity across workers. The new worker can have a policy
# without any observations, so a saved decision alone cannot prove attribution.
curl_id, = [app["id"] for app in owner_state(data)["applications"]
            if app.get("name") == "curl" and app.get("decision") == "trusted"]


def curl_seen(snapshot):
    for app in snapshot.get("applications") or []:
        if app.get("id") == curl_id:
            assert app.get("decision") == "trusted", "Trusted curl policy changed"
            return app.get("last_seen")
    return None


def wait_restarted(previous):
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        blocked()
        current = workers()
        if len(current) == 1 and current[0] != previous:
            try:
                snapshot = owner_state(data)
            except (OSError, ValueError, RuntimeError):
                continue
            if (not snapshot["power_error"] and not snapshot["power_transition"]
                    and all(snapshot[k] for k in ("vpn_enabled", "guard", "tunnel",
                                                  "attribution_available", "dns_available"))):
                before = curl_seen(snapshot)
                blocked()
                try:
                    after = curl_seen(owner_state(data))
                except (OSError, ValueError, RuntimeError):
                    continue
                if after and after != before and workers() == current and time.monotonic() < deadline:
                    return
        time.sleep(.25)
    raise AssertionError("No healthy replacement worker with fresh curl attribution")


for child, signal in [(owner, "STOP"), (owner, "KILL"), ("/usr/sbin/scutil", "KILL")]:
    worker, = workers()
    pid, = pids("0", child, worker)  # exclude short-lived scutil reads after setuid
    try:
        subprocess.run(["sudo", "-n", "/bin/kill", "-" + signal, str(pid)], check=True)
        wait_restarted(worker)  # first curl forces an owner read timeout on STOP
    finally:
        # A stopped root helper cannot read EOF until resumed. It may now be orphaned.
        if signal == "STOP" and pid in pids("0", owner):
            subprocess.run(["sudo", "-n", "/bin/kill", "-CONT", str(pid)], check=True)

    # A cached positive answer and a persisted application entry are insufficient.
    addresses = socket.getaddrinfo(f"probe-{time.time_ns()}.example.com", 443, family=socket.AF_INET)
    assert addresses and all(ipaddress.ip_address(a[4][0]) in ipaddress.ip_network("198.18.0.0/15")
                             for a in addresses), "System resolver missed tunnel DNS"
    blocked()

print("PASS: owner timeout, owner loss and scutil exit recovered under launchd")
