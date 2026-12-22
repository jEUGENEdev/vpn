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


def trusted_curl(snapshot):
    app, = [a for a in snapshot["applications"] if a["name"] == "curl" and a["decision"] == "trusted"]
    return app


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
                return trusted_curl(snapshot)
        time.sleep(.25)
    raise AssertionError("launchd did not restore the network worker")


for child, signal in [(owner, "STOP"), (owner, "KILL"), ("/usr/sbin/scutil", "KILL")]:
    worker, = workers()
    pid, = pids("0", child, worker)  # exclude short-lived scutil reads after setuid
    try:
        subprocess.run(["sudo", "-n", "/bin/kill", "-" + signal, str(pid)], check=True)
        before = wait_restarted(worker)  # first curl forces an owner read timeout on STOP
    finally:
        # A stopped root helper cannot read EOF until resumed. It may now be orphaned.
        if signal == "STOP" and pid in pids("0", owner):
            subprocess.run(["sudo", "-n", "/bin/kill", "-CONT", str(pid)], check=True)

    # A cached positive answer and a persisted application entry are insufficient.
    addresses = socket.getaddrinfo(f"probe-{time.time_ns()}.example.com", 443, family=socket.AF_INET)
    assert addresses and all(ipaddress.ip_address(a[4][0]) in ipaddress.ip_network("198.18.0.0/15")
                             for a in addresses), "System resolver missed tunnel DNS"
    blocked()
    after = trusted_curl(owner_state(data))
    assert after["id"] == before["id"] and after["last_seen"] != before["last_seen"], "No fresh attribution"

print("PASS: owner timeout, owner loss and scutil exit recovered under launchd")
