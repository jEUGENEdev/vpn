#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
for tool in actionlint gitleaks osv-scanner govulncheck python3; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    printf 'Missing %s; see docs/security-quality.md\n' "$tool" >&2
    exit 1
  fi
done

# actionlint validates workflow semantics. Shell syntax is checked by check.sh;
# optional host shellcheck/pyflakes must not change this gate between machines.
actionlint -shellcheck='' -pyflakes=''
python3 scripts/test-secret-scanning.py
# Scan the working tree, including new files, with all secret values redacted.
# History is a separate investigation; this result is not a history-clean claim.
gitleaks dir . --redact --config .gitleaks.toml
# OSV scopes advisory IDs to a directory. Fail closed if its XML-only plist
# changes or a nested/aliased copy appears in the desktop lockfile.
python3 - <<'PY'
import json
from pathlib import Path

packages = json.loads(Path("apps/desktop/package-lock.json").read_text())["packages"]
copies = {path: package for path, package in packages.items()
          if path.endswith("node_modules/plist") or package.get("name") == "plist"}
reviewed = copies.get("node_modules/plist", {})
if (len(copies) != 1 or reviewed.get("dev") is not True
        or reviewed.get("version") != "3.1.0"
        or reviewed.get("resolved") != "https://registry.npmjs.org/plist/-/plist-3.1.0.tgz"
        or reviewed.get("integrity") != "sha512-uysumyrvkUX0rX/dEVqt8gC3sTBzd4zoWfLeS29nb53imdaXVvLINYXTI2GNqzaMuvacNx4uJQ8+b3zXR0pkgQ=="):
    raise SystemExit("Review plist and remove the GHSA-rwwr-mcmf-whxp exception before changing it")
PY
# Do not omit dev dependencies: they include Electron and installer build tools.
# Download whole public ecosystem databases; --offline keeps dependency names
# and versions local (no registry audit, OSV query or deps.dev request).
osv-scanner scan source --offline --download-offline-databases \
  --lockfile go.mod --lockfile apps/desktop/package-lock.json \
  --lockfile tools/ui-tests/package-lock.json --lockfile tools/checks/requirements.txt \
  --lockfile deploy/requirements.txt --lockfile deploy/remote-requirements.txt
govulncheck -tags with_gvisor ./...
printf '\nPASS: workflow lint, source secret scan and dependency audits\n'
