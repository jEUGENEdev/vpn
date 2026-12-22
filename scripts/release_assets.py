"""Stage the already verified installer set and check the GitHub draft before publishing."""
import hashlib
import json
import os
from pathlib import Path
import sys

from package_version import product_version

PLATFORMS = {
    "android-preview.apk": "Android 10+ · ARM64 / x86_64",
    "windows-x64.msi": "Windows · x64",
    "macos-universal.dmg": "macOS · Intel / Apple Silicon",
}


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def stage(current, dest, version, commit, run_url):
    manifest = json.loads((current / "manifest.json").read_text())
    expected = {f"Сеть-{version}-{suffix}" for suffix in PLATFORMS}
    if (manifest["version"] != version + "-preview" or manifest["source_commit"] != commit
            or len(manifest["files"]) != 3 or {f["name"] for f in manifest["files"]} != expected):
        raise ValueError("The installer set does not match the release")
    dest.mkdir(parents=True, exist_ok=False)
    checksums = []
    for entry in manifest["files"]:
        src = current / entry["name"]
        if src.is_symlink() or src.stat().st_size != entry["size"] or digest(src) != entry["sha256"]:
            raise ValueError("Installer size or SHA-256 mismatch")
        # GitHub may normalize asset names. Use stable ASCII download URLs.
        entry["name"] = "LineVPN-" + src.name.removeprefix("Сеть-")
        os.link(src, dest / entry["name"])
        checksums.append(entry["sha256"] + "  " + entry["name"])
    (dest / "SHA256SUMS").write_text("\n".join(checksums) + "\n")
    (dest / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    notes = f"""# Сеть {version}-preview

Перед чистой установкой сохраните профиль сервера и личный ключ. Удаление приложения очистит локальные данные.

- Для Windows x64 удалите старую версию и запустите MSI. Установщик без подписи Authenticode.
- На macOS откройте универсальный DMG. В «Установщике Сеть» удалите старую версию, затем откройте установщик снова. Приложение подписано ad hoc, без нотарификации Apple.
- На Android установите APK поверх версии с тем же сертификатом. Это release-сборка для Android 10 и новее, код версии {manifest['android_version_code']}. Для перехода со старого ключа нужна чистая установка.

Сверьте контрольные суммы установщиков по SHA256SUMS. В manifest.json указаны размеры, исходная ревизия и сертификат APK.

[Результаты сборки]({run_url}) · [Исходники](https://github.com/jEUGENEdev/vpn/tree/{commit})
"""
    (dest / "README.md").write_text(notes)
    links = "".join(f"- [{label}](Сеть-{version}-{suffix}?raw=1)\n" for suffix, label in PLATFORMS.items())
    (current / "README.md").write_text(notes.split("\n", 1)[0] + "\n\n" + links +
                                       "\n[Контрольные суммы](SHA256SUMS) · [Манифест](manifest.json)\n" +
                                       notes.split("\n", 1)[1])


def verify(releases, dest, tag, commit):
    matches = [r for r in releases if r["tag_name"] == tag]
    if len(matches) != 1 or not matches[0]["draft"] or matches[0]["target_commitish"] != commit:
        raise ValueError("Expected one draft for this source commit")
    assets = matches[0]["assets"]
    files = {f.name: f for f in dest.iterdir()}
    if len(assets) != 6 or len(files) != 6 or {a["name"] for a in assets} != set(files):
        raise ValueError("Incomplete release")
    for asset in assets:
        path = files[asset["name"]]
        if (asset["state"] != "uploaded" or asset["size"] != path.stat().st_size
                or asset.get("digest") != "sha256:" + digest(path)):
            raise ValueError("GitHub asset verification failed for " + path.name)
    print("Verified all six release files against GitHub SHA-256 digests")


if __name__ == "__main__":
    version = product_version()
    commit = os.environ["SOURCE_COMMIT"]
    dest = Path("build/release")
    if sys.argv[1:] == ["stage"]:
        stage(Path("installers/current"), dest, version, commit,
              "https://github.com/jEUGENEdev/vpn/actions/runs/" + os.environ["GITHUB_RUN_ID"])
    elif sys.argv[1:] == ["verify"]:
        verify(json.load(sys.stdin), dest, "v" + version + "-preview", commit)
    else:
        sys.exit("Expected stage or verify")
