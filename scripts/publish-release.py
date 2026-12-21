"""Publish the checked SDK archives from one GitHub Actions run."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess

TARGETS = (
    "aarch64-unknown-linux-gnu.2.31",
    "x86_64-unknown-linux-gnu.2.31",
    "aarch64-apple-darwin",
    "x86_64-apple-darwin",
)


def verify_version(tag, packages):
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag):
        raise ValueError("Expected a stable release tag such as v0.1.0")
    if {package["version"] for package in packages} != {tag[1:]}:
        raise ValueError("Release tag must match every workspace crate")


def prepare_assets(packages, destination, tag):
    destination.mkdir()
    sums = []
    for target in TARGETS:
        root = packages / f"someipx-sdk-{target}"
        [archive] = root.glob(f"someipx-sdk-{target}-*.tar.gz")
        checksum = root / (archive.name + ".sha256")
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        if checksum.read_text().split() != [digest, archive.name]:
            raise ValueError(f"Invalid checksum for {target}")
        name = f"someipx-sdk-{tag}-{target}.tar.gz"
        shutil.copyfile(archive, destination / name)
        sums.append(f"{digest}  {name}\n")
    (destination / "SHA256SUMS").write_text("".join(sums))


def verify_upload(release, tag, sha, assets):
    if not release["draft"] or release["tag_name"] != tag or release["target_commitish"] != sha:
        raise ValueError("Release draft or target changed")
    expected = {p.name: "sha256:" + hashlib.sha256(p.read_bytes()).hexdigest() for p in assets}
    uploaded = {a["name"]: a["digest"] for a in release["assets"] if a["state"] == "uploaded"}
    if uploaded != expected or len(release["assets"]) != len(expected):
        raise ValueError("GitHub release assets differ from the checked packages")


def main():
    tag = os.environ["RELEASE_TAG"]
    sha = os.environ["GITHUB_SHA"]
    repo = os.environ["GITHUB_REPOSITORY"]
    if subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip() != sha:
        raise ValueError("Checkout differs from the workflow commit")
    workspace = subprocess.check_output(["cargo", "metadata", "--locked", "--no-deps", "--format-version=1"])
    verify_version(tag, json.loads(workspace)["packages"])
    destination = Path("release-assets")
    prepare_assets(Path("packages"), destination, tag)
    assets = sorted(destination.iterdir())
    url = f"https://github.com/{repo}"
    notes = f"""Rust and C99 SOME/IP SDK for Linux (glibc 2.31 baseline) and macOS, on x86-64 and ARM64.
Download the archive for your platform and verify it against `SHA256SUMS` before extraction.
The SDK includes the daemon, CLI, code generator, C libraries and an offline Rust workspace.

[Quick start]({url}/blob/{tag}/doc/en/user/quickstart.md) · [Known limitations]({url}/blob/{tag}/doc/en/progress.md)

下载对应平台的 SDK 压缩包并用 `SHA256SUMS` 校验，解压后按[快速入门]({url}/blob/{tag}/doc/user/quickstart.md)运行示例。
Windows 守护进程本地 IPC、QNX 和目标 ECU 验收不在发布范围内。详见[已知限制]({url}/blob/{tag}/doc/progress.md)。

[GitHub Actions]({url}/actions/runs/{os.environ['GITHUB_RUN_ID']}) · {sha} · MIT OR Apache-2.0"""

    def api(path, *args):
        return json.loads(subprocess.check_output(["gh", "api", f"repos/{repo}/{path}", *args]))

    def require_new_tag():
        refs = api(f"git/matching-refs/tags/{tag}")
        if any(ref["ref"] == f"refs/tags/{tag}" for ref in refs):
            raise ValueError(f"Refusing to reuse tag {tag}")

    require_new_tag()
    draft = api("releases", "-f", f"tag_name={tag}", "-f", f"target_commitish={sha}",
                "-f", f"name=someipx {tag}", "-f", f"body={notes}", "-F", "draft=true")
    path = f"releases/{draft['id']}"
    subprocess.run(["gh", "release", "upload", tag, "--repo", repo, *assets], check=True)
    verify_upload(api(path), tag, sha, assets)
    require_new_tag()
    published = api(path, "--method", "PATCH", "-F", "draft=false", "-f", "make_latest=true")
    if published["draft"] or api(f"commits/{tag}")["sha"] != sha:
        raise RuntimeError("Published tag did not resolve to the workflow commit")
    print(published["html_url"])


if __name__ == "__main__":
    main()
