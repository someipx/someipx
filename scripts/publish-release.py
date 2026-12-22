"""Publish the checked SDK archives from one GitHub Actions run."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import time

TARGETS = (
    "aarch64-unknown-linux-gnu.2.31",
    "x86_64-unknown-linux-gnu.2.31",
    "aarch64-apple-darwin",
)


def verify_version(tag, packages):
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag):
        raise ValueError("Expected a stable release tag such as v0.1.0")
    if {package["version"] for package in packages} != {tag[1:]}:
        raise ValueError("Release tag must match every workspace crate")


def prepare_assets(packages, destination, tag):
    if {p.name for p in packages.iterdir()} != {f"someipx-sdk-{t}" for t in TARGETS}:
        raise ValueError("Expected exactly three SDK package directories")
    destination.mkdir()
    sums = []
    for target in TARGETS:
        root = packages / f"someipx-sdk-{target}"
        archives = list(root.glob(f"someipx-sdk-{target}-*.tar.gz"))
        if len(archives) != 1:
            raise ValueError(f"Expected exactly one archive for {target}")
        archive = archives[0]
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


def select_run(api, repo, sha):
    # The workflow endpoint scopes results to CI. A PR can have the same SHA as main.
    query = f"actions/workflows/ci.yml/runs?branch=main&head_sha={sha}&per_page=100"
    runs = [run for run in api(query)["workflow_runs"]
            if run["event"] in ("push", "workflow_dispatch")
            and run["head_branch"] == "main" and run["head_sha"] == sha
            and (run.get("head_repository") or {}).get("full_name") == repo]
    if not runs:
        return None
    run = max(runs, key=lambda item: item["id"])
    run_id = run["id"]
    while run["status"] != "completed":
        print(f"Waiting for CI run {run_id} on {sha}", flush=True)
        time.sleep(20)
        run = api(f"actions/runs/{run_id}")
    if run["conclusion"] != "success":
        raise RuntimeError(f"CI run {run_id} did not pass. Rerun its failed jobs before releasing.")
    artifacts = api(f"actions/runs/{run_id}/artifacts?per_page=100")["artifacts"]
    names = {artifact["name"] for artifact in artifacts if not artifact["expired"]}
    if not all(f"someipx-sdk-{target}" in names for target in TARGETS):
        return None
    return run_id


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("step", choices=["resolve", "prepare", "publish"])
    step = parser.parse_args().step
    tag = os.environ["RELEASE_TAG"]
    sha = os.environ["GITHUB_SHA"]
    repo = os.environ["GITHUB_REPOSITORY"]
    if os.environ["GITHUB_REF"] != "refs/heads/main":
        raise ValueError("Select main to release an SDK")
    if subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip() != sha:
        raise ValueError("Checkout differs from the workflow commit")
    workspace = subprocess.check_output(["cargo", "metadata", "--locked", "--no-deps", "--format-version=1"])
    verify_version(tag, json.loads(workspace)["packages"])

    def api(path, *args):
        return json.loads(subprocess.check_output(["gh", "api", f"repos/{repo}/{path}", *args]))

    def require_new_tag():
        refs = api(f"git/matching-refs/tags/{tag}")
        if any(ref["ref"] == f"refs/tags/{tag}" for ref in refs):
            raise ValueError(f"Refusing to reuse tag {tag}")

    if step == "resolve":
        if os.environ["DRY_RUN"] != "true":
            require_new_tag()
        run_id = select_run(api, repo, sha)
        if run_id is None:
            print("No complete retained SDK set. Running CI for this commit.")
        else:
            print(f"Reusing verified SDKs from CI run {run_id} on {sha}")
        with open(os.environ["GITHUB_OUTPUT"], "a") as output:
            print(f"run={run_id or os.environ['GITHUB_RUN_ID']}", file=output)
            print(f"rebuild={str(run_id is None).lower()}", file=output)
        return

    destination = Path("release-assets")
    if step == "prepare":
        prepare_assets(Path("packages"), destination, tag)
        print((destination / "SHA256SUMS").read_text())
        return

    assets = sorted(destination.iterdir())
    url = f"https://github.com/{repo}"
    notes = f"""Rust and C99 SOME/IP SDK for Linux x86-64 and ARM64 (glibc 2.31 baseline) and macOS on Apple silicon.
Download the archive for your platform and verify it against `SHA256SUMS` before extraction.
The SDK includes the daemon, CLI, code generator, C libraries and an offline Rust workspace.

[Quick start]({url}/blob/{tag}/doc/en/user/quickstart.md) · [Known limitations]({url}/blob/{tag}/doc/en/progress.md)

下载 Linux x86-64、Linux ARM64 或 macOS Apple 芯片版 SDK 压缩包并用 `SHA256SUMS` 校验，解压后按[快速入门]({url}/blob/{tag}/doc/user/quickstart.md)运行示例。
Windows 守护进程本地 IPC、QNX 和目标 ECU 验收不在发布范围内。详见[已知限制]({url}/blob/{tag}/doc/progress.md)。

[Build and tests]({url}/actions/runs/{os.environ['CI_RUN_ID']}) · [Release]({url}/actions/runs/{os.environ['GITHUB_RUN_ID']}) · {sha} · MIT OR Apache-2.0"""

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
