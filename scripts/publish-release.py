"""Publish Linux SDKs, then attach the macOS SDK to the same release."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import time
from urllib.request import Request, urlopen

LINUX_TARGETS = (
    "aarch64-unknown-linux-gnu.2.31",
    "x86_64-unknown-linux-gnu.2.31",
)
MACOS_TARGETS = ("aarch64-apple-darwin",)


def verify_version(tag, packages):
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag):
        raise ValueError("Expected a stable release tag such as v0.1.0")
    if {package["version"] for package in packages} != {tag[1:]}:
        raise ValueError("Release tag must match every workspace crate")


def prepare_assets(packages, destination, tag, targets):
    if {p.name for p in packages.iterdir()} != {f"someipx-sdk-{t}" for t in targets}:
        raise ValueError("Unexpected SDK package directories")
    destination.mkdir()
    for target in targets:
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
        (destination / (name + ".sha256")).write_text(f"{digest}  {name}\n")
        print(digest, name)


def asset_digest(path):
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def missing_assets(release, release_id, tag, sha, tag_sha, assets):
    if (release["id"] != release_id or release["draft"] or release["immutable"]
            or release["tag_name"] != tag or tag_sha != sha or release["target_commitish"] != sha):
        raise ValueError("Release ID, tag, commit or publication state changed")
    uploaded = {a["name"]: a for a in release["assets"]}
    if len(uploaded) != len(release["assets"]):
        raise ValueError("Duplicate release assets")
    for target in LINUX_TARGETS:
        name = f"someipx-sdk-{tag}-{target}.tar.gz"
        for filename in (name, name + ".sha256"):
            if filename not in uploaded or uploaded[filename]["state"] != "uploaded":
                raise ValueError(f"Missing published Linux asset {filename}")
    missing = []
    for path in assets:
        existing = uploaded.get(path.name)
        if existing is None:
            missing.append(path)
        elif existing["state"] != "uploaded" or existing["digest"] != asset_digest(path):
            raise ValueError(f"Refusing to replace {path.name}")
    return missing


def attach_macos(api, repo, release_id, tag, sha, assets):
    # Address the numeric release directly so a recreated tag cannot redirect uploads.
    def pending():
        release = api(f"releases/{release_id}")
        return missing_assets(release, release_id, tag, sha, api(f"commits/refs/tags/{tag}")["sha"], assets)

    for path in pending():
        request = Request(f"https://uploads.github.com/repos/{repo}/releases/{release_id}/assets?name={path.name}",
                          data=path.read_bytes(), headers={"Authorization": "Bearer " + os.environ["GH_TOKEN"],
                                                          "Content-Type": "application/octet-stream"})
        with urlopen(request, timeout=180) as response:
            uploaded = json.load(response)
        if uploaded["digest"] != asset_digest(path) or uploaded["state"] != "uploaded":
            raise ValueError(f"Upload verification failed for {path.name}")
    if pending():
        raise ValueError("Incomplete macOS release assets")


def verify_upload(release, tag, sha, assets):
    if not release["draft"] or release["tag_name"] != tag or release["target_commitish"] != sha:
        raise ValueError("Release draft or target changed")
    expected = {p.name: asset_digest(p) for p in assets}
    uploaded = {a["name"]: a["digest"] for a in release["assets"] if a["state"] == "uploaded"}
    if uploaded != expected or len(release["assets"]) != len(expected):
        raise ValueError("GitHub release assets differ from the checked packages")


def select_ci_run(api, repo, sha):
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
    return run_id


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("step", choices=["resolve", "prepare-linux", "prepare-macos", "publish", "attach"])
    step = parser.parse_args().step
    tag = os.environ["RELEASE_TAG"]
    sha = os.environ["GITHUB_SHA"]
    repo = os.environ["GITHUB_REPOSITORY"]
    dry_run = os.environ["DRY_RUN"] != "false"
    if dry_run and step in ("publish", "attach"):
        raise ValueError("A dry run cannot change releases")
    macos = step in ("prepare-macos", "attach")
    expected_ref = f"refs/tags/{tag}" if macos and not dry_run else "refs/heads/main"
    if os.environ["GITHUB_REF"] != expected_ref:
        raise ValueError(f"Expected {expected_ref}")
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
        if not dry_run:
            require_new_tag()
        run_id = select_ci_run(api, repo, sha)
        if run_id is None:
            print(f"No main CI run found for {sha}. Running CI before packaging.")
        else:
            print(f"Reusing successful main CI run {run_id} on {sha}")
        with open(os.environ["GITHUB_OUTPUT"], "a") as output:
            print(f"ci_run_id={run_id or ''}", file=output)
        return

    destination = Path("release-assets")
    targets = MACOS_TARGETS if macos else LINUX_TARGETS
    if step in ("prepare-linux", "prepare-macos"):
        prepare_assets(Path("packages"), destination, tag, targets)
        return

    assets = sorted(destination.iterdir())
    expected = {f"someipx-sdk-{tag}-{target}.tar.gz{suffix}" for target in targets for suffix in ("", ".sha256")}
    if {p.name for p in assets} != expected:
        raise ValueError("Unexpected release assets")
    if step == "attach":
        attach_macos(api, repo, int(os.environ["RELEASE_ID"]), tag, sha, assets)
        return

    url = f"https://github.com/{repo}"
    notes = f"""Rust, C99, and header-only C++17 SOME/IP SDK for Linux x86-64 and ARM64 (glibc 2.31 baseline) with a separate macOS build for Apple silicon.
The macOS archive is added after it passes offline tests. Verify each archive against its matching `.sha256` file before extraction.
The SDK includes the daemon, CLI, code generator, C99/C++17 headers, C libraries, relocatable CMake/pkg-config descriptors, and an offline Rust workspace.

[Quick start]({url}/blob/{tag}/doc/en/user/quickstart.md) · [Known limitations]({url}/blob/{tag}/doc/en/progress.md)

Linux x86-64 和 Linux ARM64 版先发布，macOS Apple 芯片版在离线测试通过后补充。请用对应的 `.sha256` 文件校验压缩包，解压后按[快速入门]({url}/blob/{tag}/doc/user/quickstart.md)运行示例。
Windows 守护进程本地 IPC、QNX 和目标 ECU 验收不在发布范围内。详见[已知限制]({url}/blob/{tag}/doc/progress.md)。

[CI]({url}/actions/runs/{os.environ['CI_RUN_ID']}) · [SDK build and release]({url}/actions/runs/{os.environ['GITHUB_RUN_ID']}) · {sha} · MIT OR Apache-2.0"""

    require_new_tag()
    draft = api("releases", "-f", f"tag_name={tag}", "-f", f"target_commitish={sha}",
                "-f", f"name=someipx {tag}", "-f", f"body={notes}", "-F", "draft=true")
    path = f"releases/{draft['id']}"
    subprocess.run(["gh", "release", "upload", tag, "--repo", repo, *assets], check=True)
    verify_upload(api(path), tag, sha, assets)
    require_new_tag()
    published = api(path, "--method", "PATCH", "-F", "draft=false", "-f", "make_latest=true")
    if published["draft"] or api(f"commits/refs/tags/{tag}")["sha"] != sha:
        raise RuntimeError("Published tag did not resolve to the workflow commit")
    with open(os.environ["GITHUB_OUTPUT"], "a") as output:
        print(f"release_id={published['id']}", file=output)
    print(published["html_url"])


if __name__ == "__main__":
    main()
