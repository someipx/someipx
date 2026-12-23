"""Exercise release gates without writing to GitHub."""
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('publish', ROOT / 'scripts/publish-release.py')
publish = importlib.util.module_from_spec(spec)
spec.loader.exec_module(publish)


class Release(unittest.TestCase):
    def test_version_must_match_every_crate(self):
        crates = [{"version": "1.2.3"}]
        publish.verify_version("v1.2.3", crates)
        for tag in ("1.2.3", "v1.2.3/other", "v1.2.3-rc1", "v1.2.4"):
            with self.assertRaises(ValueError):
                publish.verify_version(tag, crates)
        with self.assertRaises(ValueError):
            publish.verify_version("v1.2.3", crates + [{"version": "1.2.4"}])

    def test_each_platform_requires_its_own_verified_packages(self):
        for targets in (publish.LINUX_TARGETS, publish.MACOS_TARGETS):
            with self.subTest(targets=targets):
                self.check_packages(targets)

    def check_packages(self, targets):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            packages = root / "packages"
            packages.mkdir()
            for target in targets:
                directory = packages / f"someipx-sdk-{target}"
                directory.mkdir()
                archive = directory / f"someipx-sdk-{target}-time.tar.gz"
                archive.write_bytes(target.encode())
                checksum = directory / (archive.name + ".sha256")
                digest = hashlib.sha256(target.encode()).hexdigest()
                checksum.write_text(f"{digest}  {archive.name}\n")
            dest = root / "out"
            publish.prepare_assets(packages, dest, "v1.2.3", targets)
            self.assertEqual(len(list(dest.iterdir())), 2 * len(targets))
            for target in targets:
                name = f"someipx-sdk-v1.2.3-{target}.tar.gz"
                digest = hashlib.sha256((dest / name).read_bytes()).hexdigest()
                self.assertEqual((dest / (name + ".sha256")).read_text(), f"{digest}  {name}\n")
            extra = packages / "someipx-sdk-unexpected"
            extra.mkdir()
            with self.assertRaises(ValueError):
                publish.prepare_assets(packages, root / "extra", "v1.2.3", targets)
            extra.rmdir()
            duplicate = directory / f"someipx-sdk-{target}-duplicate.tar.gz"
            duplicate.touch()
            with self.assertRaises(ValueError):
                publish.prepare_assets(packages, root / "duplicate", "v1.2.3", targets)
            duplicate.unlink()
            archive.write_bytes(b"modified")
            with self.assertRaises(ValueError):
                publish.prepare_assets(packages, root / "corrupt", "v1.2.3", targets)
            archive.unlink()
            with self.assertRaises(ValueError):
                publish.prepare_assets(packages, root / "missing", "v1.2.3", targets)

    def test_only_publish_the_verified_draft(self):
        asset = Path(__file__)
        uploaded = dict(name=asset.name, state="uploaded",
                        digest="sha256:" + hashlib.sha256(asset.read_bytes()).hexdigest())
        draft = dict(draft=True, tag_name="v1.2.3", target_commitish="abc", assets=[uploaded])
        publish.verify_upload(draft, "v1.2.3", "abc", [asset])
        for change in (dict(draft=False), dict(target_commitish="def"), dict(tag_name="v2.0.0"),
                       dict(assets=[]), dict(assets=[uploaded, uploaded]),
                       dict(assets=[dict(uploaded, state="starter")]), dict(assets=[dict(uploaded, digest="wrong")])):
            with self.subTest(change=change), self.assertRaises(ValueError):
                publish.verify_upload({**draft, **change}, "v1.2.3", "abc", [asset])


class MacAttachment(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.assets = [Path(tmp.name) / ("mac.tar.gz" + suffix) for suffix in ("", ".sha256")]
        for path in self.assets:
            path.write_text(path.name)
        self.linux = [dict(name=f"someipx-sdk-v1.2.3-{target}.tar.gz{suffix}", state="uploaded")
                      for target in publish.LINUX_TARGETS for suffix in ("", ".sha256")]
        self.release = dict(id=12, draft=False, immutable=False, tag_name="v1.2.3",
                            target_commitish="abc", assets=self.linux)
        self.uploaded = [dict(name=p.name, state="uploaded", digest=publish.asset_digest(p)) for p in self.assets]

    def test_reject_wrong_release_tag_or_commit(self):
        for change in [dict(id=13), dict(draft=True), dict(immutable=True), dict(tag_name="v1.2.4"),
                       dict(target_commitish="def"), dict(assets=self.linux[:-1])]:
            with self.subTest(change=change), self.assertRaises(ValueError):
                publish.missing_assets({**self.release, **change}, 12, "v1.2.3", "abc", "abc", self.assets)
        with self.assertRaises(ValueError):
            publish.missing_assets(self.release, 12, "v1.2.3", "abc", "def", self.assets)

    @patch.dict(os.environ, GH_TOKEN="test")
    @patch.object(publish, "urlopen")
    def test_resume_partial_upload_by_id_and_skip_duplicate(self, upload):
        partial = dict(self.release, assets=self.linux + self.uploaded[:1])
        complete = dict(self.release, assets=self.linux + self.uploaded)
        tag = dict(sha="abc")
        api = Mock(side_effect=[partial, tag, complete, tag, complete, tag, complete, tag])
        upload.return_value = io.BytesIO(json.dumps(self.uploaded[1]).encode())
        for _ in range(2):
            publish.attach_macos(api, "org/project", 12, "v1.2.3", "abc", self.assets)
        upload.assert_called_once()
        self.assertEqual(upload.call_args.args[0].full_url,
                         "https://uploads.github.com/repos/org/project/releases/12/assets?name=mac.tar.gz.sha256")
        api.assert_any_call("commits/refs/tags/v1.2.3")

    @patch.object(publish, "urlopen")
    def test_abort_before_any_upload_on_conflict(self, upload):
        for change in [dict(state="starter"), dict(digest="wrong")]:
            release = dict(self.release, assets=self.linux + [{**self.uploaded[1], **change}])
            with self.assertRaises(ValueError):
                publish.attach_macos(Mock(side_effect=[release, dict(sha="abc")]),
                                     "org/project", 12, "v1.2.3", "abc", self.assets)
        upload.assert_not_called()

    @patch.dict(os.environ, DRY_RUN="true", RELEASE_TAG="v1.2.3", GITHUB_SHA="abc", GITHUB_REPOSITORY="org/project")
    def test_dry_run_blocks_both_write_commands(self):
        for command in ("publish", "attach"):
            with patch("sys.argv", ["publish-release.py", command]), self.assertRaisesRegex(ValueError, "dry run"):
                publish.main()


class ReleaseSource(unittest.TestCase):
    def setUp(self):
        self.run_info = dict(id=42, event="push", head_branch="main", head_sha="abc",
                             head_repository=dict(full_name="org/project"),
                             status="completed", conclusion="success")

    def test_only_matching_main_ci_can_authorize_packaging(self):
        for change in (dict(event="pull_request"), dict(head_branch="topic"), dict(head_sha="def"),
                       dict(head_repository=None), dict(head_repository=dict(full_name="fork/project"))):
            api = Mock(return_value={"workflow_runs": [dict(self.run_info, **change)]})
            with self.subTest(change=change):
                self.assertIsNone(publish.select_ci_run(api, "org/project", "abc"))
                self.assertEqual(api.call_count, 1)

    @patch.object(publish.time, "sleep")
    def test_wait_for_current_ci_before_packaging(self, sleep):
        pending = dict(self.run_info, status="in_progress", conclusion=None)
        api = Mock(side_effect=[{"workflow_runs": [pending]}, self.run_info])
        self.assertEqual(publish.select_ci_run(api, "org/project", "abc"), 42)
        sleep.assert_called_once()
        api.assert_called_with("actions/runs/42")

    def test_newer_failure_blocks_release_even_if_older_run_passed(self):
        for conclusion in ("failure", "cancelled"):
            api = Mock(return_value={"workflow_runs": [self.run_info, dict(self.run_info, id=43, conclusion=conclusion)]})
            with self.assertRaisesRegex(RuntimeError, "43"):
                publish.select_ci_run(api, "org/project", "abc")

    def test_successful_ci_requires_no_archives(self):
        for event in ("push", "workflow_dispatch"):
            api = Mock(return_value={"workflow_runs": [dict(self.run_info, event=event)]})
            with self.subTest(event=event):
                self.assertEqual(publish.select_ci_run(api, "org/project", "abc"), 42)
                api.assert_called_once_with("actions/workflows/ci.yml/runs?branch=main&head_sha=abc&per_page=100")

    def test_missing_ci_requires_checks_before_packaging(self):
        api = Mock(return_value={"workflow_runs": []})
        self.assertIsNone(publish.select_ci_run(api, "org/project", "abc"))
