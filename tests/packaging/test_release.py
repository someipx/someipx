"""Exercise release gates without writing to GitHub."""
import hashlib
import importlib.util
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

    def test_require_exactly_one_verified_archive_per_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            packages = root / "packages"
            packages.mkdir()
            for target in publish.TARGETS:
                directory = packages / f"someipx-sdk-{target}"
                directory.mkdir()
                archive = directory / f"someipx-sdk-{target}-time.tar.gz"
                archive.write_bytes(target.encode())
                checksum = directory / (archive.name + ".sha256")
                digest = hashlib.sha256(target.encode()).hexdigest()
                checksum.write_text(f"{digest}  {archive.name}\n")
            dest = root / "out"
            publish.prepare_assets(packages, dest, "v1.2.3")
            self.assertEqual(len(list(dest.iterdir())), 4)
            self.assertEqual(len((dest / "SHA256SUMS").read_text().splitlines()), 3)
            extra = packages / "someipx-sdk-unexpected"
            extra.mkdir()
            with self.assertRaises(ValueError):
                publish.prepare_assets(packages, root / "extra", "v1.2.3")
            extra.rmdir()
            for line in (dest / "SHA256SUMS").read_text().splitlines():
                digest, name = line.split()
                self.assertEqual(digest, hashlib.sha256((dest / name).read_bytes()).hexdigest())
            duplicate = directory / f"someipx-sdk-{target}-duplicate.tar.gz"
            duplicate.touch()
            with self.assertRaises(ValueError):
                publish.prepare_assets(packages, root / "duplicate", "v1.2.3")
            duplicate.unlink()
            archive.write_bytes(b"modified")
            with self.assertRaises(ValueError):
                publish.prepare_assets(packages, root / "corrupt", "v1.2.3")
            archive.unlink()
            with self.assertRaises(ValueError):
                publish.prepare_assets(packages, root / "missing", "v1.2.3")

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
