"""Exercise release gates without writing to GitHub."""
import hashlib
import importlib.util
from pathlib import Path
import tempfile
import unittest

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
            for target in publish.TARGETS:
                directory = root / f"someipx-sdk-{target}"
                directory.mkdir()
                archive = directory / f"someipx-sdk-{target}-time.tar.gz"
                archive.write_bytes(target.encode())
                checksum = directory / (archive.name + ".sha256")
                digest = hashlib.sha256(target.encode()).hexdigest()
                checksum.write_text(f"{digest}  {archive.name}\n")
            dest = root / "out"
            publish.prepare_assets(root, dest, "v1.2.3")
            self.assertEqual(len(list(dest.iterdir())), 5)
            for line in (dest / "SHA256SUMS").read_text().splitlines():
                digest, name = line.split()
                self.assertEqual(digest, hashlib.sha256((dest / name).read_bytes()).hexdigest())
            duplicate = directory / f"someipx-sdk-{target}-duplicate.tar.gz"
            duplicate.touch()
            with self.assertRaises(ValueError):
                publish.prepare_assets(root, root / "duplicate", "v1.2.3")
            duplicate.unlink()
            archive.write_bytes(b"modified")
            with self.assertRaises(ValueError):
                publish.prepare_assets(root, root / "corrupt", "v1.2.3")
            archive.unlink()
            with self.assertRaises(ValueError):
                publish.prepare_assets(root, root / "missing", "v1.2.3")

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
