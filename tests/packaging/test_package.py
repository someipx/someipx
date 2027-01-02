"""Verify the SDK package for the requested target, independent of the build host."""
import importlib.util
import io
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('check_package', ROOT / 'scripts/check-package.py')
package = importlib.util.module_from_spec(spec)
spec.loader.exec_module(package)


class PackageContents(unittest.TestCase):
    def test_rejects_run_artifacts_and_preserves_inputs_and_vendor_sources(self):
        unwanted = [
            'examples/.DS_Store', 'doc/._design.md',
            'rust/crates/codegen/tests/__pycache__/reference_vectors.cpython-39.pyc',
            'tests/tc8/server/capture.pcap', 'tests/tc8/server/capture.pcapng.gz',
            'tests/tc8/server/someipx-results-20261114.json',
            'tests/interop/results.csv', 'tests/interop/daemon.log',
            'rust/target/debug/example', 'rust/crates/config/config.rlib', 'examples/sdk-example.toml.tmp', 'examples/server.toml~',
            'AGENTS.md', 'doc/requirements.md', 'doc/progress.md',
            'doc/en/requirements.md', 'doc/en/progress.md',
            'doc/validation/local.md', 'doc/en/validation/local.md',
        ]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            vendor_inputs = ['rust/vendor/dependency/test.json', 'rust/vendor/dependency/LICENSE',
                             'rust/vendor/dependency/Cargo.toml.orig']
            for name in unwanted + sorted(package.JSON_INPUTS) + vendor_inputs:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text('fixture')
            errors = package.contents(root)
            for name in unwanted:
                with self.subTest(name=name):
                    self.assertIn(f'Unwanted packaged file: {name}', errors)
            for name in vendor_inputs:
                self.assertNotIn(f'Unwanted packaged file: {name}', errors)
            for name in package.JSON_INPUTS:
                self.assertFalse(package.unwanted_path(Path(name)), name)

    def test_checks_actual_tar_entries_including_root_appledouble(self):
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / 'sdk.tar.gz'
            names = ['._sdk', 'sdk/doc/._design.md', 'sdk/tests/results.json',
                     'sdk/tests/capture.pcap', 'sdk/rust/vendor/dependency/LICENSE',
                     'sdk/rust/vendor/dependency/.cargo-checksum.json']
            with tarfile.open(archive, 'w:gz') as stream:
                for name in names:
                    member = tarfile.TarInfo(name)
                    member.size = 1
                    stream.addfile(member, io.BytesIO(b'x'))
            self.assertEqual(package.archive_contents(archive),
                             [f'Unwanted archive entry: {name}' for name in names[:4]])

    def test_rejects_xattrs_even_without_appledouble_files(self):
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / 'sdk.tar.gz'
            with tarfile.open(archive, 'w:gz') as stream:
                for key in ['LIBARCHIVE.xattr.com.apple.provenance', 'SCHILY.xattr.com.apple.provenance', 'mtime']:
                    member = tarfile.TarInfo('sdk/' + key)
                    member.pax_headers = {key: '1'}
                    stream.addfile(member)
            self.assertEqual(package.archive_contents(archive), [
                'Extended attributes in archive: sdk/LIBARCHIVE.xattr.com.apple.provenance',
                'Extended attributes in archive: sdk/SCHILY.xattr.com.apple.provenance',
            ])

    def test_target_binary_inventory_rejects_foreign_and_missing_files(self):
        for target, library, suffix in [('aarch64-unknown-linux-gnu', 'libsomeipx_sdk_c.so', ''),
                                        ('aarch64-apple-darwin', 'libsomeipx_sdk_c.dylib', ''),
                                        ('x86_64-pc-windows-gnu', 'someipx_sdk_c.dll', '.exe')]:
            with self.subTest(target=target), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root / 'bin').mkdir()
                (root / 'lib').mkdir()
                for name in ('someipxd', 'someipxctl', 'someipx-gen', 'tc8_ets'):
                    (root / 'bin' / (name + suffix)).touch()
                (root / 'lib' / library).touch()
                (root / 'lib/libsomeipx_sdk_c.a').touch()
                if suffix:
                    self.assertIn('Missing packaged binary: lib/libsomeipx_sdk_c.dll.a',
                                  package.check_binaries(root, target))
                    (root / 'lib/libsomeipx_sdk_c.dll.a').touch()
                self.assertEqual(package.check_binaries(root, target), [])
                (root / 'lib' / library).rename(root / 'lib/foreign-library')
                errors = package.check_binaries(root, target)
                self.assertIn('Missing packaged binary: lib/' + library, errors)
                self.assertIn('Unexpected packaged binary: lib/foreign-library', errors)

    def test_glibc_baseline_uses_numeric_versions(self):
        dump = 'GLIBC_2.9 GLIBC_2.2.5 GLIBC_2.30 GLIBC_PRIVATE'
        self.assertEqual(max(package.glibc_versions(dump)), (2, 30))
        self.assertFalse(package.glibc_versions('no version references'))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'bin').mkdir()
            (root / 'bin/someipxd').touch()
            with patch.object(subprocess, 'check_output', return_value='GLIBC_2.9 GLIBC_2.34'):
                self.assertEqual(package.check_glibc(root, 'aarch64-unknown-linux-gnu', '2.31'),
                                 ['bin/someipxd requires GLIBC_2.34, above 2.31'])

    def test_explicit_target_overrides_build_target_in_release_lookup(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            release = root / 'aarch64-unknown-linux-gnu/release'
            release.mkdir(parents=True)
            for name in ('someipxd', 'someipxctl', 'someipx-gen', 'libsomeipx_sdk_c.so', 'libsomeipx_sdk_c.a'):
                (release / name).touch()
            env = dict(os.environ, CARGO_TARGET_DIR=str(root), CARGO_BUILD_TARGET='x86_64-pc-windows-gnu')
            cmd = ['sh', str(ROOT / 'scripts/package.sh'), '--check-layout']
            # Without an explicit target, the packager must look for the DLL
            # and executables under the Windows triple, not in the Linux tree.
            result = subprocess.run(cmd, env=env, capture_output=True, text=True)
            self.assertIn('x86_64-pc-windows-gnu/release/someipxd.exe', result.stderr)
            cmd += ['--target', 'aarch64-unknown-linux-gnu.2.31']
            result = subprocess.run(cmd, env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 2)
            result = subprocess.run([*cmd, '--zigbuild'], env=env, check=True, capture_output=True, text=True)
            self.assertIn('aarch64-unknown-linux-gnu.2.31', result.stdout)

    def test_intel_mac_is_not_a_package_target(self):
        target = 'x86_64-apple-darwin'
        with self.assertRaisesRegex(ValueError, 'Unsupported package target'):
            package.binary_layout(target)
        result = subprocess.run(['sh', str(ROOT / 'scripts/package.sh'), '--check-layout', '--target', target],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        self.assertIn('Unsupported package target', result.stderr)

    def test_reject_invalid_archive_before_extraction(self):
        with tempfile.TemporaryDirectory() as directory:
            target = 'aarch64-apple-darwin'
            archive = Path(directory) / f'someipx-sdk-{target}-fixture.tar.gz'
            archive.write_bytes(b'corrupt')
            Path(str(archive) + '.sha256').write_text('0' * 64 + '  ' + archive.name)
            result = subprocess.run(['sh', str(ROOT / 'scripts/test-package.sh'), target, str(archive)],
                                    capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('Invalid checksum', result.stderr)

    def test_source_copy_uses_file_types_and_named_json_inputs(self):
        script = (ROOT / 'scripts/package.sh').read_text()
        source_copy = script.split("<<'SOURCES'\n", 1)[1].split('\nSOURCES', 1)[0]
        files = [
            'README.md',
            'README.zh-CN.md',
            'crates/sdk-rs/src/lib.rs', 'crates/sdk-rs/src/nested/handler.rs',
            'crates/codegen/src/templates/c_runtime_helpers.c',
            'crates/codegen/src/templates/cpp_runtime_helpers.hpp',
            'crates/codegen/tests/typed_codec/main.rs', 'crates/codegen/tests/codec_vectors.json',
            'examples/idl/ets.sidl', 'examples/idl/generated/ets.c', 'examples/idl/generated/ets.hpp',
            'doc/design.md', 'doc/standards.md', 'doc/user/README.md',
            'doc/en/design.md', 'doc/en/standards.md', 'doc/en/user/README.md',
            'doc/diagrams/runtime-architecture.drawio.svg',
            'doc/diagrams/workspace-layers.drawio.svg',
            'doc/diagrams/thread-model.drawio.svg',
            'doc/en/diagrams/runtime-architecture.drawio.svg',
            'doc/en/diagrams/workspace-layers.drawio.svg',
            'doc/en/diagrams/thread-model.drawio.svg',
        ]
        unwanted = [
            'AGENTS.md', 'doc/requirements.md', 'doc/progress.md',
            'doc/en/requirements.md', 'doc/en/progress.md',
            'doc/validation/local.md', 'doc/en/validation/local.md',
            'crates/sdk-rs/src/.DS_Store', 'crates/sdk-rs/src/daemon.log',
            'crates/codegen/tests/__pycache__/reference_vectors.pyc',
            'crates/codegen/tests/results.json', 'examples/.DS_Store',
            'examples/traffic.pcap', 'examples/results.json', 'doc/user/README.md.bak',
            'doc/validation/run/results.json', 'doc/validation/run/traffic.pcap',
        ]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in files + unwanted:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text('fixture')
            (root / 'README.md').write_text('# someipx\n<!-- repository-only:start -->\ncargo build\n<!-- repository-only:end -->\nSDK instructions\n')
            (root / 'README.zh-CN.md').write_text('# someipx\n<!-- repository-only:start -->\ncargo build\n<!-- repository-only:end -->\nSDK 说明\n')
            output = root / 'package'
            output.mkdir()
            subprocess.run([sys.executable, '-', str(output)], input=source_copy,
                           text=True, cwd=root, check=True)
            copied = sorted(str(path.relative_to(output)) for path in output.rglob('*') if path.is_file())
            expected = [f'rust/{name}' if name.startswith('crates/') else name for name in files]
            self.assertEqual(copied, sorted(expected))
            self.assertEqual(package.contents(output), [])
            self.assertEqual((output / 'README.md').read_text(), '# someipx SDK Package\nSDK instructions\n')
            self.assertEqual((output / 'README.zh-CN.md').read_text(), '# someipx SDK 交付包\nSDK 说明\n')

    def test_usage_checks_reject_repository_commands_and_missing_package_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'doc/user').mkdir(parents=True)
            (root / 'README.md').write_text('```sh\ncargo build --release\n```\n')
            (root / 'doc/user/README.md').write_text('`crates/sdk-c/include/someipx.h`\n`include/someipx.h`\n')
            errors = package.usage_documentation(root)
            self.assertTrue(any('Cargo command must enter rust/' in error for error in errors))
            self.assertTrue(any('Repository-only path' in error for error in errors))
            self.assertTrue(any('Missing packaged usage path' in error for error in errors))
            (root / 'README.md').write_text('```sh\n(cd rust && cargo build --locked --offline)\n```\n')
            (root / 'include').mkdir()
            (root / 'include/someipx.h').write_text('header')
            (root / 'doc/user/README.md').write_text('`include/someipx.h`\n')
            self.assertEqual(package.usage_documentation(root), [])

    def test_build_descriptors_are_relocatable_across_targets_and_reject_absolute_paths(self):
        script = (ROOT / 'scripts/package.sh').read_text()
        generator = script.split("<<'BUILD_DESCRIPTORS'\n", 1)[1].split('\nBUILD_DESCRIPTORS', 1)[0]
        for triple, expected_lib in (
            ('aarch64-apple-darwin', 'libsomeipx_sdk_c.dylib'),
            ('aarch64-unknown-linux-gnu', 'libsomeipx_sdk_c.so'),
            ('aarch64-linux-android', 'libsomeipx_sdk_c.so'),
            ('x86_64-pc-windows-gnu', 'someipx_sdk_c.dll'),
        ):
            with tempfile.TemporaryDirectory() as directory:
                out = Path(directory) / 'pkg'
                (out / 'lib/pkgconfig').mkdir(parents=True)
                (out / 'lib/cmake/someipx').mkdir(parents=True)
                subprocess.run([sys.executable, '-', str(out), triple], input=generator,
                               text=True, cwd=ROOT, check=True)
                self.assertEqual(package.check_build_descriptors(out, triple), [])
                pc_text = (out / 'lib/pkgconfig/someipx.pc').read_text()
                cmake_text = (out / 'lib/cmake/someipx/someipxConfig.cmake').read_text()
                self.assertIn(expected_lib, cmake_text)
                self.assertIn('someipx::sdk_c', cmake_text)
                self.assertIn('someipx::sdk_c_static', cmake_text)
                if '-android' in triple:
                    self.assertIn('Libs.private: -ldl -lm', pc_text)
                    self.assertNotIn('pthread', pc_text)
                    self.assertIn('INTERFACE_LINK_LIBRARIES "dl;m"', cmake_text)
                    self.assertNotIn('pthread', cmake_text)
                # Injecting a host absolute path must fail validation.
                (out / 'lib/pkgconfig/someipx.pc').write_text(
                    (out / 'lib/pkgconfig/someipx.pc').read_text() + '\n# /Users/builder/leak\n'
                )
                errors = package.check_build_descriptors(out, triple)
                self.assertTrue(any('Host absolute path leaked' in e for e in errors), errors)
