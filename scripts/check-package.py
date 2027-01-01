#!/usr/bin/env python3
"""Validate a generated target SDK package against the current source and lockfile."""
import argparse
import json
import os
import platform
import re
import shutil
import subprocess
from pathlib import Path, PurePosixPath
import tarfile
from urllib.parse import urlsplit, urlunsplit

ROOT = Path(__file__).resolve().parents[1]
SHIPPED_CRATES = {'config', 'ipc', 'wire', 'protocol', 'sim', 'observability', 'sdk-rs', 'codegen'}
REQUIRED_FILES = [
    'README.md',
    'README.zh-CN.md',
    'LICENSE-MIT',
    'LICENSE-APACHE',
    'doc/design.md',
    'doc/standards.md',
    'doc/user/README.md',
    'doc/en/design.md',
    'doc/en/standards.md',
    'doc/en/user/README.md',
    'doc/diagrams/runtime-architecture.drawio.svg',
    'doc/diagrams/workspace-layers.drawio.svg',
    'doc/diagrams/thread-model.drawio.svg',
    'doc/en/diagrams/runtime-architecture.drawio.svg',
    'doc/en/diagrams/workspace-layers.drawio.svg',
    'doc/en/diagrams/thread-model.drawio.svg',
    'rust/examples/sdk-example.toml',
    'rust/.cargo/config.toml',
    'lib/pkgconfig/someipx.pc',
    'lib/cmake/someipx/someipxConfig.cmake',
    'lib/cmake/someipx/someipxConfigVersion.cmake',
    'examples/idl/profiles.toml', 'examples/idl/vehicle.sidl', 'examples/idl/vehicle.override.toml',
    'examples/idl/ets.sidl', 'examples/idl/ets.override.toml',
    'examples/idl/generated/vehicle.rs', 'examples/idl/generated/vehicle.h', 'examples/idl/generated/vehicle.c', 'examples/idl/generated/vehicle.hpp',
    'examples/idl/generated/ets.rs', 'examples/idl/generated/ets.h', 'examples/idl/generated/ets.c', 'examples/idl/generated/ets.hpp',
    'rust/crates/codegen/tests/reference_vectors.py', 'rust/crates/codegen/tests/codec_vectors.json',
    'tests/tc8/wire.py', 'tests/tc8/server/tester.py', 'tests/tc8/server/run_someipx.py',
    'tests/tc8/server/parameters.json', 'tests/tc8/server/server_cases.json',
    'tests/tc8/server/someipx_service.xml', 'rust/tests/tc8/server/someipx_server.rs',
    'tests/tc8/ets/ets_cases.json', 'tests/tc8/ets/run_ets.py', 'tests/tc8/ets/ets_tester.py',
    'rust/tests/tc8/ets/provider.rs',
]
JSON_INPUTS = {
    'rust/crates/codegen/tests/codec_vectors.json',
    'tests/tc8/server/parameters.json',
    'tests/tc8/server/server_cases.json',
    'tests/tc8/ets/ets_cases.json',
}


def binary_layout(target):
    if target == 'aarch64-apple-darwin':
        libraries = ['libsomeipx_sdk_c.dylib']
    elif '-linux-' in target:
        libraries = ['libsomeipx_sdk_c.so']
    elif target == 'x86_64-pc-windows-gnu':
        libraries = ['someipx_sdk_c.dll', 'libsomeipx_sdk_c.dll.a']
    else:
        raise ValueError(f'Unsupported package target: {target}')
    extension = '.exe' if target.endswith('-windows-gnu') else ''
    return ({'bin/' + name + extension for name in ('someipxd', 'someipxctl', 'someipx-gen', 'tc8_ets')}
            | {'lib/' + name for name in [*libraries, 'libsomeipx_sdk_c.a']})


def check_binaries(package, target):
    expected = binary_layout(target)
    actual = {path.relative_to(package).as_posix() for folder in ('bin', 'lib')
              for path in (package / folder).glob('*') if path.is_file()}
    return ([f'Missing packaged binary: {name}' for name in sorted(expected - actual)]
            + [f'Unexpected packaged binary: {name}' for name in sorted(actual - expected)])


def glibc_versions(dump):
    return {tuple(map(int, value.split('.'))) for value in
            re.findall(r'\bGLIBC_([0-9]+(?:\.[0-9]+)+)\b', dump)}


def check_glibc(package, triple, baseline):
    # Inspect the linked files: a Zig target suffix alone does not guarantee
    # that a prebuilt dependency stayed within the requested symbol versions.
    limit = tuple(map(int, baseline.split('.')))
    reader = shutil.which('readelf') or shutil.which('llvm-readelf')
    command = [reader, '-V'] if reader else ['objdump', '-p']
    errors = []
    for name in sorted(binary_layout(triple)):
        if name.endswith('.a') or not (package / name).is_file():
            continue
        dump = subprocess.check_output([*command, package / name], text=True)
        versions = glibc_versions(dump)
        if not versions:
            errors.append(f'No glibc version requirements found: {name}')
        elif max(versions) > limit:
            version = '.'.join(map(str, max(versions)))
            errors.append(f'{name} requires GLIBC_{version}, above {baseline}')
    return errors


def unwanted_path(path):
    if any(part in {'.DS_Store', '__pycache__'} or part.startswith('._') for part in path.parts):
        return True
    # Internal development rules, requirement/progress trackers, and dev validation logs
    # belong in the source repository, never in the user-facing SDK delivery package.
    if (
        path.as_posix()
        in {
            'AGENTS.md',
            'doc/requirements.md',
            'doc/progress.md',
            'doc/en/requirements.md',
            'doc/en/progress.md',
        }
        or path.parts[:2] == ('doc', 'validation')
        or path.parts[:3] == ('doc', 'en', 'validation')
    ):
        return True
    # Cargo ships the upstream manifest alongside its normalized Cargo.toml.
    if path.parts[:2] == ('rust', 'vendor') and path.name == 'Cargo.toml.orig':
        return False
    if path.suffix in {'.pyc', '.pyo', '.pcap', '.pcapng', '.log', '.csv', '.tsv',
                       '.tmp', '.bak', '.orig', '.rej', '.swp'} or path.name.endswith(('~', '.pcap.gz', '.pcapng.gz')):
        return True
    # Registry JSON includes checksum-covered fixtures, not just our named inputs.
    if path.parts[:2] == ('rust', 'vendor'):
        return False
    if 'target' in path.parts or path.suffix in {'.o', '.obj', '.rlib', '.rmeta', '.d'}:
        return True
    return path.suffix == '.json' and path.as_posix() not in JSON_INPUTS


def contents(package):
    return [f'Unwanted packaged file: {path.relative_to(package)}'
            for path in sorted(package.rglob('*')) if unwanted_path(path.relative_to(package))]


def archive_contents(archive):
    errors = []
    with tarfile.open(archive) as stream:
        for member in stream:
            path = PurePosixPath(member.name)
            if any(key.startswith(('LIBARCHIVE.xattr.', 'SCHILY.xattr.')) for key in member.pax_headers):
                errors.append(f'Extended attributes in archive: {member.name}')
            # The archive has one package directory; root-level AppleDouble files
            # must also be checked rather than stripped as though they were it.
            relative = PurePosixPath(*path.parts[1:]) if len(path.parts) > 1 else path
            if unwanted_path(relative):
                errors.append(f'Unwanted archive entry: {member.name}')
    return errors


def lock_entries(path):
    entries = {}
    for section in path.read_text().split('[[package]]')[1:]:
        fields = dict(re.findall(r'^(name|version|source|checksum) = "([^"]+)"$', section, re.M))
        entries[(fields['name'], fields['version'], fields.get('source'))] = fields.get('checksum')
    return entries


def documentation(package, fix_links):
    errors = []
    paths = [path for path in (package / 'README.md', package / 'README.zh-CN.md') if path.is_file()]
    paths.extend(sorted((package / 'doc').rglob('*.md')))
    for path in paths:
        def link(match):
            href = match[1]
            parsed = urlsplit(href)
            if parsed.scheme or href.startswith('//') or not parsed.path:
                return match[0]
            target = (path.parent / parsed.path).resolve()
            # Source is nested under rust/ in the SDK package. Relocate only
            # links to actually shipped crates; do not mask other broken links.
            if fix_links:
                try:
                    relative = target.relative_to(package / 'crates')
                    if relative.parts[0] in SHIPPED_CRATES:
                        target = package / 'rust/crates' / relative
                        parsed = parsed._replace(path=os.path.relpath(target, path.parent))
                except ValueError:
                    pass
            if not target.exists():
                errors.append(f'Broken packaged link {path.relative_to(package)}: {href}')
            return '](' + urlunsplit(parsed) + ')'
        body = re.sub(r'\]\(([^)]+)\)', link, path.read_text())
        if fix_links:
            path.write_text(body)
    return errors


def usage_documentation(package):
    errors = []
    paths = [
        *(path for path in (package / 'README.md', package / 'README.zh-CN.md') if path.is_file()),
        *sorted((package / 'doc/user').glob('*.md')),
        *sorted((package / 'doc/en/user').glob('*.md')),
    ]
    repository_path = re.compile(r'(?<![\w/])(?:crates/[^\s`]+|target/(?:debug|release)[^\s`]*|scripts/[^\s`]+)')
    for path in paths:
        body = path.read_text()
        spans = re.findall(r'(?<!`)`([^`\n]+)`(?!`)', body)
        shell = re.findall(r'```sh\n(.*?)\n```', body, re.S)
        for value in spans + shell:
            if repository_path.search(value):
                errors.append(f'Repository-only path in packaged usage: {path.relative_to(package)}')
            if value in spans and value.startswith(('bin/', 'include/', 'lib/', 'rust/crates/', 'examples/')) and not re.search(r'[\s*<>]', value):
                if not (package / value).exists():
                    errors.append(f'Missing packaged usage path {path.relative_to(package)}: {value}')
        for block in shell:
            if re.search(r'^\s*cargo\s', block, re.M) or '--manifest-path rust/Cargo.toml' in block:
                errors.append(f'Cargo command must enter rust/ in packaged usage: {path.relative_to(package)}')
    return errors


def check_build_descriptors(package, triple):
    errors = []
    if triple == 'aarch64-apple-darwin':
        expected_dynamic = 'libsomeipx_sdk_c.dylib'
        expected_implib = None
        disallowed_link_tokens = ()
    elif '-android' in triple:
        expected_dynamic = 'libsomeipx_sdk_c.so'
        expected_implib = None
        disallowed_link_tokens = ('-lpthread', 'pthread')
    elif '-linux-' in triple:
        expected_dynamic = 'libsomeipx_sdk_c.so'
        expected_implib = None
        disallowed_link_tokens = ()
    elif triple == 'x86_64-pc-windows-gnu':
        expected_dynamic = 'someipx_sdk_c.dll'
        expected_implib = 'libsomeipx_sdk_c.dll.a'
        disallowed_link_tokens = ()
    else:
        return [f'Unsupported package target: {triple}']

    abs_path_re = re.compile(r'(?:^|[\s"=\':])(?:/(?:Users|home|root|tmp|var|opt|private)/|[A-Za-z]:\\)')
    descriptor_paths = (
        'lib/pkgconfig/someipx.pc',
        'lib/cmake/someipx/someipxConfig.cmake',
        'lib/cmake/someipx/someipxConfigVersion.cmake',
    )
    texts = {}
    for rel in descriptor_paths:
        path = package / rel
        if not path.is_file():
            errors.append(f'Missing build descriptor: {rel}')
            continue
        text = path.read_text()
        texts[rel] = text
        if str(ROOT) in text or str(package) in text or abs_path_re.search(text):
            errors.append(f'Host absolute path leaked in {rel}')

    pc = texts.get('lib/pkgconfig/someipx.pc', '')
    if pc:
        for required in ('prefix=${pcfiledir}/../..', 'libdir=', 'includedir=', '-lsomeipx_sdk_c', 'Libs.private:'):
            if required not in pc:
                errors.append(f'lib/pkgconfig/someipx.pc missing {required!r}')
        for forbidden in disallowed_link_tokens:
            if forbidden in pc:
                errors.append(f'lib/pkgconfig/someipx.pc must not reference {forbidden!r} on {triple}')

    cmake = texts.get('lib/cmake/someipx/someipxConfig.cmake', '')
    if cmake:
        for required in (
            '${CMAKE_CURRENT_LIST_DIR}',
            'someipx::sdk_c',
            'someipx::sdk_c_static',
            expected_dynamic,
            'libsomeipx_sdk_c.a',
        ):
            if required not in cmake:
                errors.append(f'lib/cmake/someipx/someipxConfig.cmake missing {required!r}')
        if expected_implib and expected_implib not in cmake:
            errors.append(f'lib/cmake/someipx/someipxConfig.cmake missing {expected_implib!r}')
        for forbidden in disallowed_link_tokens:
            if forbidden in cmake:
                errors.append(f'lib/cmake/someipx/someipxConfig.cmake must not reference {forbidden!r} on {triple}')

    ver = texts.get('lib/cmake/someipx/someipxConfigVersion.cmake', '')
    if ver and 'PACKAGE_VERSION' not in ver:
        errors.append('lib/cmake/someipx/someipxConfigVersion.cmake missing PACKAGE_VERSION')
    return errors


def validate(package, fix_links, target):
    errors = contents(package) + documentation(package, fix_links) + usage_documentation(package)
    triple, _, baseline = target.partition('.')
    errors.extend(check_binaries(package, triple))
    errors.extend(check_build_descriptors(package, triple))
    if baseline:
        errors.extend(check_glibc(package, triple, baseline))
    for name in REQUIRED_FILES:
        if not (package / name).is_file():
            errors.append(f'Missing packaged file: {name}')
    root_lock = lock_entries(ROOT / 'Cargo.lock')
    # cargo vendor records the registry package checksum even for targets the
    # local compiler did not need. Match the whole SDK lock, not just this CPU.
    vendor = {json.loads(path.read_text())['package']
              for path in (package / 'rust/vendor').glob('*/.cargo-checksum.json')}
    locked = lock_entries(package / 'rust/Cargo.lock')
    if vendor != {checksum for checksum in locked.values() if checksum is not None}:
        errors.append('Packaged vendor sources do not match SDK Cargo.lock')
    for key, checksum in locked.items():
        if key not in root_lock or root_lock[key] != checksum:
            errors.append(f'Packaged dependency differs from validated root lock: {key}')
    for crate in SHIPPED_CRATES:
        for path in (ROOT / 'crates' / crate / 'src').rglob('*.rs'):
            target = package / 'rust/crates' / crate / 'src' / path.relative_to(ROOT / 'crates' / crate / 'src')
            if not target.is_file() or target.read_bytes() != path.read_bytes():
                errors.append(f'Packaged source differs: {target}')
    if (ROOT / 'crates/sdk-c/include/someipx.h').read_bytes() != (package / 'include/someipx.h').read_bytes():
        errors.append('Packaged C header differs')
    if not (package / 'include/someipx.hpp').is_file() or (ROOT / 'crates/sdk-c/include/someipx.hpp').read_bytes() != (package / 'include/someipx.hpp').read_bytes():
        errors.append('Packaged C++ header missing or differs')
    return errors


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('package', type=Path)
    parser.add_argument('--target', help='Rust target triple; defaults to the target in the package name')
    parser.add_argument('--fix-links', action='store_true')
    parser.add_argument('--archive', action='store_true', help='check archive entries instead of a package directory')
    args = parser.parse_args()
    if args.archive:
        errors = archive_contents(args.package)
    else:
        name = re.fullmatch(r'someipx-sdk-(.+)-[0-9]{8}T[0-9]{6}Z-[0-9]+', args.package.resolve().name)
        target = args.target or (name[1] if name else None)
        if not target:
            # An unpacked native package may have been renamed by the consumer.
            suffix = {'Darwin': 'apple-darwin', 'Linux': 'unknown-linux-gnu'}.get(platform.system())
            if not suffix:
                parser.error('specify --target when checking a renamed package on this host')
            arch = 'aarch64' if platform.machine() == 'arm64' else platform.machine()
            target = f'{arch}-{suffix}'
        errors = validate(args.package.resolve(), args.fix_links, target)
    if errors:
        raise SystemExit('\n'.join(errors))
    if args.archive:
        print('PASS: archive contains no captures, run results, caches, temporary files or AppleDouble metadata')
    else:
        print('PASS: packaged contents, documents, links, pinned dependency versions/checksums, shipped crate sources and C header')


if __name__ == '__main__':
    main()
