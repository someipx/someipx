#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
# Cargo must also find rustc and rustdoc after the offline check changes CARGO_HOME.
if ! command -v cargo >/dev/null 2>&1 || ! command -v rustc >/dev/null 2>&1; then
 PATH="$PATH:$HOME/.cargo/bin"
 export PATH
fi
task_cargo=$(command -v cargo)
task_rustc=$(command -v rustc)
host=$("$task_rustc" -vV | sed -n 's/^host: //p')
usage() {
 echo "usage: $0 [--target TRIPLE[.GLIBC]] [--zigbuild] [--vendored-openssl] [--check-layout] [--fast]" >&2
 exit 2
}
requested=${CARGO_BUILD_TARGET:-}
# Pass the target only to the release build; host-side Cargo tools and tests
# must not inherit the cross target (or its Zig-specific glibc suffix).
unset CARGO_BUILD_TARGET
builder=build
vendored=false
layout=false
fast=false
while [ "$#" -gt 0 ]; do
 case "$1" in
  --target) [ "$#" -ge 2 ] && [ -n "$2" ] || usage; requested=$2; shift ;;
  --zigbuild) builder=zigbuild ;;
  --vendored-openssl) vendored=true ;;
  --check-layout) layout=true ;;
  --fast) fast=true ;;
  *) usage ;;
 esac
 shift
done
target=${requested:-$host}
triple=${target%%.*}
if [ "$target" != "$triple" ]; then
 if [ "$builder" != zigbuild ] || ! printf '%s\n' "$target" | grep -Eq '^(aarch64|x86_64)-unknown-linux-gnu\.[0-9]+\.[0-9]+$'; then
  echo 'A glibc baseline requires --zigbuild and a Linux GNU target (e.g. aarch64-unknown-linux-gnu.2.31)' >&2
  exit 2
 fi
fi
exe=
import_lib=
case "$triple" in
 *-apple-darwin) dynamic=libsomeipx_sdk_c.dylib ;;
 *-linux-*) dynamic=libsomeipx_sdk_c.so ;;
 x86_64-pc-windows-gnu) exe=.exe; dynamic=someipx_sdk_c.dll; import_lib=libsomeipx_sdk_c.dll.a ;;
 *-nto-*) echo 'QNX requires the vendor SDP; this packager does not build QNX targets.' >&2; exit 2 ;;
 *) echo "Unsupported package target: $triple" >&2; exit 2 ;;
esac
release_dir=${CARGO_TARGET_DIR:-target}/release
set -- --release --locked
if [ -n "$requested" ] || [ "$builder" = zigbuild ]; then
 set -- "$@" --target "$target"
 release_dir=${CARGO_TARGET_DIR:-target}/$triple/release
fi
need_build=true
if "$layout"; then
 need_build=false
elif "$fast"; then
 need_build=false
 for artifact in "someipxd$exe" "someipxctl$exe" "someipx-gen$exe" "examples/tc8_ets$exe" "$dynamic" libsomeipx_sdk_c.a $import_lib; do
  if [ ! -f "$release_dir/$artifact" ]; then
   need_build=true
   break
  fi
 done
fi
if "$need_build"; then
 "$task_cargo" "$builder" "$@" -p someipx-sdk --example tc8_ets
 if "$vendored"; then set -- "$@" --features someipx-runtime/vendored-openssl; fi
 "$task_cargo" "$builder" "$@" -p someipx-runtime -p someipx-sdk-c -p someipx-codegen
fi
for artifact in "someipxd$exe" "someipxctl$exe" "someipx-gen$exe" "$dynamic" libsomeipx_sdk_c.a $import_lib; do
 [ -f "$release_dir/$artifact" ] || { echo "Missing artifact: $release_dir/$artifact" >&2; exit 1; }
done
[ -f crates/sdk-c/include/someipx.h ] || { echo "Missing C header" >&2; exit 1; }
if "$layout"; then echo "Release artifacts found for $target"; exit 0; fi
mkdir -p target/package
name="someipx-sdk-$target-$(date -u +%Y%m%dT%H%M%SZ)-$$"
stage=$(mktemp -d "target/package/.stage-XXXXXX")
trap 'rm -rf "$stage"' EXIT
out="$stage/$name"
mkdir "$out"
cp README.md README.zh-CN.md LICENSE-MIT LICENSE-APACHE "$out/"
if "$vendored"; then
 # The offline SDK workspace excludes daemon dependencies linked into someipxd.
 "$task_cargo" metadata --format-version 1 --locked --all-features > "$stage/dependencies.json"
 python3 - "$stage/dependencies.json" "$out/licenses" <<'NOTICES'
import json
from pathlib import Path
import shutil
import sys

destination = Path(sys.argv[2])
destination.mkdir()
for package in json.loads(Path(sys.argv[1]).read_text())['packages']:
    if not package['source']:
        continue
    source = Path(package['manifest_path']).parent
    for path in source.iterdir():
        if path.is_file() and path.name.lower().startswith(('license', 'notice', 'copyright', 'unlicense')):
            target = destination / source.name
            target.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, target / path.name)
    if package['name'] == 'openssl-src':
        shutil.copyfile(source / 'openssl/LICENSE.txt', destination / 'OpenSSL.txt')
if not (destination / 'OpenSSL.txt').is_file():
    raise SystemExit('Missing vendored OpenSSL license')
NOTICES
fi
mkdir -p "$out/bin" "$out/lib" "$out/include" "$out/rust/crates" "$out/doc"
cp "$release_dir/someipxd$exe" "$release_dir/someipxctl$exe" "$release_dir/someipx-gen$exe" "$out/bin/"
cp "$release_dir/examples/tc8_ets$exe" "$out/bin/"
cp "$release_dir/$dynamic" "$release_dir/libsomeipx_sdk_c.a" "$out/lib/"
if [ -n "$import_lib" ]; then cp "$release_dir/$import_lib" "$out/lib/"; fi
cp crates/sdk-c/include/someipx.h "$out/include/"
for crate in config ipc wire observability sdk-rs codegen; do
 mkdir -p "$out/rust/crates/$crate"
 cp "crates/$crate/Cargo.toml" "$out/rust/crates/$crate/"
done
python3 - "$out" <<'SOURCES'
from pathlib import Path
import re
import shutil
import sys

out = Path(sys.argv[1])

def package_text(text):
    return re.sub(r'<!-- repository-only:start -->\n.*?<!-- repository-only:end -->\n?', '', text, flags=re.S)

readme = package_text(Path('README.md').read_text())
(out / 'README.md').write_text(readme.replace('# someipx\n', '# someipx SDK Package\n', 1))
readme_zh = package_text(Path('README.zh-CN.md').read_text())
(out / 'README.zh-CN.md').write_text(readme_zh.replace('# someipx\n', '# someipx SDK 交付包\n', 1))

def copy_sources(source, destination, patterns):
    source = Path(source)
    for pattern in patterns:
        for path in source.glob(pattern):
            relative = path.relative_to(source)
            if any(part.startswith('.') or part == '__pycache__' for part in relative.parts):
                continue
            target = destination / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(path, target)

for crate in ('config', 'ipc', 'wire', 'observability', 'sdk-rs', 'codegen'):
    copy_sources(f'crates/{crate}/src', out / f'rust/crates/{crate}/src', ('**/*.rs',))
copy_sources('crates/codegen/tests', out / 'rust/crates/codegen/tests',
             ('*.rs', '*.py', '*.c', 'codec_vectors.json'))
copy_sources('examples', out / 'examples', ('**/*.c', '**/*.h', '**/*.rs', '**/*.toml', '**/*.sidl'))
copy_sources('doc', out / 'doc', ('design.md', 'standards.md'))
copy_sources('doc/en', out / 'doc/en', ('design.md', 'standards.md'))
for folder, patterns in (
    ('user', ('*.md',)),
    ('en/user', ('*.md',)),
    ('diagrams', ('*.drawio.svg',)),
    ('en/diagrams', ('*.drawio.svg',)),
):
    copy_sources(f'doc/{folder}', out / f'doc/{folder}', patterns)
for packaged_doc in (
    'doc/user/README.md',
    'doc/design.md',
    'doc/standards.md',
    'doc/en/user/README.md',
    'doc/en/design.md',
    'doc/en/standards.md',
):
    target_doc = out / packaged_doc
    target_doc.write_text(package_text(target_doc.read_text()))
SOURCES
mkdir -p "$out/rust/crates/sdk-rs/examples" "$out/rust/tests/performance" "$out/rust/tests/acceptance" "$out/rust/tests/tc8"
cp tests/performance/*.rs "$out/rust/tests/performance/"
cp tests/acceptance/application.rs tests/acceptance/e2e.rs "$out/rust/tests/acceptance/"
mkdir -p "$out/rust/tests/interop"
cp tests/interop/lifecycle.rs "$out/rust/tests/interop/"
mkdir -p "$out/tests/tc8/server" "$out/tests/tc8/ets"
cp tests/tc8/server/*.py tests/tc8/server/parameters.json tests/tc8/server/server_cases.json tests/tc8/server/*.xml tests/tc8/server/*.rs "$out/tests/tc8/server/"
cp tests/tc8/ets/*.py tests/tc8/ets/ets_cases.json tests/tc8/ets/*.rs tests/tc8/ets/*.c "$out/tests/tc8/ets/"
ln -s ../../../tests/tc8/server "$out/rust/tests/tc8/server"
ln -s ../../../tests/tc8/ets "$out/rust/tests/tc8/ets"
for example in application_provider application_consumer; do
 cp "crates/sdk-rs/examples/$example.rs" "$out/rust/crates/sdk-rs/examples/"
done
cat > "$out/rust/Cargo.toml" <<'WORKSPACE'
[workspace]
members = ["crates/config", "crates/ipc", "crates/wire", "crates/observability", "crates/sdk-rs", "crates/codegen"]
resolver = "2"
WORKSPACE
cp Cargo.lock "$out/rust/Cargo.lock"
# Prune packages outside the SDK workspace, retaining validated dependency versions.
"$task_cargo" update --workspace --manifest-path "$out/rust/Cargo.toml" --offline
# Pin and ship the source of all dependencies, including platform-specific ones.
mkdir -p "$out/rust/.cargo"
(cd "$out/rust" && "$task_cargo" vendor --locked --respect-source-config vendor > .cargo/config.toml)
cat >> "$out/rust/.cargo/config.toml" <<CONFIG

[env]
SOMEIPXD = { value = "../bin/someipxd$exe", relative = true }
SOMEIPX_LIB_DIR = { value = "../lib", relative = true }
SOMEIPX_INCLUDE_DIR = { value = "../include", relative = true }
CONFIG
# Both TC8 suites and the interoperability peer use the independent codec.
cp tests/tc8/wire.py "$out/tests/tc8/"
# The interoperability manual links to the independent peer and shared runner.
mkdir -p "$out/tests/interop" "$out/tests/acceptance"
cp tests/interop/*.py tests/interop/*.cpp tests/interop/*.hpp tests/interop/*.rs tests/interop/*.patch tests/interop/*.sh tests/interop/CMakeLists.txt "$out/tests/interop/"
cp tests/acceptance/*.py tests/acceptance/application.rs "$out/tests/acceptance/"
# Keep compile-time SDK test fixtures at the same workspace-relative path,
# referring to the single shipped examples directory rather than copying it.
ln -s ../examples "$out/rust/examples"
python3 scripts/check-package.py "$out" --target "$target" --fix-links
# Archive only this freshly created directory; never remove prior output.
# On macOS, COPYFILE_DISABLE excludes AppleDouble files, but bsdtar still
# writes extended attributes into PAX headers unless explicitly disabled.
set --
if [ "$(uname -s)" = Darwin ]; then set -- --no-xattrs; fi
COPYFILE_DISABLE=1 tar "$@" -czf "$stage/$name.tar.gz" -C "$stage" "$name"
python3 scripts/check-package.py "$stage/$name.tar.gz" --archive
# Test the extracted archive, not the staging tree or the developer's dependency cache.
check="$stage/check"
mkdir "$check"
check=$(cd "$check" && pwd)
tar -xzf "$stage/$name.tar.gz" -C "$check"
python3 scripts/check-package.py "$check/$name" --target "$target"
if "$fast"; then
 echo "PASS: fast package check (staging, archive, extracted layout/docs/links) for $target"
 exit 0
fi
if [ "$triple" != "$host" ]; then
 (cd "$check/$name/rust" && CARGO_HOME="$check/cargo" CARGO_TARGET_DIR="$check/build" "$task_cargo" check --workspace --locked --offline --target "$triple")
 echo "Checked extracted SDK and offline sources for $target; target programs were not executed."
else
 (cd "$check/$name/rust" && CARGO_HOME="$check/cargo" CARGO_TARGET_DIR="$check/build" "$task_cargo" test --locked --offline --workspace)
 python3 scripts/test-package-usage.py "$check/$name" "$task_cargo"
 python3 "$check/$name/tests/tc8/ets/run_ets.py" --case SOMEIP_ETS_068,SOMEIP_ETS_166,SOMEIP_ETS_167 --output-dir "$check/ets-results"
 python3 - "$check/ets-results" <<'PYTHON'
import json
from pathlib import Path
import sys
root = Path(sys.argv[1])
daemons = set()
for language in ('rust','c99'):
    tcp, first, next_field = [json.loads((root/language/f'SOMEIP_ETS_{n}.json').read_text())['fixture']
                              for n in ('068','166','167')]
    daemons.update(row['daemon_pid'] for row in (tcp, first, next_field))
    assert first == next_field and tcp['provider_pid'] == first['provider_pid']
    assert tcp['deployment'] == 'tcp' and first['deployment'] == 'udp'
assert len(daemons) == 1
print('PASS: packaged ETS cases shared one daemon and one provider process per language')
PYTHON
fi
if command -v shasum >/dev/null 2>&1; then
 (cd "$stage" && shasum -a 256 "$name.tar.gz" > "$name.tar.gz.sha256")
else
 (cd "$stage" && sha256sum "$name.tar.gz" > "$name.tar.gz.sha256")
fi
mv "$out" "$stage/$name.tar.gz" "$stage/$name.tar.gz.sha256" target/package/
printf '%s\n' "target/package/$name" "target/package/$name.tar.gz" "target/package/$name.tar.gz.sha256"
