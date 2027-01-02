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
 echo "usage: $0 [--target TRIPLE[.GLIBC]] [--zigbuild] [--vendored-openssl] [--check-layout | --fast | --build-only]" >&2
 exit 2
}
requested=${CARGO_BUILD_TARGET:-}
# Pass the target only to the release build; host-side Cargo tools and tests
# must not inherit the cross target (or its Zig-specific glibc suffix).
unset CARGO_BUILD_TARGET
builder=build
vendored=false
mode=full
while [ "$#" -gt 0 ]; do
 case "$1" in
  --target) [ "$#" -ge 2 ] && [ -n "$2" ] || usage; requested=$2; shift ;;
  --zigbuild) builder=zigbuild ;;
  --vendored-openssl) vendored=true ;;
  --check-layout|--fast|--build-only) [ "$mode" = full ] || usage; mode=$1 ;;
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
 aarch64-apple-darwin) dynamic=libsomeipx_sdk_c.dylib ;;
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
if [ "$mode" = --check-layout ]; then
 need_build=false
elif [ "$mode" = --fast ]; then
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
 if "$vendored"; then set -- "$@" --features someipx-daemon/vendored-openssl; fi
 "$task_cargo" "$builder" "$@" -p someipx-daemon -p someipx-sdk-c -p someipx-codegen
fi
for artifact in "someipxd$exe" "someipxctl$exe" "someipx-gen$exe" "$dynamic" libsomeipx_sdk_c.a $import_lib; do
 [ -f "$release_dir/$artifact" ] || { echo "Missing artifact: $release_dir/$artifact" >&2; exit 1; }
done
[ -f crates/sdk-c/include/someipx.h ] || { echo "Missing C header" >&2; exit 1; }
[ -f crates/sdk-c/include/someipx.hpp ] || { echo "Missing C++ header" >&2; exit 1; }
if [ "$mode" = --check-layout ]; then echo "Release artifacts found for $target"; exit 0; fi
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
mkdir -p "$out/bin" "$out/lib" "$out/lib/pkgconfig" "$out/lib/cmake/someipx" "$out/include" "$out/rust/crates" "$out/doc"
cp "$release_dir/someipxd$exe" "$release_dir/someipxctl$exe" "$release_dir/someipx-gen$exe" "$out/bin/"
cp "$release_dir/examples/tc8_ets$exe" "$out/bin/"
cp "$release_dir/$dynamic" "$release_dir/libsomeipx_sdk_c.a" "$out/lib/"
if [ -n "$import_lib" ]; then cp "$release_dir/$import_lib" "$out/lib/"; fi
cp crates/sdk-c/include/someipx.h crates/sdk-c/include/someipx.hpp "$out/include/"
python3 - "$out" "$triple" <<'BUILD_DESCRIPTORS'
from pathlib import Path
import re
import sys

out = Path(sys.argv[1])
triple = sys.argv[2]
manifest = Path('crates/sdk-c/Cargo.toml').read_text()
match = re.search(r'^version\s*=\s*"([^"]+)"', manifest, re.M)
if not match:
    raise SystemExit('Unable to determine version from crates/sdk-c/Cargo.toml')
version = match.group(1)
parts = version.split('-')[0].split('.')
major, minor = int(parts[0]), int(parts[1])

if triple == 'aarch64-apple-darwin':
    dynamic_lib = 'libsomeipx_sdk_c.dylib'
    import_lib = None
    pc_libs_private = '-liconv -lSystem -lc -lm'
    cmake_static_deps = 'iconv;System;c;m'
elif '-android' in triple:
    # Android Bionic integrates pthread into libc; linking `-lpthread` fails on NDK.
    dynamic_lib = 'libsomeipx_sdk_c.so'
    import_lib = None
    pc_libs_private = '-ldl -lm'
    cmake_static_deps = 'dl;m'
elif '-linux-' in triple:
    dynamic_lib = 'libsomeipx_sdk_c.so'
    import_lib = None
    pc_libs_private = '-lpthread -ldl -lm'
    cmake_static_deps = 'pthread;dl;m'
elif triple == 'x86_64-pc-windows-gnu':
    dynamic_lib = 'someipx_sdk_c.dll'
    import_lib = 'libsomeipx_sdk_c.dll.a'
    pc_libs_private = '-lws2_32 -luserenv -lbcrypt -lntdll -ladvapi32'
    cmake_static_deps = 'ws2_32;userenv;bcrypt;ntdll;advapi32'
else:
    raise SystemExit(f'Unsupported package target: {triple}')

pc_text = f"""prefix=${{pcfiledir}}/../..
exec_prefix=${{prefix}}
libdir=${{exec_prefix}}/lib
includedir=${{prefix}}/include

Name: someipx
Description: Automotive Ethernet SOME/IP C99 and C++17 SDK
Version: {version}
Libs: -L${{libdir}} -lsomeipx_sdk_c
Libs.private: {pc_libs_private}
Cflags: -I${{includedir}}
"""
(out / 'lib/pkgconfig/someipx.pc').write_text(pc_text)

implib_line = (
    f'    IMPORTED_IMPLIB "${{_SOMEIPX_LIB_DIR}}/{import_lib}"\n'
    if import_lib else ''
)
cmake_config = f"""# Relocatable CMake package configuration for someipx C99 / C++17 SDK.
get_filename_component(_SOMEIPX_PREFIX "${{CMAKE_CURRENT_LIST_DIR}}/../../.." ABSOLUTE)
set(_SOMEIPX_INCLUDE_DIR "${{_SOMEIPX_PREFIX}}/include")
set(_SOMEIPX_LIB_DIR "${{_SOMEIPX_PREFIX}}/lib")

if(NOT TARGET someipx::sdk_c)
  add_library(someipx::sdk_c SHARED IMPORTED)
  set_target_properties(someipx::sdk_c PROPERTIES
    IMPORTED_LOCATION "${{_SOMEIPX_LIB_DIR}}/{dynamic_lib}"
{implib_line}    INTERFACE_INCLUDE_DIRECTORIES "${{_SOMEIPX_INCLUDE_DIR}}"
  )
endif()

if(NOT TARGET someipx::sdk_c_static)
  add_library(someipx::sdk_c_static STATIC IMPORTED)
  set_target_properties(someipx::sdk_c_static PROPERTIES
    IMPORTED_LOCATION "${{_SOMEIPX_LIB_DIR}}/libsomeipx_sdk_c.a"
    INTERFACE_INCLUDE_DIRECTORIES "${{_SOMEIPX_INCLUDE_DIR}}"
    INTERFACE_LINK_LIBRARIES "{cmake_static_deps}"
  )
endif()

set(someipx_VERSION "{version}")
set(someipx_INCLUDE_DIRS "${{_SOMEIPX_INCLUDE_DIR}}")
set(someipx_LIBRARY_DIRS "${{_SOMEIPX_LIB_DIR}}")

unset(_SOMEIPX_LIB_DIR)
unset(_SOMEIPX_INCLUDE_DIR)
unset(_SOMEIPX_PREFIX)
"""
(out / 'lib/cmake/someipx/someipxConfig.cmake').write_text(cmake_config)

cmake_version = f"""set(PACKAGE_VERSION "{version}")

if(PACKAGE_VERSION VERSION_LESS PACKAGE_FIND_VERSION)
  set(PACKAGE_VERSION_COMPATIBLE FALSE)
else()
  if(PACKAGE_FIND_VERSION_MAJOR EQUAL 0)
    if(PACKAGE_FIND_VERSION_MINOR EQUAL {minor})
      set(PACKAGE_VERSION_COMPATIBLE TRUE)
    else()
      set(PACKAGE_VERSION_COMPATIBLE FALSE)
    endif()
  elseif(PACKAGE_FIND_VERSION_MAJOR EQUAL {major})
    set(PACKAGE_VERSION_COMPATIBLE TRUE)
  else()
    set(PACKAGE_VERSION_COMPATIBLE FALSE)
  endif()
  if(PACKAGE_FIND_VERSION STREQUAL PACKAGE_VERSION)
    set(PACKAGE_VERSION_EXACT TRUE)
  endif()
endif()
"""
(out / 'lib/cmake/someipx/someipxConfigVersion.cmake').write_text(cmake_version)
BUILD_DESCRIPTORS
for crate in config ipc wire protocol sim observability sdk-rs codegen; do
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

for crate in ('config', 'ipc', 'wire', 'protocol', 'sim', 'observability', 'sdk-rs', 'codegen'):
    copy_sources(f'crates/{crate}/src', out / f'rust/crates/{crate}/src', ('**/*.rs',))
copy_sources('crates/codegen/src/templates', out / 'rust/crates/codegen/src/templates', ('*.c', '*.hpp'))
copy_sources('crates/codegen/tests', out / 'rust/crates/codegen/tests',
             ('**/*.rs', '*.py', '*.c', '*.cpp', '*.hpp', 'codec_vectors.json'))
copy_sources('examples', out / 'examples', ('**/*.c', '**/*.cpp', '**/*.h', '**/*.hpp', '**/*.rs', '**/*.toml', '**/*.sidl'))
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
members = ["crates/config", "crates/ipc", "crates/wire", "crates/protocol", "crates/sim", "crates/observability", "crates/sdk-rs", "crates/codegen"]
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
if command -v shasum >/dev/null 2>&1; then
 (cd "$stage" && shasum -a 256 "$name.tar.gz" > "$name.tar.gz.sha256")
else
 (cd "$stage" && sha256sum "$name.tar.gz" > "$name.tar.gz.sha256")
fi
if [ "$mode" != --build-only ]; then
 sh scripts/test-package.sh "$target" "$stage/$name.tar.gz" "$mode"
fi
if [ "$mode" = --fast ]; then exit 0; fi
mv "$out" "$stage/$name.tar.gz" "$stage/$name.tar.gz.sha256" target/package/
printf '%s\n' "target/package/$name" "target/package/$name.tar.gz" "target/package/$name.tar.gz.sha256"
