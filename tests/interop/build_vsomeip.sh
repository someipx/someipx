#!/bin/sh
# Build the pinned independent stack into a user-owned prefix; no sudo required.
set -eu
root=${1:?usage: sh build_vsomeip.sh /absolute/work-directory}
patch_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
case "$root" in /*) ;; *) echo 'Use an absolute work directory' >&2; exit 2 ;; esac
mkdir -p "$root"
cd "$root"
if [ ! -d boost_1_85_0 ]; then
    curl -fL --retry 2 -o boost_1_85_0.tar.bz2 https://archives.boost.io/release/1.85.0/source/boost_1_85_0.tar.bz2
    tar -xjf boost_1_85_0.tar.bz2
fi
(cd boost_1_85_0 && ./bootstrap.sh --prefix="$root/install" --with-libraries=filesystem &&
 ./b2 -j6 variant=release link=shared threading=multi install) > boost-build.log 2>&1
if [ ! -d vsomeip ]; then
    git clone --depth 1 --branch 3.8.0 https://github.com/COVESA/vsomeip.git
fi
[ "$(git -C vsomeip describe --tags --exact-match)" = 3.8.0 ] || {
    echo 'Expected the vSomeIP 3.8.0 tag; use a separate work directory' >&2; exit 1;
}
for patch_name in vsomeip-multicast-tp.patch vsomeip-subscription-counter.patch; do
    patch_file="$patch_dir/$patch_name"
    if ! git -C vsomeip apply --reverse --check "$patch_file" >/dev/null 2>&1; then
        git -C vsomeip apply --check "$patch_file"
        git -C vsomeip apply "$patch_file"
    fi
done
if [ ! -d googletest ]; then
    git clone --depth 1 --branch v1.17.0 https://github.com/google/googletest.git
fi
cmake -S vsomeip -B vsomeip-build -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_INSTALL_PREFIX="$root/install" -DCMAKE_PREFIX_PATH="$root/install" \
    -DGTEST_ROOT="$root/googletest" > vsomeip-configure.log 2>&1
cmake --build vsomeip-build -j6 > vsomeip-build.log 2>&1
cmake --install vsomeip-build > vsomeip-install.log 2>&1
cmake --build vsomeip-build --target unit_tests_usei_tests unit_tests_message_serializer_tests -j6 > vsomeip-unit-build.log 2>&1
LD_LIBRARY_PATH="$root/vsomeip-build/test:$root/install/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
    "$root/vsomeip-build/test/unit_tests/usei_tests/unit_tests_usei_tests" \
    > vsomeip-unit-test.log 2>&1
LD_LIBRARY_PATH="$root/vsomeip-build/test:$root/install/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" \
    "$root/vsomeip-build/test/unit_tests/message_serializer_tests/unit_tests_message_serializer_tests" \
    > vsomeip-counter-unit-test.log 2>&1
printf 'vSomeIP 3.8.0 + multicast TP and subscription Counter patches installed at %s/install\n' "$root"
