#!/bin/sh
# Validate exactly the downloaded archive on a clean runner or in a local package build.
set -eu
cd "$(dirname "$0")/.."
target=${1:?expected target triple}
archive=${2:?expected SDK archive}
mode=${3:-full}
triple=${target%%.*}
name=$(basename "$archive" .tar.gz)
case "$name" in
 someipx-sdk-"$target"-*) ;;
 *) echo "Unexpected package name for $target: $archive" >&2; exit 2 ;;
esac
unset CARGO_BUILD_TARGET
task_cargo=$(command -v cargo)
host=$(rustc -vV | sed -n 's/^host: //p')
python3 - "$archive" <<'CHECKSUM'
import hashlib
from pathlib import Path
import sys
archive = Path(sys.argv[1])
checksum = archive.with_name(archive.name + '.sha256')
if checksum.read_text().split() != [hashlib.sha256(archive.read_bytes()).hexdigest(), archive.name]:
    raise SystemExit(f'Invalid checksum for {archive.name}')
CHECKSUM
python3 scripts/check-package.py "$archive" --archive
check=$(mktemp -d "${TMPDIR:-/tmp}/sx-package-XXXXXX")
check=$(cd "$check" && pwd)
trap 'rm -rf "$check"' EXIT
tar -xzf "$archive" -C "$check"
python3 scripts/check-package.py "$check/$name" --target "$target"
if [ "$mode" = --fast ]; then
 if [ "$triple" = "$host" ]; then
  if [ "${SOMEIPX_REQUIRE_DESCRIPTOR_TOOLS:-0}" = 1 ]; then
   python3 scripts/test-package-usage.py --descriptors-only --require-tools "$check/$name"
  else
   python3 scripts/test-package-usage.py --descriptors-only "$check/$name"
  fi
 fi
 echo "PASS: fast package check (staging, archive, extracted layout/docs/links/descriptors) for $target"
 exit 0
fi
if [ "$triple" != "$host" ]; then
 (cd "$check/$name/rust" && CARGO_HOME="$check/cargo" CARGO_TARGET_DIR="$check/$name/rust/target" "$task_cargo" check --workspace --locked --offline --target "$triple")
 echo "Checked extracted SDK and offline sources for $target; target programs were not executed."
else
 (cd "$check/$name/rust" && CARGO_HOME="$check/cargo" CARGO_TARGET_DIR="$check/$name/rust/target" "$task_cargo" test --locked --offline --workspace)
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
