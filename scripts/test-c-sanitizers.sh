#!/bin/sh
# Build and run all C99 and C++17 ABI validation probes under AddressSanitizer
# and UndefinedBehaviorSanitizer (ASAN + UBSAN) with strict abort-on-error.
set -eu
cd "$(dirname "$0")/.."
if [ "${SX_SKIP_BUILD:-0}" != 1 ]; then
  "${CARGO:-cargo}" build -p someipx-sdk-c -p someipx-daemon
fi
export PYTHONPATH="$PWD/tests/integration${PYTHONPATH:+:$PYTHONPATH}"
SAN_FLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all -g -O1"
case "$(uname -s)" in
  Darwin)
    # macOS Apple Silicon clang does not enable LeakSanitizer by default.
    export ASAN_OPTIONS="${ASAN_OPTIONS:-detect_leaks=0:abort_on_error=1:halt_on_error=1}"
    ;;
  *)
    export ASAN_OPTIONS="${ASAN_OPTIONS:-detect_leaks=1:abort_on_error=1:halt_on_error=1}"
    ;;
esac
export UBSAN_OPTIONS="${UBSAN_OPTIONS:-print_stacktrace=1:halt_on_error=1}"

work=$(mktemp -d /tmp/sx-c-san-XXXXXX)
daemon=""
trap 'if [ -n "$daemon" ]; then kill "$daemon" 2>/dev/null || true; wait "$daemon" 2>/dev/null || true; fi; rm -rf "$work"' EXIT INT TERM

${CC:-cc} -std=c11 $SAN_FLAGS -Wall -Wextra -Werror -pthread -Icrates/sdk-c/include examples/c_application_probe.c -Ltarget/debug -lsomeipx_sdk_c -Wl,-rpath,"$PWD/target/debug" -o "$work/probe"
${CC:-cc} -std=c11 $SAN_FLAGS -Wall -Wextra -Werror -pthread -Icrates/sdk-c/include examples/c_discovery_probe.c -Ltarget/debug -lsomeipx_sdk_c -Wl,-rpath,"$PWD/target/debug" -o "$work/discovery-probe"
${CC:-cc} -std=c11 $SAN_FLAGS -Wall -Wextra -Werror -pthread -Icrates/sdk-c/include examples/c_api_contract_probe.c -Ltarget/debug -lsomeipx_sdk_c -Wl,-rpath,"$PWD/target/debug" -o "$work/contract-probe"
${CC:-cc} -std=c11 $SAN_FLAGS -Wall -Wextra -Werror -pthread -Icrates/sdk-c/include -Iexamples examples/c_typed_codec_probe.c examples/idl/generated/vehicle.c -Ltarget/debug -lsomeipx_sdk_c -Wl,-rpath,"$PWD/target/debug" -o "$work/typed-codec-probe"
${CC:-cc} -std=c11 $SAN_FLAGS -Wall -Wextra -Werror -pthread -Icrates/sdk-c/include -Iexamples examples/c_embed_hooks_probe.c -Ltarget/debug -lsomeipx_sdk_c -Wl,-rpath,"$PWD/target/debug" -o "$work/embed-hooks-probe"
${CXX:-c++} -std=c++17 -fno-exceptions $SAN_FLAGS -Wall -Wextra -Werror -Wpedantic -pthread -Icrates/sdk-c/include examples/cpp_application_probe.cpp -Ltarget/debug -lsomeipx_sdk_c -Wl,-rpath,"$PWD/target/debug" -o "$work/cpp-probe"
${CXX:-c++} -std=c++17 -fno-exceptions -fno-rtti $SAN_FLAGS -Wall -Wextra -Werror -Wpedantic -pthread -Icrates/sdk-c/include -Iexamples examples/cpp_typed_codec_probe.cpp -Ltarget/debug -lsomeipx_sdk_c -Wl,-rpath,"$PWD/target/debug" -o "$work/cpp-typed-codec-probe"

python3 - "$work/config.toml" "$work/discovery.toml" "$work/contract.toml" "$work/probe-config.toml" "$work/min-workers.toml" <<'PY'
import pathlib, platform, re, socket, sys
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.bind(('127.0.0.1', 0))
    port = sock.getsockname()[1]
text = pathlib.Path('examples/sdk-example.toml').read_text().replace('30401', str(port))
if platform.system() != 'Darwin':
    text = text.replace('interface = "lo0"', 'interface = "lo"')
pathlib.Path(sys.argv[1]).write_text(text)
pathlib.Path(sys.argv[3]).write_text(text.replace('[[services]]', '[[services]]\nminor = 42') + '\n[sdk]\ncontrol_timeout_ms=200\n')
pathlib.Path(sys.argv[5]).write_text(
    f'schema_version = 1\n'
    f'[[domains]]\nname = "local"\ninterface = "{"lo0" if platform.system() == "Darwin" else "lo"}"\n'
    f'address = "127.0.0.1"\n'
    f'[[services]]\ndomain = "local"\nservice_id = 4660\ninstance_id = 1\nmajor = 1\n'
    f'udp_port = {port}\ngroups = [1]\n'
    f'[[services.methods]]\nid = 1\ntransport = "udp"\n'
    f'[[services.events]]\nid = 32769\ntransport = "udp"\ngroups = [1]\n'
    f'[sdk]\nio_workers = 1\ncontrol_workers = 1\nbusiness_workers = 1\nsubscription_workers = 1\n'
)
pathlib.Path(sys.argv[4]).write_text(text.replace(
    '[[services.events]]',
    '[[services.methods]]\nid = 99\ntransport = "udp"\n\n[[services.events]]',
    1,
))
discovery = re.sub(r'\[\[services.methods\]\]\nid = [234]\ntransport = "udp"\n(?:fire_and_forget = true\n)?', '', text)
discovery = discovery.split('[[services.fields]]')[0]
discovery = re.sub(r'\[\[services.events\]\]\nid = 32770\ntransport = "udp"\ngroups = \[1\]\n', '', discovery)
service = discovery.split('[[services]]', 1)[1]
pathlib.Path(sys.argv[2]).write_text(discovery + '\n[[services]]' + service.replace('service_id = 4660', 'service_id = 4661'))
PY

target/debug/someipxd --socket "$work/socket" >"$work/console.log" 2>&1 &
daemon=$!
i=0
while [ ! -S "$work/socket" ]; do
  i=$((i + 1))
  [ "$i" -lt 100 ] || { cat "$work/console.log"; exit 1; }
  sleep 0.05
done

python3 - "$work/discovery-probe" "$work/probe" "$work/socket" "$work/config.toml" "$work/discovery.toml" "$work/contract-probe" "$work/contract.toml" "$work/typed-codec-probe" "$work/probe-config.toml" "$work/embed-hooks-probe" "$work/min-workers.toml" "$work/cpp-probe" "$work/cpp-typed-codec-probe" <<'PY'
import pathlib, socket, subprocess, sys
from ipc import send as ipc_send, recv as ipc_recv

def hold_collab(sock_path, cfg_path):
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(10)
    s.connect(sock_path)
    def req(session, ident, cmd):
        ipc_send(s, dict(id=ident, session=session, command=cmd))
        while True:
            msg = ipc_recv(s)
            if 'Result' in msg and msg['Result']['id'] == ident:
                assert 'Ok' in msg['Result']['result'], msg
                return msg['Result']['result']['Ok']
    sess = req(None, 1, {'Attach': {'name': 'san-collab', 'config': pathlib.Path(cfg_path).read_text()}})['Attached']['session']
    key = dict(domain='local', service_id=4660, instance_id=1, major=1)
    req(sess, 2, {'RegisterMethod': {'service': key, 'method': 99}})
    req(sess, 3, {'Provide': {'service': key}})
    return s

subprocess.run([sys.argv[1], sys.argv[3], sys.argv[5]], check=True, timeout=30)
collab = hold_collab(sys.argv[3], sys.argv[9])
try:
    subprocess.run([sys.argv[2], sys.argv[3], sys.argv[9]], check=True, timeout=30)
finally:
    collab.close()
subprocess.run([sys.argv[6], sys.argv[3], sys.argv[7]], check=True, timeout=30)
subprocess.run([sys.argv[8], sys.argv[3], sys.argv[4], 'both'], check=True, timeout=30)
subprocess.run([sys.argv[10], 'threads', sys.argv[3], sys.argv[11]], check=True, timeout=30)
subprocess.run([sys.argv[10], 'log', sys.argv[3], sys.argv[11]], check=True, timeout=30)
subprocess.run([sys.argv[12], sys.argv[3], sys.argv[4]], check=True, timeout=30)
subprocess.run([sys.argv[13], sys.argv[3], sys.argv[4], 'both'], check=True, timeout=30)
c_prov = subprocess.Popen([sys.argv[8], sys.argv[3], sys.argv[4], 'provider'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
try:
    assert c_prov.stdout.readline().strip() == 'READY'
    subprocess.run([sys.argv[13], sys.argv[3], sys.argv[4], 'consumer'], check=True, timeout=30)
    assert c_prov.wait(timeout=30) == 0, c_prov.stderr.read()
finally:
    if c_prov.poll() is None:
        c_prov.kill()
        c_prov.wait()
print('PASS C/C++17 ASAN+UBSAN: all seven C99 and C++17 ABI and typed codec validation probes exited cleanly with zero sanitizer findings')
PY
