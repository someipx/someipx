#!/bin/sh
# Standalone typed C Application test; deliberately not a full suite/benchmark.
set -eu
cd "$(dirname "$0")/.."
if [ "${SX_SKIP_BUILD:-0}" != 1 ]; then
  "${CARGO:-cargo}" build -p someipx-sdk-c -p someipx-daemon
fi
export PYTHONPATH="$PWD/tests/integration${PYTHONPATH:+:$PYTHONPATH}"
python3 scripts/check-c-exports.py
work=$(mktemp -d /tmp/sx-c-app-XXXXXX)
daemon=""
trap 'if [ -n "$daemon" ]; then kill "$daemon" 2>/dev/null || true; wait "$daemon" 2>/dev/null || true; fi; rm -rf "$work"' EXIT INT TERM
${CC:-cc} -std=c11 -Wall -Wextra -Werror -pthread -Icrates/sdk-c/include examples/c_application_probe.c -Ltarget/debug -lsomeipx_sdk_c -Wl,-rpath,"$PWD/target/debug" -o "$work/probe"
${CC:-cc} -std=c11 -Wall -Wextra -Werror -pthread -Icrates/sdk-c/include examples/c_discovery_probe.c -Ltarget/debug -lsomeipx_sdk_c -Wl,-rpath,"$PWD/target/debug" -o "$work/discovery-probe"
${CC:-cc} -std=c11 -Wall -Wextra -Werror -pthread -Icrates/sdk-c/include examples/c_api_contract_probe.c -Ltarget/debug -lsomeipx_sdk_c -Wl,-rpath,"$PWD/target/debug" -o "$work/contract-probe"
${CC:-cc} -std=c11 -Wall -Wextra -Werror -pthread -Icrates/sdk-c/include -Iexamples examples/c_typed_codec_probe.c examples/idl/generated/vehicle.c -Ltarget/debug -lsomeipx_sdk_c -Wl,-rpath,"$PWD/target/debug" -o "$work/typed-codec-probe"
${CC:-cc} -std=c11 -Wall -Wextra -Werror -pthread -Icrates/sdk-c/include -Iexamples examples/c_embed_hooks_probe.c -Ltarget/debug -lsomeipx_sdk_c -Wl,-rpath,"$PWD/target/debug" -o "$work/embed-hooks-probe"
${CXX:-c++} -std=c++17 -fno-exceptions -Wall -Wextra -Werror -Wpedantic -pthread -Icrates/sdk-c/include examples/cpp_application_probe.cpp -Ltarget/debug -lsomeipx_sdk_c -Wl,-rpath,"$PWD/target/debug" -o "$work/cpp-probe"
${CXX:-c++} -std=c++17 -fno-exceptions -fno-rtti -Wall -Wextra -Werror -Wpedantic -pthread -Icrates/sdk-c/include -Iexamples examples/cpp_typed_codec_probe.cpp -Ltarget/debug -lsomeipx_sdk_c -Wl,-rpath,"$PWD/target/debug" -o "$work/cpp-typed-codec-probe"
python3 - "$work/config.toml" "$work/discovery.toml" "$work/contract.toml" "$work/probe-config.toml" "$work/min-workers.toml" <<'PY'
import pathlib,platform,socket,sys
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
    sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
text=pathlib.Path('examples/sdk-example.toml').read_text().replace('30401',str(port))
if platform.system()!='Darwin':text=text.replace('interface = "lo0"','interface = "lo"')
pathlib.Path(sys.argv[1]).write_text(text)
pathlib.Path(sys.argv[3]).write_text(text.replace('[[services]]', '[[services]]\nminor = 42')+'\n[sdk]\ncontrol_timeout_ms=200\n')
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
# Add an unused method held by a separate IPC session so c_application_probe's
# service is collaborative and exercises centralized daemon callback correlation.
pathlib.Path(sys.argv[4]).write_text(text.replace(
    '[[services.events]]',
    '[[services.methods]]\nid = 99\ntransport = "udp"\n\n[[services.events]]',
    1,
))
import re
discovery=re.sub(r'\[\[services.methods\]\]\nid = [234]\ntransport = "udp"\n(?:fire_and_forget = true\n)?', '', text)
discovery=discovery.split('[[services.fields]]')[0]
discovery=re.sub(r'\[\[services.events\]\]\nid = 32770\ntransport = "udp"\ngroups = \[1\]\n', '', discovery)
service=discovery.split('[[services]]',1)[1]
pathlib.Path(sys.argv[2]).write_text(discovery+'\n[[services]]'+service.replace('service_id = 4660','service_id = 4661'))
PY
cat >"$work/daemon-log.toml" <<EOF
schema_version = 1
[logging]
file = "$work/someipxd.log"
EOF
target/debug/someipxd --socket "$work/socket" --config "$work/daemon-log.toml" >"$work/console.log" 2>&1 &
daemon=$!
i=0
while [ ! -S "$work/socket" ]; do
  i=$((i+1)); [ "$i" -lt 100 ] || { cat "$work/someipxd.log" "$work/console.log"; exit 1; }
  sleep 0.05
done
if ! python3 - "$work/discovery-probe" "$work/probe" "$work/socket" "$work/config.toml" "$work/discovery.toml" "$work/contract-probe" "$work/contract.toml" "$work/typed-codec-probe" "$work/probe-config.toml" "$work/embed-hooks-probe" "$work/min-workers.toml" "$work/cpp-probe" "$work/cpp-typed-codec-probe" <<'PY'
import ctypes,json,os,pathlib,socket,subprocess,sys,threading
from ipc import send as ipc_send, recv as ipc_recv
from log_record import parse_record
from concurrent.futures import ThreadPoolExecutor
directory=pathlib.Path(sys.argv[3]).parent
def parse_stderr(text):
    records = []
    for line in text.splitlines():
        try:
            records.append(parse_record(line))
        except ValueError:
            pass
    return records

# Call the C ABI from a foreign thread with explicit rotating file logging via sx_set_log_file.
ext = 'dylib' if sys.platform == 'darwin' else 'so'
lib = ctypes.CDLL(f'./target/debug/libsomeipx_sdk_c.{ext}')
set_file = lib.sx_set_log_file
set_file.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_uint64, ctypes.c_uint8]
connect = lib.sx_app_connect
connect.argtypes = [ctypes.c_char_p, ctypes.c_size_t] * 3 + [ctypes.POINTER(ctypes.c_void_p)]
foreign_log = directory / 'foreign.log'
assert set_file(str(foreign_log).encode(), len(str(foreign_log)), 65536, 2) == 0
def fail_connect():
    out = ctypes.c_void_p()
    assert connect(b'/missing', 8, b'probe', 5, b'[', 1, ctypes.byref(out)) != 0
    return threading.get_native_id()
with ThreadPoolExecutor(max_workers=1) as pool:
    caller_tid = pool.submit(fail_connect).result()
foreign = list(map(parse_record, foreign_log.read_text().splitlines()))
assert any(r['target'] == 'sdk.c' and 'operation=sx_app_connect ' in r['text'] for r in foreign)
assert all((r['pid'], r['tid']) == (os.getpid(), caller_tid) for r in foreign), foreign

disc = subprocess.run([sys.argv[1],sys.argv[3],sys.argv[5]],check=True,timeout=20,capture_output=True,text=True)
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
    sess = req(None, 1, {'Attach': {'name': 'c-probe-collab', 'config': pathlib.Path(cfg_path).read_text()}})['Attached']['session']
    key = dict(domain='local', service_id=4660, instance_id=1, major=1)
    req(sess, 2, {'RegisterMethod': {'service': key, 'method': 99}})
    req(sess, 3, {'Provide': {'service': key}})
    return s
collab = hold_collab(sys.argv[3], sys.argv[9])
try:
    probe = subprocess.run([sys.argv[2],sys.argv[3],sys.argv[9]],check=True,timeout=20,capture_output=True,text=True)
finally:
    collab.close()
print(probe.stdout,end='')
(directory / 'probe.stderr.log').write_text(probe.stderr)
trace, = [line.split('=',1)[1] for line in probe.stdout.splitlines() if line.startswith('blocked_callback_trace=')]
app = parse_stderr(probe.stderr)
worker_tid, = {r['tid'] for r in app if r['target']=='sdk.c' and 'operation=sx_app_is_connected ' in r['text']}
observed = []
for r in app:
    if r['target'] != 'sdk.callback': continue
    fields = dict(word.split('=',1) for word in r['text'].split())
    if fields.get('observed') == 'Running':
        assert r['tid'] != int(fields['callback_tid']), r
        if fields['trace_id'] == trace:
            observed.append(int(fields['callback_tid']))
    else:
        assert 'callback_tid' not in fields, r
assert observed and set(observed) == {worker_tid}, (trace,observed,worker_tid)
contract = subprocess.run([sys.argv[6],sys.argv[3],sys.argv[7]],check=True,timeout=20,capture_output=True,text=True)
subprocess.run([sys.argv[8],sys.argv[3],sys.argv[4],'both'],check=True,timeout=20)
subprocess.run([sys.argv[10],'threads',sys.argv[3],sys.argv[11]],check=True,timeout=20)
subprocess.run([sys.argv[10],'log',sys.argv[3],sys.argv[11]],check=True,timeout=20)
cpp = subprocess.run([sys.argv[12],sys.argv[3],sys.argv[4]],check=True,timeout=20,capture_output=True,text=True)
print(cpp.stdout,end='')
cpp_typed = subprocess.run([sys.argv[13],sys.argv[3],sys.argv[4],'both'],check=True,timeout=20,capture_output=True,text=True)
print(cpp_typed.stdout,end='')
c_prov = subprocess.Popen([sys.argv[8],sys.argv[3],sys.argv[4],'provider'],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
try:
    assert c_prov.stdout.readline().strip() == 'READY'
    subprocess.run([sys.argv[13],sys.argv[3],sys.argv[4],'consumer'],check=True,timeout=20)
    assert c_prov.wait(timeout=20) == 0, c_prov.stderr.read()
finally:
    if c_prov.poll() is None:
        c_prov.kill()
        c_prov.wait()
records = app + parse_stderr(contract.stderr) + parse_stderr(disc.stderr)
def logs(target):
    return [r['text'] for r in records if r['target']==target]
assert any('operation=sx_app_call_with' in t and 'status=' in t for t in logs('sdk.c')),logs('sdk.c')
assert any('stage=local_admission' in t and 'method=0xffff' in t and 'reason=reserved_method' in t
           for t in logs('sdk.call')),logs('sdk.call')
assert any('rc=0x55' in t and 'fallback=none' in t for t in logs('sdk.reply')),logs('sdk.reply')
assert any('fallback=unanswered' in t for t in logs('sdk.reply')),logs('sdk.reply')
assert any('stage=result' in t and 'error=Timeout' in t for t in logs('sdk.call')),logs('sdk.call')
assert all(any('observed='+stage in t and 'trace_id=' in t for t in logs('sdk.callback'))
           for stage in ['Queued','Running','Deferred']),logs('sdk.callback')
assert any(r['target']=='sdk.loss' and 'reason=event_callback_capacity' in r['text']
           for r in app), [r for r in app if r['target']=='sdk.loss']
print('PASS C application logs: ABI rejection, sx_set_log_file, external handler, error reply, timeout and callback state, overloaded subscriber')
PY
then
  for log in "$work"/probe.stderr.log "$work/someipxd.log" "$work/console.log"; do
    if [ -f "$log" ]; then echo "Last records from $log:" >&2; tail -n 50 "$log" >&2; fi
  done
  exit 1
fi
# The C probe leaves one network request unanswered; the local SDK fallback
# and an explicit business response must remain distinguishable on device.
kill -INT "$daemon"; wait "$daemon"; daemon=""
python3 - "$work/someipxd.log" "$work/probe.stderr.log" <<'PYLOG'
import json,re,sys
from log_record import parse_kv, parse_record
with open(sys.argv[1]) as f:
    records=list(map(parse_record,f))
    entries=[parse_kv(r["text"]) for r in records if r["target"]=="runtime.failure" and not r.get("truncated")]
assert any(d.get("rc")=="0x01" and d.get("sdk_failure")=="unanswered" for d in entries), entries
assert any(d.get("rc")=="0x55" and "sdk_failure" not in d for d in entries), entries
observations=[parse_kv(r["text"]) for r in records if r["target"]=="runtime.callback"]
waits={(d["trace_id"],d["handler_session"]) for d in entries if d.get("error")=="Timeout" and "trace_id" in d and "handler_session" in d}
assert {"Running","Queued","Deferred"} <= {o["observation"] for o in observations if (o["trace_id"],o["handler_session"]) in waits}, observations
# Join on identifiers, not on neighboring timestamps or identical Method IDs.
with open(sys.argv[2]) as f:
    app=list(map(parse_record,f))
def ids(text):
    return dict(re.findall(r'(\w+)=(\w+)',text))
provider={(v['boot'],v['session'],v['trace_id'],v['observed']) for r in app
          if r['target']=='sdk.callback' and 'observed=' in r['text'] and (v:=ids(r['text']))}
caller={(v['boot'],v['session'],v['operation']) for r in app
        if r['target']=='sdk.call' and 'error=Timeout' in r['text'] and (v:=ids(r['text']))}
timeouts=[d for d in entries if d.get('error')=='Timeout' and 'trace_id' in d]
joined={o['observation'] for o in observations for d in timeouts
        if o['trace_id']==d['trace_id']
        and (d['boot'],d['app'],d['operation']) in caller
        and (o['boot'],o['handler_session'],o['trace_id'],o['observation']) in provider}
assert {'Queued','Running','Deferred'} <= joined, joined
print('PASS: application and daemon files join caller and provider sessions for three timed-out calls')
PYLOG
