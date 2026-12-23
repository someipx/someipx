#!/bin/sh
# Standalone typed C Application test; deliberately not a full suite/benchmark.
set -eu
cd "$(dirname "$0")/.."
if [ "${SX_SKIP_BUILD:-0}" != 1 ]; then
  "${CARGO:-cargo}" build -p someipx-sdk-c -p someipx-runtime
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
export XDG_CONFIG_HOME="$work/config"
mkdir -p "$XDG_CONFIG_HOME/someipx"
printf '[logging]\ndirectory = "%s"\n' "$work" >"$XDG_CONFIG_HOME/someipx/logging.toml"
target/debug/someipxd --socket "$work/socket" >"$work/console.log" 2>&1 &
daemon=$!
i=0
while [ ! -S "$work/socket" ]; do
  i=$((i+1)); [ "$i" -lt 100 ] || { cat "$work/someipxd.log"; exit 1; }
  sleep 0.05
done
if ! python3 - "$work/discovery-probe" "$work/probe" "$work/socket" "$work/config.toml" "$work/discovery.toml" "$work/contract-probe" "$work/contract.toml" "$work/typed-codec-probe" "$work/probe-config.toml" "$work/embed-hooks-probe" "$work/min-workers.toml" <<'PY'
import ctypes,json,os,pathlib,socket,subprocess,sys,threading
from ipc import send as ipc_send, recv as ipc_recv
from log_record import parse_record
from concurrent.futures import ThreadPoolExecutor
directory=pathlib.Path(sys.argv[3]).parent
bad=directory/'invalid-config'/'someipx'/'logging.toml'
bad.parent.mkdir(parents=True)
bad.write_text('[logging]\nkeep_files=0\n')
failed=subprocess.run([sys.argv[1],sys.argv[3],sys.argv[5]],capture_output=True,text=True,timeout=20,
                      env=dict(os.environ,XDG_CONFIG_HOME=str(bad.parents[1])))
assert failed.returncode!=0 and str(bad) in failed.stderr and 'keep_files' in failed.stderr,failed
# Call the C ABI from a foreign thread, before any daemon session exists.
ext = 'dylib' if sys.platform == 'darwin' else 'so'
connect = ctypes.CDLL(f'./target/debug/libsomeipx_sdk_c.{ext}').sx_app_connect
connect.argtypes = [ctypes.c_char_p, ctypes.c_size_t] * 3 + [ctypes.POINTER(ctypes.c_void_p)]
def fail_connect():
    out = ctypes.c_void_p()
    assert connect(b'/missing', 8, b'probe', 5, b'[', 1, ctypes.byref(out)) != 0
    return threading.get_native_id()
with ThreadPoolExecutor(max_workers=1) as pool:
    caller_tid = pool.submit(fail_connect).result()
foreign_log, = directory.glob('app-*.log')
foreign = list(map(parse_record, foreign_log.read_text().splitlines()))
assert any(r['target'] == 'sdk.c' and 'operation=sx_app_connect ' in r['text'] for r in foreign)
assert all((r['pid'], r['tid']) == (os.getpid(), caller_tid) for r in foreign), foreign
subprocess.run([sys.argv[1],sys.argv[3],sys.argv[5]],check=True,timeout=20)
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
    probe = subprocess.run([sys.argv[2],sys.argv[3],sys.argv[9]],check=True,timeout=20,stdout=subprocess.PIPE,text=True)
finally:
    collab.close()
print(probe.stdout,end='')
trace, = [line.split('=',1)[1] for line in probe.stdout.splitlines() if line.startswith('blocked_callback_trace=')]
app = list(map(parse_record,(directory/'app-probe.log').read_text().splitlines()))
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
subprocess.run([sys.argv[6],sys.argv[3],sys.argv[7]],check=True,timeout=20)
subprocess.run([sys.argv[8],sys.argv[3],sys.argv[4],'both'],check=True,timeout=20)
subprocess.run([sys.argv[10],'threads',sys.argv[3],sys.argv[11]],check=True,timeout=20)
ext_log_dir = directory/'ext-log-only'
ext_xdg = ext_log_dir/'xdg'
(ext_xdg/'someipx').mkdir(parents=True)
(ext_xdg/'someipx'/'logging.toml').write_text(f'[logging]\ndirectory = "{ext_log_dir}"\n')
subprocess.run([sys.argv[10],'log',sys.argv[3],sys.argv[11]],check=True,timeout=20,
               env=dict(os.environ,XDG_CONFIG_HOME=str(ext_xdg)))
assert not list(ext_log_dir.glob('app-*.log')), list(ext_log_dir.glob('app-*.log'))
records=[parse_record(line) for name in ['probe','contract-probe','discovery-probe']
         for line in (directory/f'app-{name}.log').read_text().splitlines()]
def logs(target):
    return [r['text'] for r in records if r['target']==target]
assert any('operation=sx_app_call_with' in t and 'status=' in t for t in logs('sdk.c')),logs('sdk.c')
assert any('stage=local_admission' in t and 'method=65535' in t and 'reason=reserved_method' in t
           for t in logs('sdk.call')),logs('sdk.call')
assert any('return_code=85' in t and 'fallback=None' in t for t in logs('sdk.reply')),logs('sdk.reply')
assert any('fallback=Some(Unanswered)' in t for t in logs('sdk.reply')),logs('sdk.reply')
assert any('stage=result' in t and 'error=Timeout' in t for t in logs('sdk.call')),logs('sdk.call')
assert all(any('observed='+stage in t and 'trace_id=' in t for t in logs('sdk.callback'))
           for stage in ['Queued','Running','Deferred']),logs('sdk.callback')
assert any(r['target']=='sdk.loss' and 'reason=event_callback_capacity' in r['text']
           for r in map(parse_record,(directory/'app-probe~2.log').read_text().splitlines()))
print('PASS C application files: ABI rejection, error reply, timeout and callback state, overloaded subscriber')
PY
then
  for log in "$work"/app-*.log "$work/someipxd.log"; do
    if [ -f "$log" ]; then echo "Last records from $log:" >&2; tail -n 50 "$log" >&2; fi
  done
  exit 1
fi
# The C probe leaves one network request unanswered; the local SDK fallback
# and an explicit business response must remain distinguishable on device.
kill -INT "$daemon"; wait "$daemon"; daemon=""
python3 - "$work/someipxd.log" "$work/app-probe.log" <<'PYLOG'
import json,re,sys
from log_record import parse_record
with open(sys.argv[1]) as f:
    records=list(map(parse_record,f))
    entries=[json.loads(r["text"])["details"] for r in records if r["target"]=="runtime.failure" and not r.get("truncated")]
assert any(d.get("return_code")==1 and (d.get("call") or {}).get("sdk_failure")=="unanswered" for d in entries)
assert any(d.get("return_code")==0x55 and "sdk_failure" not in d["call"] for d in entries)
observations=[dict(field.split("=",1) for field in r["text"].split()) for r in records if r["target"]=="runtime.callback"]
waits={(str(d["call"]["trace_id"]),str(d["call"]["handler_session"])) for d in entries if d.get("error")=="Timeout" and d.get("call")}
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
timeouts=[v for r in records if r['target']=='runtime.failure' and not r.get('truncated')
          and (v:=json.loads(r['text']))['details'].get('error')=='Timeout']
joined={o['observation'] for o in observations for v in timeouts
        if (d:=v['details']).get('call') and o['trace_id']==str(d['call']['trace_id'])
        and (str(v['boot']),str(d['app']),str(d['operation'])) in caller
        and (o['boot'],o['handler_session'],o['trace_id'],o['observation']) in provider}
assert {'Queued','Running','Deferred'} <= joined, joined
print('PASS: application and daemon files join caller and provider sessions for three timed-out calls')
PYLOG
