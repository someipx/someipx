#!/usr/bin/env python3
"""Reconstruct local method lifetimes and distinct failures from retained default-level files alone."""
from log_record import parse_kv, parse_record
import json
import pathlib
import signal
import subprocess
import tempfile

from ipc import recv, send
from lifecycle_health import connect
from network_smoke import ROOT, request

KEY = dict(domain="file-test", service_id=4660, instance_id=1, major=1)
SECRET = "NEVER_LOG_BUSINESS_BYTES"

def run(directory):
    path = str(directory / "ipc")
    logfile = directory / "someipxd.log"
    # Seed a nearly full, valid log with complete lines. The first new record must rotate it.
    line = b'{"previous_run":true}' + b' ' * (1023 - len(b'{"previous_run":true}')) + b'\n'
    with logfile.open('wb') as old:
        for _ in range(16):
            old.write(line * 1024)
    archive = directory / "someipxd.log.1"
    log_cfg = directory / "daemon-log.toml"
    log_cfg.write_text(f'schema_version = 1\n[logging]\nfile = "{logfile}"\n')
    def start():
        return subprocess.Popen([str(ROOT / "target/debug/someipxd"), "--socket", path,
                                 "--allow-unconfigured", "--config", str(log_cfg)])
    def stop(process):
        process.send_signal(signal.SIGINT)
        assert process.wait(timeout=8) == 0
    def terminal(app, seq):
        while True:
            msg = recv(app).get("Result", {})
            if msg.get("id") == seq:
                return msg["result"]
    def call(seq, method, timeout=1500):
        send(c, dict(id=seq, session=cs, command={"Call":dict(service=KEY, method=method,
            fire_and_forget=False, timeout_ms=timeout, payload=list(SECRET.encode()))}))
    def invoked():
        while True:
            ev = recv(p).get("Event", {}).get("Invocation")
            if ev:
                return ev
    daemon = start()
    clients = []
    try:
        p=connect(path, daemon); clients.append(p)
        ps=request(p,None,1,{"Attach":{"name":"provider","config":""}})["Attached"]["session"]
        h=request(p,ps,2,{"RegisterMethod":{"service":KEY,"method":7}})["Handle"]["handle"]
        request(p,ps,3,{"Provide":{"service":KEY}})
        c=connect(path,daemon); clients.append(c)
        cs=request(c,None,1,{"Attach":{"name":"consumer","config":""}})["Attached"]["session"]
        request(c,cs,2,{"Use":{"service":KEY}})
        send(c,dict(id=3,session=cs,command={"RegisterMethod":{"service":KEY,"method":7}}))
        assert terminal(c,3)["Err"]["code"]=="Conflict"
        call(4,99)
        assert terminal(c,4)["Err"]["code"]=="Unavailable"
        call(5,7,250); timeout_inv=invoked()
        assert terminal(c,5)["Err"]["code"]=="Timeout"
        call(6,7); fallback_inv=invoked()
        request(p,ps,4,{"Reply":dict(token=fallback_inv["token"],sdk_failure=2,
                    message_type=129,return_code=4,payload=[])})
        assert terminal(c,6)["Ok"]["Response"]["return_code"]==4
        request(p,ps,5,{"RegisterMethod":{"service":KEY,"method":1}})  # Service stays available.
        request(p,ps,6,{"Release":{"handle":h}})
        call(7,7)
        assert terminal(c,7)["Err"]["code"]=="Unavailable"
        h2=request(p,ps,7,{"RegisterMethod":{"service":KEY,"method":7}})["Handle"]["handle"]
        idle=connect(path,daemon); clients.append(idle)
        idle_session=request(idle,None,1,{"Attach":{"name":"not-providing","config":""}})["Attached"]["session"]
        idle_handle=request(idle,idle_session,2,{"RegisterMethod":{"service":KEY,"method":42}})["Handle"]["handle"]
        call(8,42)
        assert terminal(c,8)["Err"]["code"]=="Unavailable"
        call(9,7); cancelled_inv=invoked()
        send(c,dict(id=10,session=cs,command={"Cancel":dict(operation=9,deadline_elapsed=True)}))
        assert terminal(c,9)["Err"]["code"]=="Timeout"
        call(11,7); lost_inv=invoked()
        p.close()
        assert terminal(c,11)["Err"]["code"]=="Disconnected"
    finally:
        for app in clients: app.close()
        stop(daemon)
    # Fatal startup errors must reach the selected file, not just process stderr.
    import socket
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as busy:
        occupied=str(directory/'busy')
        busy.bind(occupied)
        failed=subprocess.run([str(ROOT/'target/debug/someipxd'),'--socket',occupied,'--config',str(log_cfg)],capture_output=True,timeout=5)
        assert failed.returncode!=0
    # Restart with the same filenames; nothing here queries status or enables a trace.
    daemon=start()
    try:
        # A socket can accept a connect into its backlog before the daemon has
        # installed its SIGINT handler. Wait for real IPC service on this boot.
        with connect(path,daemon) as probe:
            attached = request(probe, None, 1, {"Attach":{"name":"restart-probe","config":""}})
            assert attached["Attached"]["session"]["boot"] != ps["boot"]
    finally:
        stop(daemon)
    assert archive.stat().st_size==16*1024*1024
    with archive.open() as old:
        assert json.loads(old.readline())["previous_run"]
    text=logfile.read_text()
    assert SECRET not in text
    records=list(map(parse_record,text.splitlines()))
    def lines(target):
        return [r["text"] for r in records if r["target"]==target]
    assert any("stage=ipc_listen" in r and "AddrInUse" in r for r in lines("runtime.lifecycle"))
    regs=lines("runtime.registration")
    def has(seq,*words):
        return any(all(w in r for w in words) for r in seq)
    boot=ps["boot"]
    assert has(lines("runtime.session"),f'boot={boot}',f'session={ps["id"]} ', 'name=provider')
    for handle,action in [(h,"registered"),(h,"released"),(h2,"registered"),(h2,"session_ended")]:
        assert has(regs,f"boot={boot} ",f'app={ps["id"]} ',f"handle={handle} ",f"change={action} ","kind=method method=0x0007 "),regs
    assert not has(regs,"kind=method method=0x0063 ")
    assert has(lines("runtime.operation"),"kind=register_method","member=0x0007 ","reason=method_already_owned")
    faults={int(f["operation"]):f for f in map(parse_kv,lines("runtime.failure"))
            if f.get("kind")=="call_failures" and f.get("boot")==str(boot)}
    for seq in [4,7]:
        assert faults[seq].get("reason")=="no_handler" and "registered_session" not in faults[seq] and "handler_session" not in faults[seq], faults[seq]
    assert (faults[8].get("registered_session"),faults[8].get("registered_handle"),faults[8].get("registered_providing"))==(str(idle_session["id"]),str(idle_handle),"false"), faults[8]
    for seq,inv,handle,stage in [(5,timeout_inv,h,"handler_ipc_write_complete"),
                                (6,fallback_inv,h,"handler_reply"),(11,lost_inv,h2,"handler_ipc_write_complete")]:
        f=faults[seq]
        assert (f.get("trace_id"),f.get("handler_session"),f.get("handler_handle"),f.get("last_confirmed"))==(str(inv["token"]),str(ps["id"]),str(handle),stage),f
    assert faults[6].get("sdk_failure")=="callback_capacity"
    assert faults[9].get("reason")=="caller_deadline" and faults[9].get("trace_id")==str(cancelled_inv["token"])
    assert faults[11].get("reason")=="handler_disconnected"
    assert len({r["text"].rsplit("boot=",1)[1] for r in records if "async runtime ready:" in r["text"]})==2
    print("PASS files alone: real rotation/restart, registration conflict, never registered vs released, callback capacity, timeout after IPC write, provider disconnect and payload privacy")

if __name__=="__main__":
    with tempfile.TemporaryDirectory(prefix="sx-file-diag-") as tmp:
        run(pathlib.Path(tmp))
