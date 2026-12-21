"""Measure someipx public-SDK app/service scale; preserve post-exit diagnostics."""
import argparse
import json
import shlex
from pathlib import Path
import subprocess
import time

from run_vm import VM


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--ssh',required=True);p.add_argument('--remote-source',required=True)
    p.add_argument('--remote-root',required=True);p.add_argument('--output',type=Path,required=True)
    a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False)
    remote=a.remote_root+'/'+a.output.name;vm=VM(a.ssh,remote);vm.run('mkdir -p '+shlex.quote(remote))
    binaries=a.remote_source+'/target/release';ipc=remote+'/ipc.sock'
    daemon_log=open(a.output/'daemon.log','w');tool_log=open(a.output/'capacity.ndjson','w');watch_log=open(a.output/'resources.ndjson','w')
    daemon=vm.start(shlex.quote(binaries+'/someipxd')+' --log-console --socket '+shlex.quote(ipc),remote+'/daemon.pid',daemon_log)
    tool=None;watch=None
    try:
        deadline=time.monotonic()+15
        while not vm.exists(ipc):
            if time.monotonic()>deadline or daemon.poll() is not None:raise RuntimeError('capacity daemon not ready')
            time.sleep(.05)
        tool=vm.start(shlex.quote(binaries+'/performance-capacity')+' '+shlex.quote(ipc),remote+'/capacity.pid',tool_log)
        daemon_pid=vm.pid(remote+'/daemon.pid');tool_pid=vm.pid(remote+'/capacity.pid')
        watch=vm.start('python3 '+shlex.quote(a.remote_source+'/tests/performance/resource_watch.py')+f' {daemon_pid} {tool_pid} --stop '+shlex.quote(remote+'/watch.stop'),remote+'/watch.pid',watch_log)
        if tool.wait(timeout=120):raise RuntimeError('capacity tool failed; see capacity.ndjson')
        after=vm.run(shlex.quote(binaries+'/someipxctl')+' --socket '+shlex.quote(ipc)+' status',capture_output=True,text=True).stdout
        (a.output/'status_after_application_exit.json').write_text(after)
    finally:
        if tool and tool.poll() is None:
            vm.run('kill -TERM '+str(vm.pid(remote+'/capacity.pid')));tool.wait(timeout=10)
        vm.write(remote+'/watch.stop','stop')
        if watch:watch.wait(timeout=5)
        if daemon.poll() is None:
            vm.run('kill -TERM '+str(vm.pid(remote+'/daemon.pid')));daemon.wait(timeout=10)
        for log in [daemon_log,tool_log,watch_log]:log.close()
    rows=[json.loads(line) for line in (a.output/'capacity.ndjson').read_text().splitlines() if line.startswith('{')]
    samples=[json.loads(line) for line in (a.output/'resources.ndjson').read_text().splitlines()]
    for row in rows:
        # Application deliberately holds this state for 200ms after its sample.
        held=[s for s in samples if row['unix_seconds']<=s['unix_seconds']<=row['unix_seconds']+.15 and not s.get('missing')]
        row['held_rss_bytes']=max([s['rss_bytes'] for s in held],default=None)
    (a.output/'results.json').write_text(json.dumps(rows,indent=2)+'\n')
    print(json.dumps(rows,indent=2))


if __name__=='__main__':main()
