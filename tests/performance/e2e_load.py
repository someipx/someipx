"""Compare release daemon + SDK pairs on identical protected method calls."""
import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'integration'))
from e2e import config
from network_smoke import port


def sample(processes):
    rows = subprocess.check_output(['ps', '-o', 'pid=,rss=,time=', '-p',
                                    ','.join(str(p.pid) for p in processes)], text=True)
    samples = {}
    for line in rows.splitlines():
        pid, rss, clock = line.split()
        seconds = 0.
        for field in clock.split(':'):
            seconds = 60 * seconds + float(field)
        samples[int(pid)] = (seconds, int(rss))
    return [samples[p.pid] for p in processes]


def run(binaries, local, size, count, channels, profile):
    with tempfile.TemporaryDirectory(prefix='sx-load-',dir='/tmp') as temp, ExitStack() as stack:
        temp = Path(temp)
        udp, tcp = port(socket.SOCK_DGRAM), port(socket.SOCK_STREAM)
        def conf(source=None):
            text=config(udp, source).replace(f'udp_port={udp}',f'udp_port={udp}\ntcp_port={tcp}').replace(
                "id=1\ntransport='udp'", "id=1\ntransport='tcp'")
            if profile=="p44m":
                text=text.replace("profile='p07m'","profile='p44m'").replace("min_data_length=192","min_data_length=128").replace("max_data_length=524288","max_data_length=524280")
            return text
        def start(args):
            proc = subprocess.Popen(args, stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True)
            def stop():
                if proc.poll() is None:
                    proc.terminate()
                proc.wait(timeout=10)
            stack.callback(stop)
            return proc
        provider_cfg = temp/'service.toml'
        provider_cfg.write_text(conf())
        clients_cfg = []
        for i in range(channels):
            path=temp/f'client{i}.toml'
            path.write_text(conf(i+1))
            clients_cfg.append(path)
        daemons=[]
        for i in range(1 if local else 2):
            path=temp/f'{i}.sock'
            daemons.append(start([binaries/'someipxd','--socket',path]))
            deadline=time.monotonic()+5
            while not path.exists():
                assert daemons[-1].poll() is None and time.monotonic()<deadline
                time.sleep(.01)
        server=start([binaries/'e2e_peer','provider',temp/'0.sock',provider_cfg])
        assert server.stdout.readline().strip()=='READY'
        clients=[start([binaries/'e2e_peer',f'load-{i}',temp/f'{len(daemons)-1}.sock',
                        path,str(size),str(count)]) for i,path in enumerate(clients_cfg)]
        for client in clients: assert client.stdout.readline().strip()=='READY'
        processes=daemons+[server]+clients
        before=sample(processes)
        t=time.monotonic()
        for client in clients: client.stdin.write('x');client.stdin.flush()
        times=[]
        for client in clients: times.extend(json.loads(client.stdout.readline()))
        elapsed=time.monotonic()-t
        after=sample(processes)
        for client in clients: client.stdin.write('x');client.stdin.flush();assert client.wait(10)==0
        times.sort()
        assert len(times)==channels*count
        cpu=[(b[0]-a[0])*1e6/len(times) for a,b in zip(before,after)]
        return dict(route='local' if local else 'tcp',bytes=size,clients=channels,completed=len(times),
                    rps=len(times)/elapsed,p99_us=times[(len(times)*99-1)//100],p50_us=times[len(times)//2],
                    daemon_cpu_us=sum(cpu[:len(daemons)]),app_cpu_us=sum(cpu[len(daemons):]),
                    daemon_rss_end_kib=[x[1] for x in after[:len(daemons)]])


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--build',type=Path,nargs='+',required=True,help='directory containing someipxd and e2e_peer')
    p.add_argument('--rounds',type=int,default=3)
    p.add_argument('--clients',type=int,default=4)
    p.add_argument('--profile',choices=['p07m','p44m'],default='p07m')
    args=p.parse_args()
    for r in range(args.rounds):
        for build in args.build[::1 if r%2==0 else -1]:
            for local in (False,True):
                for size,count in ((64,3000),(32768,700)):
                    print(json.dumps(dict(build=build.name,round=r+1,profile=args.profile,**run(build.resolve(),local,size,count,args.clients,args.profile))),flush=True)
