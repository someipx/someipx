"""Shared process ownership and sampling for SSH-controlled network tests."""
from contextlib import ExitStack
import json
from pathlib import Path
import subprocess
import threading
import time

from two_host import Host, wait_socket


class Node:
    def __init__(self, host, label, packages):
        self.host, self.label, self.packages = host, label, packages
        self.work = Path(host.run(['mktemp', '-d', '/tmp/sx-network-XXXXXX'],
                                 capture_output=True, text=True).stdout.strip())
        self.processes = {}

    def binary(self, name):
        directory = ('bin' if name in ('someipxd', 'someipxctl') else
                     'rust/target/release/examples') if self.packages else 'target/release'
        if not self.packages and name not in ('someipxd', 'someipxctl'):
            directory += '/examples'
        return str(Path(self.host.root) / directory / name)

    def write(self, name, value):
        self.host.write(self.work / name, value)

    def read(self, name):
        return self.host.run(['cat', str(self.work / name)], capture_output=True, text=True).stdout

    def exists(self, name):
        p = subprocess.run(self.host.command(['test', '-f', str(self.work / name)]),
                           timeout=30, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return p.returncode == 0

    def wait_file(self, name, process, timeout=20):
        deadline = time.monotonic() + timeout
        while not self.exists(name):
            if process.poll() is not None:
                raise RuntimeError(f'{self.label}: process exited before {name}')
            if time.monotonic() >= deadline:
                raise TimeoutError(f'{self.label}: {name}')
            time.sleep(.1)

    def snapshot(self):
        value = json.loads(self.host.run([self.binary('someipxctl'), '--socket',
            str(self.work/'sdk'), 'status'], capture_output=True).stdout)['Ok']['Snapshot']['value']
        processes = self.process_samples()
        return dict(processes=processes, metrics=value['metrics'],
                    tp_metrics=value['connections']['metrics'],
                    **{k:value[k] for k in ('resources', 'pending_calls', 'applications')})

    def process_samples(self):
        # Keep the original Mac-to-VM runner usable as well as dual Linux SSH.
        code = '''import json,os,pathlib,subprocess,sys
out={}
for name in sys.argv[2:]:
 p=pathlib.Path(sys.argv[1])/(name+'.pid')
 try:
  pid=p.read_text().strip()
  if sys.platform.startswith('linux'):
   root=pathlib.Path('/proc')/pid
   status=dict(line.split(':',1) for line in (root/'status').read_text().splitlines())
   if status['State'].split()[0]=='Z': continue
   stat=(root/'stat').read_text(); fields=stat[stat.rindex(')')+2:].split()
   rss=int(status['VmRSS'].split()[0]); fd=len(list((root/'fd').iterdir()))
   cpu=(int(fields[11])+int(fields[12]))/os.sysconf('SC_CLK_TCK')
  elif sys.platform=='darwin':
   result=subprocess.run(['ps','-o','rss=','-o','time=','-p',pid],capture_output=True,text=True)
   if not result.stdout.strip(): continue
   rss,clock=result.stdout.split(); rss=int(rss)
   days,clock=clock.split('-',1) if '-' in clock else ('0',clock)
   cpu=0.0
   for part in clock.split(':'): cpu=cpu*60+float(part)
   cpu+=int(days)*86400
   files=subprocess.run(['/usr/sbin/lsof','-nP','-Ff','-p',pid],capture_output=True,text=True)
   if files.returncode:
    os.kill(int(pid),0)
    raise RuntimeError(files.stderr or 'cannot count process descriptors')
   fd=len({line[1:] for line in files.stdout.splitlines() if line.startswith('f') and line[1:].isdigit()})
  else: raise RuntimeError('process sampling requires Linux or macOS')
  out[name]=dict(pid=int(pid),rss_kib=rss,fd=fd,cpu_seconds=cpu)
 except (FileNotFoundError,ProcessLookupError): pass
print(json.dumps(out))
'''
        names = [name for name, (p, _) in self.processes.items() if p.poll() is None]
        return json.loads(self.host.run(['python3', '-c', code, str(self.work), *names],
                                        capture_output=True).stdout)

    def idle(self):
        deadline = time.monotonic()+10
        while True:
            value = self.snapshot()
            if all(value[k] == 0 for k in ('resources', 'pending_calls', 'applications')):
                return value
            if time.monotonic() >= deadline:
                raise RuntimeError(f'{self.label}: resources not released: {value}')
            time.sleep(.2)


class Run:
    def __init__(self, output):
        self.output = Path(output)
        self.output.mkdir(parents=True, exist_ok=False)
        self.stack = ExitStack()
        self.nodes = []
        self.streams = {}
        self.log_lock = threading.Lock()
        self.started = time.monotonic()
        self.log = self.stack.enter_context((self.output/'observations.jsonl').open('w', buffering=1))

    def __enter__(self):
        return self

    def record(self, event, **values):
        with self.log_lock:
            self.log.write(json.dumps(dict(time_unix=time.time(), elapsed_s=time.monotonic()-self.started,
                                          event=event, **values))+'\n')
            self.log.flush()

    def node(self, host, label, packages):
        node = Node(host, label, packages)
        self.nodes.append(node)
        self.record('deployment', host=label, root=host.root, work=str(node.work), ip=host.ip,
                    interface=host.interface)
        # Registered before processes, so it runs after all of them are reaped.
        def collect():
            code = ('import pathlib,sys,tarfile; p=pathlib.Path(sys.argv[1]); '
                    't=tarfile.open(fileobj=sys.stdout.buffer,mode="w|"); '
                    '[t.add(f,arcname=f.name) for f in p.iterdir() if f.is_file() or f.name=="logs"]; t.close()')
            try:
                with (self.output/(label+'-files.tar')).open('wb') as dest:
                    host.run(['python3', '-c', code, str(node.work)], stdout=dest, timeout=300)
            finally:
                host.run(['rm', '-r', str(node.work)])
        self.stack.callback(collect)
        node.write('logging/someipx/logging.toml',
                   f'[logging]\ndirectory="{node.work}/logs"\nmax_file_bytes=1048576\nkeep_files=2\n')
        return node

    def spawn(self, node, args, name, *, stdin=None):
        # Reusing a name only after reaping its previous process bounds PID bookkeeping.
        if name in node.processes and node.processes[name][0].poll() is None:
            raise RuntimeError(f'{node.label}: process {name} still running')
        key = (node.label, name)
        if key not in self.streams:
            self.streams[key] = self.stack.enter_context((self.output/(node.label+'-'+name+'.log')).open('ab'))
        stream = self.streams[key]
        pid = node.work/(name+'.pid')
        process = node.host.start(['env', 'XDG_CONFIG_HOME='+str(node.work/'logging'),
                                  *map(str, args)], pid, stream, stdin=stdin)
        first = name not in node.processes
        node.processes[name] = (process, pid)
        if first:
            def finish():
                process, pid = node.processes[name]
                node.host.finish(process, pid)
            self.stack.callback(finish)
        return process

    def daemon(self, node, config, *, log_level='warn'):
        node.write('config.toml', config)
        (self.output/(node.label+'.toml')).write_text(config)
        p = self.spawn(node, [node.binary('someipxd'), '--socket', node.work/'sdk',
            '--workers', '2', '--log-console', '--log-level', log_level], 'daemon')
        wait_socket(node.host, node.work/'sdk', p)
        return p

    def __exit__(self, kind, value, traceback):
        self.record('failed' if kind else 'workload_complete', error=str(value) if kind else None)
        result = dict(status='failed' if kind else 'passed', error=str(value) if kind else None)
        try:
            return self.stack.__exit__(kind, value, traceback)
        except BaseException as error:
            result.update(status='failed', cleanup_error=str(error))
            raise
        finally:
            (self.output/'results.json').write_text(json.dumps(result,indent=2)+'\n')


def add_hosts(parser):
    parser.add_argument('--local-ssh')
    parser.add_argument('--ssh', required=True)
    parser.add_argument('--local-root', default=str(Path(__file__).resolve().parents[2]))
    parser.add_argument('--remote-root', required=True)
    parser.add_argument('--local-ip', default='192.168.64.1')
    parser.add_argument('--remote-ip', default='192.168.64.2')
    parser.add_argument('--local-interface', default='bridge100')
    parser.add_argument('--remote-interface', default='enp0s1')
    parser.add_argument('--packages', action='store_true')


def hosts(args):
    return (Host(args.local_root, args.local_ip, args.local_interface, args.local_ssh),
            Host(args.remote_root, args.remote_ip, args.remote_interface, args.ssh))
