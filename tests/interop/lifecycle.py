#!/usr/bin/env python3
"""SIGKILL/restart and sustained bidirectional communication with resource sampling."""
import argparse
import json
import os
from pathlib import Path
import statistics
import shutil
import subprocess
import tempfile
import time

from run_vsomeip import ROOT, Host, configuration, peer_config, prepare_peer, wait_socket
from neighbor import counters as arp_counters


def atomic_write(host, path, text):
    host.run(['python3', '-c', 'import pathlib,sys,os;p=pathlib.Path(sys.argv[1]);t=p.with_suffix(".tmp");t.write_bytes(sys.stdin.buffer.read());os.replace(t,p)', str(path)], input=text.encode())


def read_json(host, path):
    result = subprocess.run(host.command(['cat', str(path)]), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    if result.returncode:
        return None
    return json.loads(result.stdout)


def sample_process(host, pid):
    if host.remote:
        code = '''import pathlib,json,sys,os
p=pathlib.Path('/proc')/sys.argv[1]
s=dict(line.split(':',1) for line in (p/'status').read_text().splitlines() if ':' in line)
a=(p/'stat').read_text().split()
print(json.dumps(dict(pid=int(sys.argv[1]),rss_kib=int(s['VmRSS'].split()[0]),threads=int(s['Threads']),fds=len(list((p/'fd').iterdir())),cpu_ticks=int(a[13])+int(a[14]),clock_ticks_per_second=os.sysconf('SC_CLK_TCK'))))'''
        return json.loads(host.run(['python3','-c',code,str(pid)], stdout=subprocess.PIPE).stdout)
    data = subprocess.check_output(['ps','-p',str(pid),'-o','rss=,pcpu=,time='], text=True).split()
    fds = subprocess.check_output(['lsof','-nP','-a','-p',str(pid),'-Ff'], text=True)
    seconds=0.0
    for part in data[2].split(':'):seconds=seconds*60+float(part)
    return dict(pid=pid,cpu_seconds=seconds,rss_kib=int(data[0]),cpu_percent=float(data[1]),cpu_time=data[2],
                fds=sum(line.startswith('f') and line[1:].isdigit() for line in fds.splitlines()))


def resource_summary(samples):
    summary = {}
    for name in ('daemon','sdk','vsomeip'):
        rows = [(row['elapsed_s'],row['processes'][name]) for row in samples]
        first = [r['rss_kib'] for _,r in rows[:min(30,len(rows))]]
        last = [r['rss_kib'] for _,r in rows[-min(30,len(rows)):]]
        # Discard initial allocator warm-up for the descriptive RSS trend.
        tail = [(t,r['rss_kib']) for t,r in rows if t >= min(300, rows[-1][0]/4)]
        slope = None
        if len(tail) >= 2:
            mt, mr = statistics.mean(t for t,_ in tail), statistics.mean(r for _,r in tail)
            denominator = sum((t-mt)**2 for t,_ in tail)
            if denominator:
                slope = sum((t-mt)*(r-mr) for t,r in tail)/denominator*3600
        start_cpu=rows[0][1].get('cpu_seconds')
        end_cpu=rows[-1][1].get('cpu_seconds')
        if name=='vsomeip':
            start_cpu=rows[0][1]['cpu_ticks']/rows[0][1]['clock_ticks_per_second']
            end_cpu=rows[-1][1]['cpu_ticks']/rows[-1][1]['clock_ticks_per_second']
        elapsed=rows[-1][0]-rows[0][0]
        summary[name] = dict(cpu_mean_percent=(end_cpu-start_cpu)/elapsed*100 if elapsed else None, rss_first_window_median_kib=statistics.median(first),
            rss_last_window_median_kib=statistics.median(last), rss_peak_kib=max(r['rss_kib'] for _,r in rows),
            rss_slope_kib_per_hour=slope, fds_min=min(r['fds'] for _,r in rows),
            fds_max=max(r['fds'] for _,r in rows),fds_end=rows[-1][1]['fds'])
    return summary


class Run:
    def __init__(self,args,provider_is_vsomeip,local,remote):
        self.args,self.local,self.remote=args,local,remote
        self.provider_is_vsomeip=provider_is_vsomeip
        self.name='vsomeip-provider' if provider_is_vsomeip else 'someipx-provider'
        self.output=args.output/self.name;self.output.mkdir()
        self.work=Path(tempfile.mkdtemp(prefix='sx-interop-'))
        self.remote_work=Path(args.remote_root)/'runs'/args.output.name/self.name
        remote.run(['mkdir','-p',str(self.remote_work)])
        remote.run(['test','!','-e',str(self.remote_work/'used')])
        remote.write(self.remote_work/'used','owned by this run')
        (self.output/'config.toml').write_text(configuration(local,not provider_is_vsomeip))
        config=peer_config(remote.ip,remote.ip if provider_is_vsomeip else local.ip,provider_is_vsomeip)
        config['logging']['level']='info'
        (self.output/'vsomeip.json').write_text(json.dumps(config,indent=2)+'\n')
        remote.write(self.remote_work/'vsomeip.json',json.dumps(config))
        self.processes={};self.generations=dict(daemon=0,sdk=0,vsomeip=0)
        self.streams=[];self.checkpoint_id=0;self.restarts=[];self.samples=[]

    def start(self,name):
        self.generations[name]+=1
        generation=self.generations[name]
        host=self.remote if name=='vsomeip' else self.local
        work=self.remote_work if name=='vsomeip' else self.work
        pid=work/f'{name}-{generation}.pid'
        result=work/f'{name}-{generation}.json'
        stop=work/f'{name}-{generation}.stop'
        if name=='daemon':
            self.socket=self.work/f'd{generation}.sock'
            log_cfg=self.output/f'daemon-{generation}-log.toml'
            log_cfg.write_text(f'schema_version = 1\n[logging]\nfile = "{self.output/f"daemon-{generation}.log"}"\n')
            command=[str(self.args.binary_dir/'someipxd'),'--socket',str(self.socket),'--workers','2',
                     '--config',str(self.output/'config.toml'),'--config',str(log_cfg)]
        elif name=='sdk':
            role='consumer' if self.provider_is_vsomeip else 'provider'
            command=[str(self.args.binary_dir/'network_acceptance'),role,str(self.socket),
                     str(self.output/'config.toml'),str(result),str(stop),'sustained',str(generation)]
        else:
            role='provider' if self.provider_is_vsomeip else 'consumer'
            command=['env','LD_LIBRARY_PATH='+self.args.remote_root+'/install/lib',
                     'VSOMEIP_CONFIGURATION='+str(self.remote_work/'vsomeip.json'),
                     self.args.remote_root+'/peer-build/vsomeip_peer',role,str(result),str(stop),'sustained',str(generation)]
        stream=(self.output/f'{name}-{generation}.log').open('wb');self.streams.append(stream)
        process=host.start(command,pid,stream)
        item=dict(host=host,process=process,pid=pid,result=result,stop=stop,generation=generation)
        self.processes[name]=item
        if name=='daemon':wait_socket(host,self.socket,process)
        return item

    def consumer(self):return self.processes['sdk' if self.provider_is_vsomeip else 'vsomeip']

    def check_processes(self):
        for name,item in self.processes.items():
            if item['process'].poll() is not None:
                raise RuntimeError(f'{self.name}: {name} generation {item["generation"]} exited {item["process"].returncode}; see logs')

    def checkpoint(self):
        self.checkpoint_id+=1
        item=self.consumer()
        provider_generation=self.generations['vsomeip' if self.provider_is_vsomeip else 'sdk']
        atomic_write(item['host'],item['result'].with_suffix('.command'),f'{self.checkpoint_id} {provider_generation}\n')
        deadline=time.monotonic()+25
        while time.monotonic()<deadline:
            self.check_processes()
            state=read_json(item['host'],item['result'].with_suffix('.status'))
            if state and state['checkpoint']==self.checkpoint_id:
                return state
            time.sleep(.2)
        raise TimeoutError(f'{self.name} checkpoint {self.checkpoint_id}: {state}')

    def crash(self,name,downtime):
        before=self.checkpoint()
        item=self.processes[name]
        started=time.monotonic()
        item['host'].send_signal(item['pid'],'SIGKILL')
        code=item['process'].wait(timeout=10)
        if code==0:raise AssertionError('SIGKILL target exited successfully')
        disconnected=None
        if name=='daemon':
            sdk=self.processes['sdk']
            disconnected=sdk['process'].wait(timeout=10)
            if disconnected==0:raise AssertionError('SDK did not report daemon session loss')
        time.sleep(downtime)
        self.start(name)
        if name=='daemon':self.start('sdk')
        after=self.checkpoint()
        record=dict(target=name,downtime_s=downtime,recovered_s=time.monotonic()-started,
                    generations=self.generations.copy(),before=before,after=after,daemon_disconnect_exit=disconnected)
        self.restarts.append(record)
        (self.output/'restarts.json').write_text(json.dumps(self.restarts,indent=2)+'\n')
        print(self.name,name,f'down={downtime}s recovered={record["recovered_s"]:.3f}s',flush=True)

    def snapshot(self,label):
        data=json.loads(subprocess.check_output([str(self.args.binary_dir/'someipxctl'),'--socket',str(self.socket)]))
        (self.output/f'snapshot-{label}.json').write_text(json.dumps(data,indent=2)+'\n')
        return data['Ok']['Snapshot']['value']

    def sample(self,elapsed,state):
        processes={}
        for name,item in self.processes.items():
            if name=='capture':continue
            pid=int(item['host'].run(['cat',str(item['pid'])],stdout=subprocess.PIPE).stdout)
            processes[name]=sample_process(item['host'],pid)
        row=dict(elapsed_s=elapsed,unix_s=time.time(),processes=processes,application=state,
                 neighbor_route=subprocess.check_output(['route','-n','get',self.args.remote_ip],text=True),
                 arp=arp_counters(subprocess.check_output(['sysctl','-b','net.link.ether.inet.stats'])))
        self.samples.append(row)
        with (self.output/'samples.jsonl').open('a') as stream:stream.write(json.dumps(row)+'\n')

    def stop(self,name):
        item=self.processes[name]
        if item['process'].poll() is not None:return
        if name in ('sdk','vsomeip'):
            atomic_write(item['host'],item['stop'],'stop')
        else:item['host'].stop(item['pid'])
        code=item['process'].wait(timeout=15)
        if code!=0:raise RuntimeError(f'{name} graceful stop failed: {code}')

    def start_capture(self,label):
        capture_log=(self.output/f'{label}-capture.log').open('wb');self.streams.append(capture_log)
        capture_pid=self.work/f'{label}-capture.pid'
        capture=self.local.start(['tcpdump','-n','-U','-s','512','-C','64','-W','2','-i',self.args.local_interface,
                   '-w',str(self.output/f'{label}.pcap'),f'(arp and (host {self.args.local_ip} or host {self.args.remote_ip})) or udp port 30490 or udp port 30571 or tcp port 30572 or udp port 30573'],capture_pid,capture_log)
        self.processes['capture']=dict(host=self.local,process=capture,pid=capture_pid,generation=1)

    def run(self):
        self.start_capture('restarts')
        try:
            self.start('daemon')
            for name in (('sdk','vsomeip') if self.provider_is_vsomeip else ('vsomeip','sdk')):self.start(name);time.sleep(.5)
            self.checkpoint()
            for _ in range(self.args.restart_rounds):
                for name in ('vsomeip','sdk','daemon'):
                    for delay in (.3,8.2):self.crash(name,delay)
            before=self.checkpoint()
            self.stop('capture')
            self.start_capture('stability')
            self.snapshot('before-stability')
            started=time.monotonic()
            while True:
                current=self.checkpoint()
                if current['errors']!=before['errors']:raise AssertionError(f'RR errors without injected fault: {before} -> {current}')
                if current['discoveries']!=before['discoveries']:raise AssertionError('unexpected service rediscovery during stable communication')
                for counter in ('gaps','duplicates','reordered'):
                    if current[counter]!=before[counter]:raise AssertionError(f'event {counter} increased without injected fault: {before} -> {current}')
                self.sample(time.monotonic()-started,current)
                if time.monotonic()-started>=self.args.duration:break
                time.sleep(min(self.args.sample_interval,max(0,self.args.duration-(time.monotonic()-started))))
            stable_elapsed=time.monotonic()-started
            self.snapshot('after-stability')
            stable_end=current
            self.stop('capture')
            self.start_capture('post-restarts')
            if self.args.restart_rounds:
                for name in ('vsomeip','sdk','daemon'):self.crash(name,.3)
            self.stop('sdk' if self.provider_is_vsomeip else 'vsomeip')
            self.stop('vsomeip' if self.provider_is_vsomeip else 'sdk')
            time.sleep(1)
            clean=self.snapshot('after-applications-stop')
            if clean['resources']!=0 or clean['pending_calls']!=0:raise AssertionError(f'resources not recovered: {clean}')
            result=dict(name=self.name,stability_seconds=stable_elapsed,stability_cycles=stable_end['cycles']-before['cycles'],
                        stable_start=before,stable_end=stable_end,restarts=self.restarts,resources=resource_summary(self.samples),
                        cleanup=dict(resources=clean['resources'],pending_calls=clean['pending_calls']))
            (self.output/'result.json').write_text(json.dumps(result,indent=2)+'\n')
            self.stop('daemon')
            return result
        except Exception:
            if self.processes.get('daemon',{}).get('process') and self.processes['daemon']['process'].poll() is None:
                self.snapshot('failure')
            raise
        finally:
            for name,item in reversed(list(self.processes.items())):
                if item['process'].poll() is None:
                    item['host'].stop(item['pid'])
                    try:item['process'].wait(timeout=8)
                    except subprocess.TimeoutExpired:
                        item['host'].send_signal(item['pid'],'SIGKILL');item['process'].wait(timeout=5)
            for stream in self.streams:stream.close()


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--ssh',required=True)
    parser.add_argument('--remote-root',required=True)
    parser.add_argument('--local-ip',default='192.168.64.1')
    parser.add_argument('--remote-ip',default='192.168.64.2')
    parser.add_argument('--local-interface',default='bridge100')
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--duration',type=float,default=3600,help='continuous seconds per direction, excluding crashes')
    parser.add_argument('--restart-rounds',type=int,default=3)
    parser.add_argument('--sample-interval',type=float,default=10)
    parser.add_argument('--binary-dir',type=Path,default=ROOT/'target/release')
    parser.add_argument('--direction',choices=['both','vsomeip-provider','someipx-provider'],default='both')
    args=parser.parse_args()
    if args.duration<=0 or args.sample_interval<=0 or args.restart_rounds<0:parser.error('positive duration/interval and nonnegative rounds required')
    args.output=args.output.resolve();args.output.mkdir(parents=True,exist_ok=False)
    source=args.binary_dir.resolve();args.binary_dir=args.output/'bin';args.binary_dir.mkdir()
    for name in ('someipxd','someipxctl','network_acceptance'):
        shutil.copy2(source/('examples/network_acceptance' if name=='network_acceptance' else name),args.binary_dir/name)
    local=Host(ROOT,args.local_ip,args.local_interface)
    remote=Host(args.remote_root,args.remote_ip,'enp0s1',args.ssh)
    prepare_peer(args,remote)
    results=[]
    try:
        for provider_is_vsomeip in (True,False):
            name='vsomeip-provider' if provider_is_vsomeip else 'someipx-provider'
            if args.direction in ('both',name):results.append(Run(args,provider_is_vsomeip,local,remote).run())
    except Exception as error:
        (args.output/'failure.json').write_text(json.dumps(dict(type=type(error).__name__,message=str(error)),indent=2)+'\n')
        raise
    finally:(args.output/'results.json').write_text(json.dumps(results,indent=2)+'\n')
    print(json.dumps(results,indent=2),flush=True)


if __name__=='__main__':main()
