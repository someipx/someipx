"""Cross-VM performance/capacity runner; dedicated ports and same provider role."""
import argparse
import concurrent.futures
import contextlib
import json
import itertools
import os
import re
import resource
from pathlib import Path
import selectors
import shlex
import socket
import struct
import subprocess
import time

from rr_window import Assembly, HEADER, WorkloadError, datagrams, frame, measure, send_request

UDP, TCP, SD = 31671, 31672, 31690
GROUP = '239.255.43.78'
SD_SESSIONS=itertools.count(1)


class VM:
    def __init__(self, ssh, root):
        self.ssh, self.root = ssh, root
    def run(self, command, **kwargs):
        return subprocess.run(['ssh', self.ssh, command], check=True, **kwargs)
    def write(self, path, data):
        self.run('cat > '+shlex.quote(str(path)),input=data,text=True,stdout=subprocess.DEVNULL)
    def command(self, path, text):
        tmp=str(path)+'.tmp'
        self.run('cat > '+shlex.quote(tmp)+' && mv '+shlex.quote(tmp)+' '+shlex.quote(str(path)),input=text,text=True)
    def start(self, command, pidfile, log):
        script='echo $$ > '+shlex.quote(str(pidfile))+'; exec '+command
        return subprocess.Popen(['ssh',self.ssh,'sh -c '+shlex.quote(script)],stdout=log,stderr=subprocess.STDOUT)
    def pid(self, path):
        for _ in range(100):
            result=self.run('cat '+shlex.quote(str(path))+' 2>/dev/null || true',capture_output=True,text=True)
            if result.stdout.strip():return int(result.stdout)
            time.sleep(.05)
        raise TimeoutError('missing PID '+str(path))
    def exists(self,path):
        return subprocess.run(['ssh',self.ssh,'test -e '+shlex.quote(str(path))],stdout=subprocess.DEVNULL).returncode==0


def configs(ip, vsomeip_routing="embedded"):
    sx=f'''schema_version=1
[[domains]]
name="performance"
interface="enp0s1"
address="{ip}"
[domains.discovery]
local_port={SD}
target="{GROUP}:{SD}"
[domains.discovery.offer]
initial_delay_min_ms=20
initial_delay_max_ms=20
repetition_base_ms=100
repetitions=1
cyclic_offer_ms=1000
request_response_min_ms=0
request_response_max_ms=0
[[services]]
domain="performance"
service_id=27233
instance_id=1
major=1
udp_port={UDP}
tcp_port={TCP}
ttl_seconds=120
groups=[1]
[[services.methods]]
id=1
transport="udp"
[[services.methods]]
id=2
transport="tcp"
[[services.methods]]
id=3
transport="udp"
[[services.events]]
id=32769
transport="udp"
groups=[1]
'''
    vs=dict(unicast=ip,network='someipx-performance',diagnosis='0x64',
        logging=dict(level='warning',console=True,dlt=False),
        applications=[dict(name='performance',id='0x6411')],routing='performance',
        services=[dict(service='0x6a61',instance='1',unreliable=str(UDP),reliable=dict(port=str(TCP),**{'enable-magic-cookies':'false'}),
            events=[dict(event='0x8001',is_field=False,is_reliable=False)],
            eventgroups=[dict(eventgroup='1',events=['0x8001'])],
            **{'someip-tp':{'service-to-client':['0x1','0x8001'],'client-to-service':['0x1']}})],
        **{'service-discovery':dict(enable=True,multicast=GROUP,port=str(SD),protocol='udp',initial_delay_min='20',initial_delay_max='20',
            repetitions_base_delay='100',repetitions_max='1',ttl='120',cyclic_offer_delay='1000',request_response_delay='0',max_remote_subscribers='255')})
    if vsomeip_routing == 'daemon':
        vs['routing'] = 'routingmanagerd'
        vs['applications'].append(dict(name='routingmanagerd', id='0x6410'))
    return sx,json.dumps(vs,indent=2)


def wait_routing_manager(vm, proc, pid):
    until = time.monotonic() + 10
    while proc.poll() is None and time.monotonic() < until:
        listeners = vm.run('ss -Hxlpn', capture_output=True, text=True).stdout
        if f'pid={pid},' in listeners:
            return
        time.sleep(.1)
    raise RuntimeError(f'routingmanagerd PID {pid} did not open its local listener')


def verify_udp_owner(vm, port, owner, app, output):
    listing = vm.run(f"ss -Huanp 'sport = :{int(port)}'", capture_output=True, text=True).stdout
    output.write_text(f'expected UDP owner={owner}, echo application={app}\n' + listing)
    if set(re.findall(r'pid=(\d+),', listing)) != {str(owner)}:
        raise RuntimeError(f'UDP {port} is not owned exclusively by expected PID {owner}: {listing}')


def sd_subscribe(control, endpoint, session, ttl=120, counter=0):
    ip=socket.inet_aton(control.getsockname()[0])
    def option(kind,port):return struct.pack('!HBB4sBBH',9,kind,0,ip,0,17,port)
    options=option(0x24,control.getsockname()[1])+option(4,endpoint.getsockname()[1])
    entry=struct.pack('!BBBBHHB',6,1,0,0x10,0x6a61,1,1)+ttl.to_bytes(3,'big')+bytes([0,counter,0,1])
    payload=b'\xc0\0\0\0'+struct.pack('!I',16)+entry+struct.pack('!I',len(options))+options
    return HEADER.pack(0xffff,0x8100,len(payload)+8,0,session,1,1,2,0)+payload


def subscribe(host, local, count):
    pairs=[]
    control=socket.socket(type=socket.SOCK_DGRAM)
    control.bind((local,SD));control.settimeout(2)
    try:
        for counter in range(count):
            event=socket.socket(type=socket.SOCK_DGRAM);event.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,4<<20);event.bind((local,0))
            pairs.append((control,event))
            control.sendto(sd_subscribe(control,event,next(SD_SESSIONS),counter=counter),(host,SD))
            found=False
            deadline=time.monotonic()+2
            while not found and time.monotonic()<deadline:
                data,_=control.recvfrom(65536)
                for header,body in datagrams(data):
                    if header[0:2]!=(0xffff,0x8100):continue
                    length,=struct.unpack_from('!I',body,4)
                    for start in range(8,8+length,16):
                        entry=body[start:start+16]
                        if entry[0]==7 and entry[4:9]==b'\x6a\x61\0\1\1' and entry[14:16]==b'\0\1' and entry[13]&15==counter:
                            if int.from_bytes(entry[9:12],'big')==0:raise ValueError('subscription NACK')
                            found=True
            if not found:raise ValueError('missing subscription ACK')
            event.setblocking(False)
        return pairs
    except BaseException:
        for _,event in pairs:event.close()
        control.close()
        raise


def unsubscribe(host,pairs):
    for counter,(control,event) in enumerate(pairs):
        control.sendto(sd_subscribe(control,event,next(SD_SESSIONS),0,counter),(host,SD))
        event.close()
    if pairs:pairs[0][0].close()


def receive_events(pairs,size,count,timeout,trace_path=None):
    expected_tail=bytes(i%251 for i in range(8,size))
    seen=[set() for _ in pairs];partial={};errors=0;duplicates=0;received=0
    received_datagrams=[0 for _ in pairs]
    endpoints=[sock.getsockname() for _,sock in pairs]
    buffers=[sock.getsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF) for _,sock in pairs]
    target=count*len(pairs)
    unpack=HEADER.unpack_from;unpack_tp=struct.Struct('!I').unpack_from
    first=None;last=None;last_read=None;deadline=time.monotonic()+timeout
    trace_context=open(trace_path,'wb',buffering=1<<20) if trace_path else contextlib.nullcontext(None)
    with trace_context as trace,selectors.DefaultSelector() as selected:
        for i,(_,sock) in enumerate(pairs):selected.register(sock,selectors.EVENT_READ,i)
        while time.monotonic()<deadline and received<target:
            for key,_ in selected.select(min(.05,max(0,deadline-time.monotonic()))):
                for _ in range(4):
                    if received>=target:break
                    try:data=key.fileobj.recv(65536)
                    except BlockingIOError:break
                    idx=key.data
                    received_datagrams[idx]+=1
                    now=time.monotonic();last_read=now;first=now if first is None else first
                    dlen=len(data);pos=0;view=memoryview(data)
                    while pos<dlen:
                        if dlen-pos<16:raise ValueError('truncated SOME/IP header')
                        service,method,length,client,sid,pv,iv,kind,rc=unpack(data,pos)
                        end=pos+length+8
                        if length<8 or dlen<end:raise ValueError('truncated SOME/IP body')
                        body=view[pos+16:end]
                        pos=end
                        if (service,method,client,pv,iv,rc)!=(0x6a61,0x8001,0,1,1,0):errors+=1;continue
                        if kind==0x22:
                            if trace is not None:trace.write(struct.pack('!HHIH',endpoints[idx][1],sid,unpack_tp(body)[0],len(body)))
                            identity=(idx,sid)
                            assembly=partial.get(identity)
                            if assembly is None:
                                assembly=Assembly(size);partial[identity]=assembly
                            body=assembly.push(body)
                            if body is None:continue
                            del partial[identity]
                        elif kind!=2:errors+=1;continue
                        else:body=bytes(body)
                        sequence=int.from_bytes(body[:8],'big')
                        if len(body)!=size or sequence>=count or body[8:]!=expected_tail:
                            errors+=1;continue
                        if sequence in seen[idx]:duplicates+=1
                        else:seen[idx].add(sequence);received+=1
                        last=now
    elapsed=0 if first is None else max(1e-9,(last or first)-first)
    return dict(subscribers=len(pairs),bytes=size,sent_per_subscriber=count,received=received,
        received_per_subscriber=list(map(len,seen)),lost=count*len(pairs)-received,duplicates=duplicates,errors=errors,
        receive_span_seconds=elapsed,deliveries_per_second=received/elapsed if elapsed else 0,
        incomplete_tp=len(partial),received_datagrams=received_datagrams,
        receive_endpoints=endpoints,actual_receive_buffers=buffers,first_socket_read_monotonic=first,last_socket_read_monotonic=last_read,last_complete_monotonic=last)


def fanout(vm,control,host,local,size,count,subscribers,nonce,trace_dir=None):
    pairs=subscribe(host,local,subscribers)
    try:
        with concurrent.futures.ThreadPoolExecutor(1) as pool:
            cold=pool.submit(receive_events,pairs,size,10,1.5,trace_dir/(nonce+'-warm.bin') if trace_dir else None)
            vm.command(control,f'notify warm-{nonce} {size} 10 5000')
            cold_result=cold.result()
            receive=pool.submit(receive_events,pairs,size,count,max(4,count*.005+3),trace_dir/(nonce+'-measured.bin') if trace_dir else None)
            command_started=time.monotonic()
            vm.command(control,f'notify {nonce} {size} {count} 5000')
            command_returned=time.monotonic()
            result=receive.result()
            result['cold_start']=cold_result
            result['command_started_monotonic']=command_started
            result['command_returned_monotonic']=command_returned
            done=Path(control).with_suffix('.done')
            report=vm.run('cat '+shlex.quote(str(done))+' 2>/dev/null || true',capture_output=True,text=True).stdout
            try:
                source=json.loads(report)
                if source.get('command')==f'notify {nonce} {size} {count} 5000':result['source']=source
                else:result['source_report_error']='report does not match measured command'
            except ValueError:result['source_report_error']='structured source report unavailable'
            return result
    finally:unsubscribe(host,pairs)


def echo_on(sock,session,payload,client=0x4211):
    began=time.monotonic_ns()
    send_request(sock,1,session,payload,client=client)
    return receive_echo(sock,session,payload,client,began)


def receive_echo(sock,session,payload,client=0x4211,began=None):
    began=time.monotonic_ns() if began is None else began
    ignored={}
    assembly=Assembly(len(payload))
    while True:
        try:data=sock.recv(65536)
        except socket.timeout:return dict(success=False,error='timeout',other_responses=ignored)
        for header,body in datagrams(data):
            if header[3:5]!=(client,session):
                key=f'{header[7]:02x}/{header[8]:02x}'
                ignored[key]=ignored.get(key,0)+1
                continue
            if header[8]:return dict(success=False,message_type=header[7],return_code=header[8],other_responses=ignored)
            if header[7]==0xa0:
                body=assembly.push(body)
                if body is None:continue
            if body!=payload:raise ValueError('capacity recovery payload mismatch')
            return dict(success=True,latency_us=(time.monotonic_ns()-began)/1000,other_responses=ignored)


def fanout_latency(host,local,size,count,subscribers):
    import math
    pairs=subscribe(host,local,subscribers)
    expected_tail=bytes(i%251 for i in range(8,size))
    times=[];missing=0
    try:
        with socket.socket(type=socket.SOCK_DGRAM) as trigger,selectors.DefaultSelector() as selected:
            trigger.connect((host,UDP));trigger.setblocking(False)
            selected.register(trigger,selectors.EVENT_READ,-1)
            for index,(_,sock) in enumerate(pairs):selected.register(sock,selectors.EVENT_READ,index)
            for sequence in range(count+10):
                request=struct.pack('!QQ',sequence,size);sid=sequence+1
                began=time.monotonic_ns();trigger.send(frame(3,sid,0,request,0x4212))
                arrived=set();partial={};ack=False;deadline=time.monotonic()+2
                while (not ack or len(arrived)<subscribers) and time.monotonic()<deadline:
                    for key,_ in selected.select(.05):
                        data=key.fileobj.recv(65536)
                        for header,body in datagrams(data):
                            if key.data==-1:
                                if header[1]==3 and header[4]==sid:
                                    if header[7]!=128 or header[8]!=0 or body!=request:raise ValueError('fanout trigger failed')
                                    ack=True
                            else:
                                if (header[0],header[1],header[3],header[5],header[6],header[8])!=(0x6a61,0x8001,0,1,1,0):raise ValueError('unexpected fanout event')
                                if header[7]==0x22:
                                    identity=(key.data,header[4])
                                    assembly=partial.get(identity)
                                    if assembly is None:
                                        assembly=Assembly(size);partial[identity]=assembly
                                    body=assembly.push(body)
                                    if body is None:continue
                                elif header[7]!=2:raise ValueError('unexpected fanout event type')
                                if int.from_bytes(body[:8],'big')==sequence:
                                    if len(body)!=size or body[8:]!=expected_tail:raise ValueError('fanout event payload mismatch')
                                    arrived.add(key.data)
                if len(arrived)!=subscribers or not ack:missing+=1
                elif sequence>=10:times.append((time.monotonic_ns()-began)/1000)
        times.sort()
        return dict(bytes=size,subscribers=subscribers,samples=count,completed=len(times),failed_rounds=missing,
            **{f'p{p}_us':times[math.ceil(len(times)*p/100)-1] if times else None for p in [50,95,99]},
            latency_definition='client trigger send to trigger response plus all subscribed event deliveries; ten warmup rounds')
    finally:unsubscribe(host,pairs)


def capacity_reassembly(host, timeout=3):
    stages=[]
    # A fixed already-working source avoids conflating source admission with TP
    # buffers. Distinct Client IDs isolate each partial assembly on that source.
    with socket.socket(type=socket.SOCK_DGRAM) as health:
        health.connect((host,UDP));health.settimeout(2)
        baseline=echo_on(health,1,b'h'*64)
        for client in range(1,257):
            health.send(frame(1,1,0x20,struct.pack('!I',1)+bytes([client%251])*1392,client))
            time.sleep(.001)
            if client in [32,64,128,256]:
                stages.append(dict(partial_clients=client,healthy_fixed_source=echo_on(health,client+1,b'h'*64)))
        # Prove a particular existing reassembly, not only a fresh small call,
        # can finish while competing incomplete assemblies remain present.
        health.send(frame(1,1,0x20,struct.pack('!I',1392)+b'z',1))
        try:
            expected=bytes([1])*1392+b'z'
            completion=None
            deadline=time.monotonic()+2
            while completion is None and time.monotonic()<deadline:
                for header,body in datagrams(health.recv(65536)):
                    if header[3:5]==(1,1):
                        completion=dict(success=body==expected and header[8]==0,return_code=header[8],bytes=len(body))
            if completion is None:raise ValueError('missing designated TP completion')
        except socket.timeout:completion=dict(success=False,error='designated completion timeout')
        time.sleep(timeout)
        recovery=echo_on(health,500,b'r'*65536)
        return dict(baseline=baseline,stages=stages,designated_completion=completion,fragment_interval_us=1000,hold_seconds=timeout,recovery_tp=recovery)


def retained_data_capacity(host):
    points=[]
    with socket.socket(type=socket.SOCK_DGRAM) as sock:
        sock.connect((host,UDP));sock.settimeout(2)
        for target in [65536,262144,1048576]:
            size=target//1392*1392
            for offset in range(0,size,1392):
                for client in range(40,44):
                    sock.send(frame(1,1,0x20,struct.pack('!I',offset|1)+bytes([client])*1392,client))
                # Round-robin keeps all four inactivity clocks active while
                # avoiding an unpaced receive-queue burst as the dominant limit.
                time.sleep(.0004)
            healthy=echo_on(sock,target//65536+1,b'b'*64)
            sock.send(frame(1,1,0x20,struct.pack('!I',size)+b'z',40))
            completion=receive_echo(sock,1,bytes([40])*size+b'z',40)
            time.sleep(1.1)
            recovery=echo_on(sock,target//65536+50,b'r'*65536)
            points.append(dict(partial_clients=4,bytes_per_client=size,total_partial_bytes=4*size,round_interval_us=400,
                healthy_small_rr=healthy,designated_completion=completion,recovery=recovery))
    return dict(points=points)


def pending_capacity(host,tcp,size,window):
    try:attempt=measure(host,TCP if tcp else UDP,tcp,size,window,200)
    except (OSError,ValueError,EOFError) as error:attempt=dict(failed=True,error=str(error),**getattr(error,'metrics',{}))
    time.sleep(1.1)
    recovery=measure(host,TCP if tcp else UDP,tcp,64,1,20)
    return dict(attempt=attempt,after_timeout_recovery=recovery)


def capacity_sources(host):
    sockets=[]
    try:
        with socket.socket(type=socket.SOCK_DGRAM) as health:
            health.connect((host,UDP));health.settimeout(2)
            baseline=echo_on(health,1,b's'*64)
            for client in range(1,257):
                sock=socket.socket(type=socket.SOCK_DGRAM);sock.connect((host,UDP));sockets.append(sock)
                sock.send(frame(1,1,0x20,struct.pack('!I',1)+bytes([client%251])*1392,client))
                time.sleep(.001)
            kept=echo_on(health,2,b's'*64)
            with socket.socket(type=socket.SOCK_DGRAM) as fresh_socket:
                fresh_socket.connect((host,UDP));fresh_socket.settimeout(2)
                fresh=echo_on(fresh_socket,1,b's'*64)
            time.sleep(3)
            recovered=measure(host,UDP,False,64,1,10)
            return dict(sources=256,baseline=baseline,existing_source=kept,new_source=fresh,after_timeout=recovered)
    finally:
        for sock in sockets:sock.close()


def resources(rows,begin,end):
    selected=[x for x in rows if begin<=x['monotonic']<=end and not x.get('missing')]
    if len(selected)<2:return dict(samples=len(selected),unavailable=True)
    elapsed=selected[-1]['monotonic']-selected[0]['monotonic']
    return dict(samples=len(selected),elapsed_seconds=elapsed,cpu_seconds=selected[-1]['cpu_seconds']-selected[0]['cpu_seconds'],
        cpu_percent=(selected[-1]['cpu_seconds']-selected[0]['cpu_seconds'])/elapsed*100,
        rss_start_bytes=selected[0]['rss_bytes'],rss_peak_bytes=max(x['rss_bytes'] for x in selected),rss_end_bytes=selected[-1]['rss_bytes'])


def run_stack(args,vm,out,stack,repeat):
    name=f'{stack}-{repeat}'+('-'+args.response_timing if stack=='vsomeip' else '')+('-'+args.daemon_candidate if stack=='someipx' and args.daemon_candidate else '')
    case=out/name;case.mkdir()
    remote=vm.root+'/'+name;vm.run('mkdir -p '+shlex.quote(remote))
    control=remote+'/control';daemon=None;server=None;watch=None;files=[]
    sx,vs=configs(args.host,args.vsomeip_routing)
    if stack=='vsomeip' and args.response_timing=='zero':
        configuration=json.loads(vs)
        configuration['npdu-default-timings']={'debounce-time-response':'0','max-retention-time-response':'0'}
        vs=json.dumps(configuration,indent=2)
    (case/'provider.toml').write_text(sx)
    (case/'vsomeip.json').write_text(vs+'\n')
    vm.write(remote+'/provider.toml',sx);vm.write(remote+'/vsomeip.json',vs)
    binaries=args.remote_source+'/target/release'
    vmtool=args.remote_source+'/target/performance-tools/vsomeip-performance-server'
    daemon_command=shlex.quote(args.daemon_binary or binaries+'/someipxd')+' --log-console --socket '+shlex.quote(remote+'/ipc.sock')
    # Resource watcher timestamps are VM monotonic; phase boundaries use VM's
    # clock too, so SSH latency never masquerades as CPU attribution.
    clock=lambda:float(vm.run("python3 -c 'import time; print(time.monotonic())'",capture_output=True,text=True).stdout)
    def start(command,pid):
        log=open(case/(pid+'.log'),'w');files.append(log);return vm.start(command,remote+'/'+pid+'.pid',log)
    def record(topic,call,**labels):
        began=clock()
        client_began=time.monotonic();client_cpu=time.process_time()
        try:row=call()
        except (OSError,ValueError,EOFError,TimeoutError) as error:
            row=dict(failed=True,error=str(error),**getattr(error,'metrics',{}))
        client_elapsed=time.monotonic()-client_began
        row['client_cpu_seconds']=time.process_time()-client_cpu
        row['client_cpu_percent']=row['client_cpu_seconds']/client_elapsed*100
        row['client_process_maxrss_bytes']=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        ended=clock();row.update(stack=stack,repeat=repeat,topic=topic,vm_begin=began,vm_end=ended,**labels)
        if stack=='vsomeip':row.update(response_timing=args.response_timing,routing=args.vsomeip_routing)
        if stack=='someipx' and args.daemon_candidate:row['daemon_candidate']=args.daemon_candidate
        results.append(row);print(json.dumps(row),flush=True)
    with open(case/'competing_processes.txt','w') as processes:
        vm.run('ps -eo pid,pcpu,rss,args --sort=-pcpu | head -15',stdout=processes,text=True)
    results=[]
    def snapshot(name):
        if stack=='someipx':
            value=vm.run(shlex.quote(binaries+'/someipxctl')+' --socket '+shlex.quote(remote+'/ipc.sock')+' status',capture_output=True,text=True).stdout
            (case/(name+'.json')).write_text(value)
    try:
        if stack=='someipx':
            daemon=start(daemon_command,'daemon')
            until=time.monotonic()+15
            while not vm.exists(remote+'/ipc.sock'):
                if daemon.poll() is not None or time.monotonic()>until:raise RuntimeError('daemon not ready')
                time.sleep(.05)
            server=start(' '.join(map(shlex.quote,[binaries+'/performance-server',remote+'/ipc.sock',remote+'/provider.toml',control])),'server')
            pids=[vm.pid(remote+'/daemon.pid'),vm.pid(remote+'/server.pid')]
        else:
            prefix=args.vsomeip_root+'/install'
            env='env LD_LIBRARY_PATH='+shlex.quote(prefix+'/lib')+' VSOMEIP_CONFIGURATION='+shlex.quote(remote+'/vsomeip.json')+' '
            pids=[]
            if args.vsomeip_routing=='daemon':
                daemon=start(env+shlex.quote(args.routingmanagerd),'daemon')
                pids.append(vm.pid(remote+'/daemon.pid'))
                wait_routing_manager(vm,daemon,pids[0])
            server=start(env+shlex.quote(vmtool)+' '+shlex.quote(control),'server')
            pids.append(vm.pid(remote+'/server.pid'))
        until=time.monotonic()+15
        while not vm.exists(remote+'/control.ready'):
            if server.poll() is not None or time.monotonic()>until:raise RuntimeError('provider not ready')
            time.sleep(.05)
        for _ in range(50):
            try:measure(args.host,UDP,False,64,1,2);break
            except (OSError,ValueError):time.sleep(.1)
        else:raise RuntimeError('echo preflight failed')
        if stack=='someipx' or args.vsomeip_routing=='daemon':
            verify_udp_owner(vm,UDP,pids[0],pids[-1],case/'udp-owner.txt')
        snapshot('status_before')
        log=open(case/'resources.ndjson','w');files.append(log)
        watch=vm.start('python3 '+shlex.quote(args.remote_source+'/tests/performance/resource_watch.py')+' '+ ' '.join(map(str,pids))+' --stop '+shlex.quote(remote+'/watch.stop'),remote+'/watch.pid',log)
        time.sleep(.2)
        for transport in ([kind=="tcp" for kind in args.transports] if "rr" in args.topics else []):
            for size in args.rr_bytes:
                for window in args.windows:
                    record('rr',lambda t=transport,s=size,w=window:measure(args.host,TCP if t else UDP,t,s,w,args.samples),transport='tcp' if transport else 'udp',bytes=size,concurrency=window)
        for size in (args.fanout_bytes if "fanout" in args.topics else []):
            for subscribers in args.subscribers:
                record('fanout',lambda s=size,n=subscribers:fanout(vm,control,args.host,args.local,s,args.events,n,f'{s}-{n}',args.receiver_trace_dir),bytes=size,subscribers=subscribers)
        if 'fanout' in args.topics and not args.stream_only:
            for size in args.fanout_bytes:
                for subscribers in args.subscribers:
                    record('fanout_latency',lambda s=size,n=subscribers:fanout_latency(args.host,args.local,s,min(100,args.events),n),bytes=size,subscribers=subscribers)
        if 'capacity' in args.topics:record('reassembly_capacity',lambda:capacity_reassembly(args.host))
        if 'capacity' in args.topics:
            record('source_capacity',lambda:capacity_sources(args.host))
            record('retained_data_capacity',lambda:retained_data_capacity(args.host))
            for tcp in [False,True]:
                for size in [64,65536]:
                    for window in [32,128]:
                        record('pending_capacity',lambda t=tcp,s=size,w=window:pending_capacity(args.host,t,s,w),transport='tcp' if tcp else 'udp',bytes=size,concurrency=window)
        # Saturated TCP consumer, high-rate TP fanout, and small healthy RR use
        # the same provider concurrently, then a normal large RR proves recovery.
        def mixed():
            slow=socket.create_connection((args.host,TCP));slow.settimeout(1)
            try:
                for sid in range(1,9):send_request(slow,2,sid,b'z'*(65536),True)
                with concurrent.futures.ThreadPoolExecutor(1) as pool:
                    event=pool.submit(fanout,vm,control,args.host,args.local,65536,args.events,4,'mixed')
                    small=measure(args.host,UDP,False,64,4,args.samples)
                    fanout_result=event.result()
            finally:slow.close()
            return dict(small_rr=small,tp_events=fanout_result,recovery=measure(args.host,TCP,True,65536,1,20))
        if 'mixed' in args.topics:record('mixed',mixed)
        record('after_load_recovery',lambda:measure(args.host,UDP,False,64,1,50))
        time.sleep(1)
        snapshot('status_after_load')
    finally:
        vm.write(remote+'/watch.stop','stop')
        if watch:
            try:watch.wait(timeout=5)
            except subprocess.TimeoutExpired:watch.terminate();watch.wait(timeout=5)
        if server and server.poll() is None:
            vm.command(control,'stop')
            try:server.wait(timeout=15)
            except subprocess.TimeoutExpired:vm.run('kill -TERM '+str(vm.pid(remote+'/server.pid')));server.wait(timeout=5)
        if daemon and daemon.poll() is None:
            snapshot('status_after_application_exit')
            vm.run('kill -TERM '+str(vm.pid(remote+'/daemon.pid')));daemon.wait(timeout=10)
        for file in files:file.close()
    samples=[json.loads(line) for line in (case/'resources.ndjson').read_text().splitlines()]
    for row in results:row['resources']=resources(samples,row['vm_begin'],row['vm_end'])
    (case/'results.json').write_text(json.dumps(results,indent=2)+'\n')
    return results


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--ssh',required=True);p.add_argument('--host',default='192.168.64.2');p.add_argument('--local',default='192.168.64.1')
    p.add_argument('--remote-source',required=True);p.add_argument('--remote-root',required=True)
    p.add_argument('--vsomeip-root',help='remote root containing vsomeip, vsomeip-build, and install (required when vsomeip is in --stacks)')
    p.add_argument('--output',type=Path,required=True);p.add_argument('--samples',type=int,default=1000);p.add_argument('--events',type=int,default=200)
    p.add_argument('--repeats',type=int,default=3);p.add_argument('--windows',nargs='+',type=int,default=[1,4,16]);p.add_argument('--stacks',nargs='+',choices=['someipx','vsomeip'],default=['someipx','vsomeip'])
    p.add_argument('--topics',nargs='+',choices=['rr','fanout','capacity','mixed'],default=['rr','fanout','capacity','mixed'])
    p.add_argument('--transports',nargs='+',choices=['udp','tcp'],default=['udp','tcp'])
    p.add_argument('--response-timing',choices=['default','zero','paired'],default='default',help='vSomeIP response N-PDU debounce/retention; paired alternates default and zero each round')
    p.add_argument('--vsomeip-routing',choices=['embedded','daemon'],default='embedded',help='run the vSomeIP router in the echo application or as a separate process')
    p.add_argument('--routingmanagerd',help='VM path to the independent vSomeIP routing manager executable (defaults under --vsomeip-root)')
    p.add_argument('--daemon-binary',help='existing VM daemon executable for this experiment')
    p.add_argument('--daemon-pair',nargs=2,metavar=('REFERENCE','CANDIDATE'),help='pair two existing VM daemon binaries without replacing either')
    p.add_argument('--rr-bytes',nargs='+',type=int,choices=[64,1400,1401,65536],default=[64,1400,1401,65536])
    p.add_argument('--fanout-bytes',nargs='+',type=int,default=[64,65536])
    p.add_argument('--subscribers',nargs='+',type=int,default=[1,4,16])
    p.add_argument('--stream-only',action='store_true')
    p.add_argument('--receiver-trace-dir',type=Path)
    args=p.parse_args()
    if args.receiver_trace_dir:args.receiver_trace_dir.mkdir(parents=True,exist_ok=True)
    args.daemon_candidate=None
    if not (1<=args.samples<65000) or args.events<1 or any(w<1 for w in args.windows) or args.repeats<1:p.error('samples 1..64999; events, windows and repeats must be positive')
    if (args.response_timing=='paired' and args.stacks!=['vsomeip']) or (args.response_timing=='zero' and 'vsomeip' not in args.stacks):p.error('paired timing requires only vsomeip; zero timing requires vsomeip')
    if args.daemon_pair and (args.stacks!=['someipx'] or args.response_timing!='default'):p.error('--daemon-pair requires only someipx and default timing')
    if 'vsomeip' in args.stacks:
        if not args.vsomeip_root:p.error('--vsomeip-root is required when vsomeip is in --stacks')
        if not args.routingmanagerd:args.routingmanagerd=args.vsomeip_root+'/vsomeip-build/examples/routingmanagerd/routingmanagerd'
    args.output.mkdir(parents=True,exist_ok=True)
    vm=VM(args.ssh,args.remote_root+'/'+args.output.name)
    metadata=dict(local=subprocess.check_output(['uname','-a'],text=True).strip(),remote=vm.run('uname -a; lscpu; ip -br address; ip link show enp0s1; cat /proc/meminfo | head -3; ps -eo pid,pcpu,rss,args --sort=-pcpu | head -15',capture_output=True,text=True).stdout,
        ports=dict(udp=UDP,tcp=TCP,sd=SD),provider_host=args.host,client_host=args.local,samples=args.samples,repeats=args.repeats,windows=args.windows,
        accounting='same provider VM: someipx daemon+public-SDK application versus vSomeIP application; raw Mac client excluded for both')
    if 'vsomeip' in args.stacks:
        vsomeip_src=shlex.quote(args.vsomeip_root+'/vsomeip')
        vsomeip_lib=shlex.quote(args.vsomeip_root+'/install/lib')
        metadata['vsomeip_baseline']=vm.run(f'git -C {vsomeip_src} describe --tags --always --dirty; git -C {vsomeip_src} diff --stat; LD_LIBRARY_PATH={vsomeip_lib} ldd '+shlex.quote(args.remote_source+'/target/performance-tools/vsomeip-performance-server')+f'; stat -c "%y %n" {vsomeip_lib}/libvsomeip3.so.3.8.0',capture_output=True,text=True).stdout
        metadata['vsomeip_patches']=['tests/interop/vsomeip-multicast-tp.patch','tests/interop/vsomeip-subscription-counter.patch']
        metadata['vsomeip_routing']=args.vsomeip_routing
        if args.vsomeip_routing=='daemon':
            metadata['accounting']='provider VM: include daemon and echo application for each stack; raw Mac client excluded'
            metadata['routingmanagerd']=args.routingmanagerd
    metadata['response_timing']=args.response_timing
    metadata['transports']=args.transports
    metadata['rr_bytes']=args.rr_bytes
    metadata['daemon_pair']=args.daemon_pair
    metadata['daemon_binary']=args.daemon_binary
    metadata['subscriber_limit']='vSomeIP service-discovery.max_remote_subscribers=255; maximum measured event targets=16'
    (args.output/'environment.json').write_text(json.dumps(metadata,indent=2)+'\n')
    all_rows=[]
    paired=args.response_timing=='paired'
    for repeat in range(args.repeats):
        if args.daemon_pair:
            profiles=list(zip(['reference','candidate'],args.daemon_pair))
            for label,binary in (profiles if repeat%2==0 else list(reversed(profiles))):
                args.daemon_candidate=label;args.daemon_binary=binary
                all_rows.extend(run_stack(args,vm,args.output,'someipx',repeat))
        elif paired:
            for profile in (['default','zero'] if repeat%2==0 else ['zero','default']):
                args.response_timing=profile
                all_rows.extend(run_stack(args,vm,args.output,'vsomeip',repeat))
        else:
            # Alternate first stack to limit ordering/thermal bias.
            for stack in args.stacks if repeat%2==0 else list(reversed(args.stacks)):
                all_rows.extend(run_stack(args,vm,args.output,stack,repeat))
    (args.output/'results.json').write_text(json.dumps(all_rows,indent=2)+'\n')


if __name__=='__main__':main()
