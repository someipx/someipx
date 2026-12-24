#!/usr/bin/env python3
"""Independent TCP failure/recovery peers; compare real sockets, scoped health and metrics."""
from log_record import parse_record
import argparse,json,pathlib,signal,socket,struct,subprocess,tempfile,threading,time,os
from network_smoke import ROOT,request
from lifecycle_health import connect
from ipc import exact, send, recv

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--output',type=pathlib.Path);parser.add_argument('--blocked-log',action='store_true');args=parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='sx-connections-') as tmp:
        out=args.output.resolve() if args.output else pathlib.Path(tmp);out.mkdir(parents=True,exist_ok=True)
        stopped=threading.Event();reset=threading.Event();connections={};failures=[];listeners=[];threads=[];sockets=[]
        for sid in (4660,4661):
            listener=socket.socket();listener.bind(('127.0.0.1',0));listener.listen();listener.settimeout(.1);listeners.append(listener)
            def serve(sid=sid,listener=listener):
                try:
                    while not stopped.is_set():
                        try:client,address=listener.accept()
                        except socket.timeout:continue
                        client.settimeout(.1);connections.setdefault(sid,[]).append(address)
                        with client:
                            while not stopped.is_set():
                                try:h=exact(client,16)
                                except socket.timeout:continue
                                except (EOFError,ConnectionResetError):break
                                data=exact(client,struct.unpack('!I',h[4:8])[0]-8)
                                response=bytearray(h);response[14]=128;client.sendall(response+data)
                                if sid==4660 and len(connections[sid])==1:
                                    reset.wait(4)
                                    client.setsockopt(socket.SOL_SOCKET,socket.SO_LINGER,struct.pack('ii',1,0));break
                except Exception as error:
                    if not stopped.is_set():failures.append(repr(error))
            thread=threading.Thread(target=serve,daemon=True);thread.start();threads.append(thread)
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as lease:lease.bind(('127.0.0.1',0));udp=lease.getsockname()[1]
        config=f'''schema_version=1
[[domains]]
name="diag"
interface="{'lo0' if os.uname().sysname=='Darwin' else 'lo'}"
address="127.0.0.1"
'''
        for sid,listener in zip((4660,4661),listeners):
            config+=f'''[[remote_services]]
address="127.0.0.1"
domain="diag"
service_id={sid}
instance_id=1
major=1
tcp_port={listener.getsockname()[1]}
[[remote_services.methods]]
id=1
transport="tcp"
'''
        config+=f'''[[services]]
domain="diag"
service_id=4662
instance_id=1
major=1
udp_port={udp}
[[services.methods]]
id=1
transport="udp"
'''
        (out/'config.toml').write_text(config);path=str(pathlib.Path(tmp)/'ipc');log=(out/'console.log').open('w')
        env=dict(os.environ)
        if args.blocked_log:
            env['SOMEIPX_LOG']='debug'
            daemon_args=[str(ROOT/'target/debug/someipxd'),'--socket',path]
        else:
            log_cfg=out/'daemon-log.toml'
            log_cfg.write_text(f'schema_version = 1\n[logging]\nfile = "{out/"daemon.log"}"\n')
            daemon_args=[str(ROOT/'target/debug/someipxd'),'--socket',path,'--config',str(log_cfg)]
        daemon=subprocess.Popen(daemon_args,stdout=log,stderr=subprocess.PIPE if args.blocked_log else log,env=env);snapshots={};seq=0
        try:
            app=connect(path,daemon);sockets.append(app);session=request(app,None,1,{'Attach':{'name':'diagnostic-client','config':config}})['Attached']['session'];seq=1
            def command(value):
                nonlocal seq
                seq+=1;return request(app,session,seq,value)
            def key(sid):return dict(domain='diag',service_id=sid,instance_id=1,major=1)
            for sid in (4660,4661):command({'Use':{'service':key(sid)}})
            command({'RegisterMethod':{'service':key(4662),'method':1}});command({'Provide':{'service':key(4662)}})
            def snapshot():return command('Snapshot')['Snapshot']['value']
            def wait(predicate):
                end=time.monotonic()+5
                while time.monotonic()<end:
                    view=snapshot()
                    assert not failures,failures
                    if predicate(view):return view
                    time.sleep(.02)
                raise AssertionError(view)
            wait(lambda v:sum(s['discovered'] for s in v['objects']['services'])==3)
            def call(sid):
                response=command({'Call':{'service':key(sid),'method':1,'payload':[sid%251],'timeout_ms':2000,'fire_and_forget':False}})
                assert response['Response']['payload']==[sid%251]
            call(4660);call(4661)
            first=wait(lambda v:sum(c['role']=='outbound' and c['state']=='ready' for c in v['connections']['active'])==2)
            snapshots['before']=first;assert first['connections']['health']['status']=='healthy'
            roles={c['role'] for c in first['connections']['active']};assert {'ipc_listener','ipc_control','ipc_data','listener','outbound','static_control'}<=roles,roles
            for sid in (4660,4661):
                record=next(c for c in first['connections']['active'] if c['role']=='outbound' and c['services'][0]['service_id']==sid)
                assert record['local']==f'127.0.0.1:{connections[sid][0][1]}' and record['peer']==f'127.0.0.1:{listeners[sid-4660].getsockname()[1]}',record
            if args.blocked_log:
                for _ in range(10000):
                    view=snapshot()
                    if view['logging']['dropped']>0:break
                else:raise AssertionError('must fill OS log pipe and bounded logging queue')
                snapshots['blocked_log']=view
            reset.set()
            failed=wait(lambda v:v['connections']['health']['unresolved']==1);snapshots['failed']=failed
            assert failed['core_ready'] and failed['connections']['health']['status']=='degraded'
            affected=failed['connections']['health']['affected'];assert affected[0]['domain']=='diag' and {s['service_id'] for s in affected[0]['services']}=={4660},affected
            service=next(s for s in failed['objects']['services'] if s['service']['service_id']==4660)
            assert service['connection_health']=='degraded' and not service['transport_ready'],service
            call(4661) # Healthy association remains usable while the other is failed.
            time.sleep(.06);call(4660)
            recovered=wait(lambda v:v['connections']['metrics']['recoveries']==1);snapshots['recovered']=recovered
            metrics=recovered['connections']['metrics'];assert metrics['failure_events']==1 and metrics['recovery_total_ms']>=50,metrics
            assert recovered['connections']['health']['unresolved']==0 and len(connections[4660])==2 and len(connections[4661])==1,connections
            assert all(c['error_kind'] is None for c in recovered['connections']['active'] if c['state']=='ready')
            # Concurrent observers read the same cumulative process metrics, without altering them.
            # Snapshot concurrency is bounded across the daemon (OBSERVER_SLOTS = 2), so excess
            # concurrent requests may receive ResourceExhausted ("status busy") and retry cleanly.
            results=[]
            def observe(index):
                try:
                    observer=connect(path,daemon)
                    cs=request(observer,None,1,{'Attach':{'name':f'observer{index}','config':''}})['Attached']['session']
                    seq=2;completed=0
                    while completed<10:
                        send(observer,{'id':seq,'session':cs,'command':'Snapshot'})
                        while True:
                            m=recv(observer)
                            if 'Result' in m and m['Result']['id']==seq:
                                res=m['Result']['result']
                                break
                        seq+=1
                        if 'Err' in res:
                            err=res['Err']
                            assert err['code']=='ResourceExhausted' and err['message']=='status busy',m
                            time.sleep(.005)
                            continue
                        v=res['Ok']['Snapshot']['value']
                        assert v['connections']['metrics']['recoveries']==1
                        completed+=1
                    observer.close();results.append(True)
                except Exception as error:failures.append(repr(error))
            readers=[threading.Thread(target=observe,args=(i,)) for i in range(4)]
            start=time.monotonic_ns()
            for t in readers:t.start()
            for t in readers:t.join(8);assert not t.is_alive()
            assert len(results)==4 and not failures,failures
            snapshots['measurement']=dict(concurrent_readers=4,snapshots=40,elapsed_ns=time.monotonic_ns()-start,scope='includes IPC, attach and teardown; no Q01 throughput claim')
            app.close();sockets.remove(app)
            # A fresh observer sees released network associations and bounded history.
            observer=connect(path,daemon);sockets.append(observer)
            cs=request(observer,None,1,{'Attach':{'name':'cleanup','config':''}})['Attached']['session']
            end=time.monotonic()+5;seq=2
            while True:
                v=request(observer,cs,seq,'Snapshot')['Snapshot']['value'];seq+=1
                if not any(c['domain']=='diag' for c in v['connections']['active']):break
                assert time.monotonic()<end,v;time.sleep(.03)
            snapshots['released']=v
            assert v['connections']['health']['unresolved']==0
            print('PASS actual socket identities/listeners/IPC; isolated TCP RST; scoped health; one recovery + duration; unaffected peer; concurrent snapshots; withdrawal cleanup')
        finally:
            stopped.set();reset.set()
            for app in sockets:app.close()
            daemon.send_signal(signal.SIGINT)
            try:daemon.wait(timeout=8)
            except subprocess.TimeoutExpired:
                daemon.kill();daemon.wait();raise
            assert daemon.returncode==(1 if args.blocked_log else 0),daemon.returncode
            if daemon.stderr:
                (out/'blocked-stderr.log').write_bytes(daemon.stderr.read());daemon.stderr.close()
            log.close()
            if not args.blocked_log:
                events=[r['text'] for r in map(parse_record,(out/'daemon.log').read_text().splitlines()) if r['target']=='network.connection']
                peer=f"127.0.0.1:{listeners[0].getsockname()[1]}"
                assert any('failed id=' in e and peer in e and 'transport=tcp' in e for e in events),events
                assert any('recovered id=' in e and peer in e and 'elapsed_ms=' in e for e in events),events
            for listener in listeners:listener.close()
            for t in threads:t.join(1)
            with (out/'restart-daemon.log').open('w') as restart_log:
                restarted=subprocess.Popen([str(ROOT/'target/debug/someipxd'), '--socket',path],stdout=restart_log,stderr=restart_log)
                try:
                    observer=connect(path,restarted)
                    rs=request(observer,None,1,{'Attach':{'name':'restart-observer','config':''}})['Attached']['session']
                    fresh=request(observer,rs,2,'Snapshot')['Snapshot']['value'];observer.close()
                    assert fresh['connections']['metrics']['recoveries']==0 and fresh['connections']['metrics']['failure_events']==0 and fresh['connections']['metrics']['interface_recoveries']==0,fresh
                    snapshots['after_process_restart']=fresh
                finally:
                    restarted.send_signal(signal.SIGINT);restarted.wait(timeout=8)
            (out/'snapshots.json').write_text(json.dumps(snapshots,indent=2)+'\n');(out/'peer-connections.json').write_text(json.dumps(connections,indent=2)+'\n')
if __name__=='__main__':main()
