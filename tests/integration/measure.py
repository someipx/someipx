#!/usr/bin/env python3
"""Reproducible local IPC RTT/lifecycle baseline; not a protocol-stack comparison."""
import argparse, json, pathlib, platform, os, socket, subprocess, tempfile, threading, time, signal
from network_smoke import ROOT,request,recv,send

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--samples',type=int,default=1000);parser.add_argument('--cycles',type=int,default=100);parser.add_argument('--output',type=pathlib.Path,required=True);a=parser.parse_args()
    assert 10<=a.samples<=1000000 and 1<=a.cycles<=100000
    rows=[];key={'domain':'measure','service_id':4660,'instance_id':1,'major':1}
    with tempfile.TemporaryDirectory(prefix='sx-measure-') as tmp:
        path=str(pathlib.Path(tmp)/'sdk.sock');log=open(pathlib.Path(tmp)/'log','w+')
        p=subprocess.Popen([str(ROOT/'target/release/someipxd'),'--log-console', '--socket',path,'--allow-unconfigured'],stderr=log)
        def connect(name):
            s=socket.socket(socket.AF_UNIX);s.settimeout(10);s.connect(path);return s,request(s,None,1,{'Attach':{'name':name,'config':''}})['Attached']['session']
        def resources():
            fields=subprocess.check_output(['ps','-o','rss=,%cpu=','-p',str(p.pid)],text=True).split();return {'rss_kib':int(fields[0]),'cpu_percent_ps':float(fields[1])}
        try:
            for _ in range(200):
                if os.path.exists(path):break
                assert p.poll() is None;time.sleep(.01)
            provider,session=connect('provider');request(provider,session,2,{'RegisterMethod':{'service':key,'method':1}});request(provider,session,3,{'Provide':{'service':key}})
            def handler():
                seq=4
                try:
                    while True:
                        m=recv(provider);v=m.get('Event',{}).get('Invocation')
                        if v:send(provider,{'id':seq,'session':session,'command':{'Reply':{'token':v['token'],'message_type':128,'return_code':0,'payload':v['payload']}}});seq+=1
                except (OSError,EOFError):pass
            threading.Thread(target=handler,daemon=True).start()
            consumer,cs=connect('consumer');request(consumer,cs,2,{'Use':{'service':key}});seq=3
            baseline=resources()
            for size in (0,64,1400,65536):
                samples=[];payload=list(bytes(i%251 for i in range(size)));start=time.perf_counter()
                for i in range(a.samples+20):
                    t=time.perf_counter_ns();result=request(consumer,cs,seq,{'Call':{'service':key,'method':1,'payload':payload,'timeout_ms':5000,'fire_and_forget':False}});seq+=1
                    assert result['Response']['payload']==payload
                    if i>=20:samples.append((time.perf_counter_ns()-t)/1000)
                elapsed=time.perf_counter()-start;samples.sort()
                rows.append({'payload_bytes':size,'samples':len(samples),'warmup':20,'p50_us':samples[len(samples)//2],'p95_us':samples[int(len(samples)*.95)],'p99_us':samples[int(len(samples)*.99)],'calls_per_second_including_warmup':(a.samples+20)/elapsed,'errors':0,**resources()})
            consumer.close();provider.close()
            for i in range(a.cycles):
                s,ss=connect('cycle-'+str(i));request(s,ss,2,'Snapshot');request(s,ss,3,'Close');s.close()
            time.sleep(.1);observer,ss=connect('observer');snapshot=request(observer,ss,2,'Snapshot');observer.close()
            report={'timestamp_utc':time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()),'os':platform.platform(),'machine':platform.machine(),'cpu_model':subprocess.check_output(['sysctl','-n','machdep.cpu.brand_string'],text=True).strip() if platform.system()=='Darwin' else platform.processor(),'logical_cpus':os.cpu_count(),'python':platform.python_version(),'build':'release','transport':'authenticated binary dual-lane Unix IPC; Python provider/consumer included','limits':'Sequential RTT; loopback only; no external stack comparison; ps CPU is lifetime average; not Q01/Q02/Q03 acceptance','baseline':baseline,'measurements':rows,'lifecycle_cycles':a.cycles,'after':resources(),'final_snapshot':snapshot}
            a.output.parent.mkdir(parents=True,exist_ok=True);a.output.write_text(json.dumps(report,indent=2)+'\n');print(a.output)
        finally:
            p.send_signal(signal.SIGINT);p.wait(timeout=10)
if __name__=='__main__':main()
