#!/usr/bin/env python3
"""Independent valid multicast ACK whose local endpoint bind must fail."""
import argparse,errno,json,os,pathlib,signal,socket,struct,subprocess,tempfile,threading,time
from ipc import recv
from lifecycle_health import connect
from network_smoke import ROOT,request,port
from sd_conformance import entry,endpoint

def run(out):
    out.mkdir(parents=True);wire=[];results=[];events=[]
    control=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);control.bind(('127.0.0.1',0))
    group='239.255.43.23'
    # Reserve the actual group-bound receive address, not a wildcard port:
    # macOS may legally share a wildcard port with a distinct multicast bind.
    occupied=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);occupied.bind((group,0));busy=occupied.getsockname()[1]
    probe=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
    probe.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
    if hasattr(socket,'SO_REUSEPORT'):probe.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEPORT,1)
    try:probe.bind((group,busy));raise AssertionError('fixture did not reserve multicast port')
    except OSError as e:
        assert e.errno==errno.EADDRINUSE,e
        (out/'occupied.json').write_text(json.dumps(dict(port=busy,actual_errno=e.errno,expected_errno=errno.EADDRINUSE,reuse=False))+'\n')
    finally:probe.close()
    sd=port(socket.SOCK_DGRAM);iface='lo0' if os.uname().sysname=='Darwin' else 'lo'
    config=f'''schema_version=1
[[domains]]
name="resource"
interface="{iface}"
address="127.0.0.1"
[domains.discovery]
local_port={sd}
target="239.255.43.71:{sd}"
[[remote_services]]
address="127.0.0.1"
domain="resource"
service_id=4661
instance_id=1
major=1
udp_port={control.getsockname()[1]}
groups=[1,2]
[[remote_services.events]]
id=32769
transport="udp"
groups=[1]
[[remote_services.events]]
id=32770
transport="udp"
groups=[2]
[[remote_services.events]]
id=32771
transport="udp"
groups=[1,2]
'''
    (out/'config.toml').write_text(config);seq=0
    def emit(entries,options=b''):
        nonlocal seq
        seq+=1;body=b'\xc0\0\0\0'+struct.pack('!I',len(entries))+entries+struct.pack('!I',len(options))+options
        b=struct.pack('!HHIHHBBBB',65535,33024,len(body)+8,0,seq,1,1,2,0)+body
        control.sendto(b,('127.0.0.1',sd));wire.append(dict(direction='sent',monotonic_ns=time.monotonic_ns(),hex=b.hex()))
    def check(name,expected,actual):results.append(dict(case=name,expected=expected,actual=actual,passed=expected==actual))
    with tempfile.TemporaryDirectory(prefix='sx-ack-resource-') as tmp,(out/'daemon.log').open('w') as log:
        daemon=subprocess.Popen([str(ROOT/'target/debug/someipxd'),'--log-console', '--socket',tmp+'/ipc'],stdout=log,stderr=log)
        app=None;stop=threading.Event();thread=None
        try:
            app=connect(tmp+'/ipc',daemon);s=request(app,None,1,{'Attach':dict(name='resource-consumer',config=config)})['Attached']['session']
            key=dict(domain='resource',service_id=4661,instance_id=1,major=1);request(app,s,2,{'Use':dict(service=key)})
            handles={}
            for n,event in enumerate([32769,32770,32771],3):handles[event]=request(app,s,n,{'Subscribe':dict(service=key,events=[event])})['Handle']['handle']
            app.settimeout(.05)
            def observe():
                try:
                    while not stop.is_set():
                        try:m=recv(app)
                        except socket.timeout:continue
                        events.append(m)
                except (OSError,EOFError):pass
            thread=threading.Thread(target=observe,daemon=True);thread.start()
            emit(entry(1,service=4661,count=1,ttl=10),endpoint(control.getsockname()[1]))
            counters={};destination=None;end=time.monotonic()+3
            while len(counters)<2 and time.monotonic()<end:
                control.settimeout(.5);b,peer=control.recvfrom(65536);wire.append(dict(direction='received',peer=peer,hex=b.hex()))
                if len(b)<44:continue
                length=struct.unpack('!I',b[20:24])[0]
                for p in range(24,24+length,16):
                    if b[p]==6 and int.from_bytes(b[p+9:p+12],'big')>0:
                        counters[int.from_bytes(b[p+14:p+16],'big')]=b[p+13]&15
                        option_start=28+length;destination=(socket.inet_ntoa(b[option_start+4:option_start+8]),int.from_bytes(b[option_start+10:option_start+12],'big'))
            assert len(counters)==2 and destination,(counters,wire)
            emit(entry(7,service=4661,counter=counters[1],eventgroup=1))
            time.sleep(.1)
            emit(entry(7,service=4661,counter=counters[2],eventgroup=2,count=1),endpoint(busy,kind=0x14,ip=group))
            end=time.monotonic()+2
            def state(event):
                values=[m['Event']['Subscription']['state'] for m in events if m.get('Event',{}).get('Subscription',{}).get('handle')==handles[event]]
                return values[-1] if values else None
            while state(32770)!='Rejected' and time.monotonic()<end:time.sleep(.01)
            check('resource-failed-group-rejected','Rejected',state(32770))
            view=json.loads(subprocess.check_output([str(ROOT/'target/debug/someipxctl'),'--socket',tmp+'/ipc']))['Ok']['Snapshot']['value']
            reasons=[f['details'] for f in view['recent_failures'] if f['kind']=='subscription_failures']
            assert any(r['stage']=='multicast_setup' and r['error']=='AddrInUse' and r['group']==2 and r['service']['service_id']==4661 for r in reasons), reasons
            check('other-confirmed-group-remains-active','Active',state(32769))
            check('shared-event-keeps-confirmed-alternative','Active',state(32771))
            for event in [32769,32771]:
                b=struct.pack('!HHIHHBBBB',4661,event,9,0,1,1,1,2,0)+b'\x2a'
                control.sendto(b,destination);wire.append(dict(direction='sent-notification',target=destination,hex=b.hex()))
            time.sleep(.15)
            delivered=sorted(m['Event']['Notification']['event'] for m in events if 'Notification' in m.get('Event',{}))
            check('unaffected-event-delivery',[32769,32771],delivered)
            assert all(r['passed'] for r in results),[r for r in results if not r['passed']]
        finally:
            stop.set()
            if app:app.close()
            if thread:thread.join(timeout=1)
            control.close();occupied.close();daemon.send_signal(signal.SIGINT);daemon.wait(timeout=8)
            for name,value in [('wire',wire),('results',results),('application',events)]: (out/(name+'.json')).write_text(json.dumps(value,indent=2)+'\n')
            assert daemon.returncode==0,daemon.returncode
    print('PASS four independent ACK local-resource/other-group/shared-event cells')
def main():
    p=argparse.ArgumentParser();p.add_argument('--output',type=pathlib.Path);args=p.parse_args()
    if args.output:run(args.output.resolve())
    else:
        with tempfile.TemporaryDirectory(prefix='sx-resource-evidence-') as tmp:run(pathlib.Path(tmp)/'run')
if __name__=='__main__':main()
