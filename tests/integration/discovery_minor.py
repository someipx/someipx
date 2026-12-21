#!/usr/bin/env python3
"""Independent SD bytes + public C SDK: actual minor, compatibility and token revocation."""
import argparse, ctypes as C, json, os, pathlib, signal, socket, struct, subprocess, tempfile, threading, time
from network_smoke import ROOT
from discovery_smoke import packet, entry, option
from sd_multicast import multicast_peer, unicast_peer, sd_endpoint

class Service(C.Structure):
    _fields_=[('service_id',C.c_uint16),('instance_id',C.c_uint16),('major',C.c_uint8),('minor',C.c_uint32)]
class Match(C.Structure):
    _fields_=[('service_id',C.c_uint16),('instance_id',C.c_uint16),('major',C.c_uint8),('instance_is_any',C.c_uint8),('minor_match',C.c_int),('minor',C.c_uint32),('domain',C.c_void_p),('domain_len',C.c_size_t)]
class Availability(C.Structure):
    _fields_=[('kind',C.c_int),('service',Service),('token',C.c_void_p),('error',C.c_int)]
class E2eStatus(C.Structure):
    _fields_=[('profile',C.c_int),('state',C.c_int)]
class Result(C.Structure):
    _fields_=[('e2e',E2eStatus),('request_id',C.c_uint64),('context',C.c_uint64),('kind',C.c_int),('response_kind',C.c_int),('return_code',C.c_int),('error',C.c_int),('data',C.c_void_p),('length',C.c_size_t)]
COMPLETION=C.CFUNCTYPE(None,C.c_void_p,C.POINTER(Result))
CALLBACK=C.CFUNCTYPE(None,C.c_void_p,C.POINTER(Availability))

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--output',type=pathlib.Path);args=parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='sx-minor-') as tmp:
        out=args.output.resolve() if args.output else pathlib.Path(tmp)
        out.mkdir(parents=True,exist_ok=True)
        multicast=multicast_peer(group='239.255.43.79');target_port=multicast.getsockname()[1]
        with unicast_peer(exclude_ports=(target_port,)) as local:
            sd=local.getsockname()[1]
        peer=unicast_peer(exclude_ports=(sd,));peer.settimeout(2)
        data=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);data.bind(('127.0.0.1',0));data.settimeout(2)
        interface='lo0' if os.uname().sysname=='Darwin' else 'lo'
        config=f'''schema_version=1
[[domains]]
name="minor"
interface="{interface}"
address="127.0.0.1"
[domains.discovery]
local_port={sd}
target="239.255.43.79:{target_port}"
[domains.discovery.find]
initial_delay_min_ms=0
initial_delay_max_ms=0
repetition_base_ms=20
repetitions=3
[[remote_services]]
domain="minor"
service_id=4660
instance_id=1
major=1
minor=2
# Shared interface hints: only the UDP method is required, and its real port comes from the Offer.
udp_port=1
tcp_port=2
[[remote_services.methods]]
id=1
transport="udp"
'''
        (out/'config.toml').write_text(config)
        lib=C.CDLL(str(ROOT/('target/debug/libsomeipx_sdk_c.dylib' if os.uname().sysname=='Darwin' else 'target/debug/libsomeipx_sdk_c.so')))
        lib.sx_app_connect.argtypes=[C.c_char_p,C.c_size_t,C.c_char_p,C.c_size_t,C.c_char_p,C.c_size_t,C.POINTER(C.c_void_p)]
        lib.sx_app_watch_service.argtypes=[C.c_void_p,Match,CALLBACK,C.c_void_p,C.POINTER(C.c_uint64)]
        lib.sx_app_retain_service_token.argtypes=[C.c_void_p,C.c_void_p,C.POINTER(C.c_void_p)]
        lib.sx_app_release_service.argtypes=[C.c_void_p,C.c_void_p]
        lib.sx_app_stop_watch_service.argtypes=[C.c_void_p,C.c_uint64]
        lib.sx_app_deinit.argtypes=[C.c_void_p]
        lib.sx_app_call_with.argtypes=[C.c_void_p,C.c_void_p,C.c_uint16,C.c_char_p,C.c_size_t,C.c_uint64,C.c_uint64,C.c_void_p,C.c_void_p,C.POINTER(C.c_uint64)]
        app=C.c_void_p();callbacks=[];events=[];tokens=[];watches=[];wire=[];lock=threading.Lock();errors=[]
        path=str(pathlib.Path(tmp)/'ipc');log=(out/'daemon.log').open('w')
        daemon=subprocess.Popen([str(ROOT/'target/debug/someipxd'),'--log-console', '--socket',path],stdout=log,stderr=log)
        try:
            for _ in range(300):
                assert daemon.poll() is None
                try:
                    with socket.socket(socket.AF_UNIX) as s:s.connect(path)
                    break
                except (FileNotFoundError,ConnectionRefusedError):time.sleep(.01)
            text=config.encode();name=b'minor-public';p=path.encode()
            assert lib.sx_app_connect(p,len(p),name,len(name),text,len(text),C.byref(app))==0
            for label,kind,value in [('any',1,0),('exact3',0,3),('atleast3',2,3),('exact1',0,1)]:
                @CALLBACK
                def changed(_,notice,label=label):
                    try:
                        n=notice.contents
                        token=C.c_void_p()
                        if n.kind==0:
                            assert lib.sx_app_retain_service_token(app,n.token,C.byref(token))==0
                        with lock:
                            events.append(dict(label=label,kind=n.kind,minor=n.service.minor,error=n.error,time_ns=time.monotonic_ns()))
                            if token.value:tokens.append((label,n.service.minor,token))
                    except Exception as error:errors.append(repr(error))
                callbacks.append(changed);watch=C.c_uint64()
                rc=lib.sx_app_watch_service(app,Match(4660,1,1,0,kind,value,None,0),changed,None,C.byref(watch))
                assert rc==0,(label,'public watch rejected before any real Offer',rc)
                watches.append(watch.value)
            # Observe an actual Find before feeding Offers. Client uses wildcard minor
            # because the provider must answer exact Find minor, not minimum matching.
            while True:
                b,source=multicast.recvfrom(65536)
                if len(b)>=40 and b[24]==0:
                    assert source[1] == sd, source
                    assert b[36:40]==b'\xff'*4,b.hex();break
            def offer(minor,ttl=3,instance=1,source=peer,options_override=None):
                e=bytearray(entry(1,ttl=ttl,count=1));e[6:8]=struct.pack('!H',instance);e[12:16]=struct.pack('!I',minor)
                # A known but unused TCP endpoint at a different address must not
                # capture this UDP-only interface's route (PRS_SOMEIPSD_00130).
                options=option(data.getsockname()[1])
                if minor in (3,4):
                    e[3]=0x20
                    options=struct.pack('!HBB4sBBH',9,4,0,socket.inet_aton('127.0.0.2'),0,6,9)+options
                if options_override is not None:
                    e[3]=0x10
                    options=options_override
                e[1]=1
                b=packet(bytes(e),sd_endpoint(source)+options,session=len(wire)+1)
                source.sendto(b,('127.0.0.1',sd));wire.append(dict(minor=minor,ttl=ttl,instance=instance,hex=b.hex(),time_ns=time.monotonic_ns()))
            def wait(predicate, timeout=3):
                end=time.monotonic()+timeout
                while time.monotonic()<end:
                    assert not errors,errors
                    with lock:
                        if predicate(events):return
                    time.sleep(.01)
                raise AssertionError(events)
            def available_since(index):
                with lock:return {(e['label'],e['minor']) for e in events[index:] if e['kind']==0}
            # Incompatible (lower than declared minimum) and undeclared instance
            # must not grant callable tokens, even with Any.
            offer(1);offer(9,instance=2);time.sleep(.25)
            assert not available_since(0),events
            # Required UDP is missing: a TCP-only or unsupported IPv6-only
            # Offer must not grant availability or commit discovery state.
            tcp_only=struct.pack('!HBB4sBBH',9,4,0,socket.inet_aton('127.0.0.1'),0,6,30501)
            ipv6_only=struct.pack('!HBB16sBBH',21,6,0,socket.inet_pton(socket.AF_INET6,'::1'),0,17,30502)
            for bad_options in [tcp_only,ipv6_only]:
                offer(3,options_override=bad_options);time.sleep(.12)
                assert not available_since(0),events
            # Use maps the interface minimum to an explicit ANY SD selector.
            # A first higher version is valid; a later downgrade must invalidate
            # the old route/tokens immediately, not after their old Offer TTL.
            first=len(events);offer(3)
            wait(lambda es:{('any',3),('exact3',3),('atleast3',3)}<={(e['label'],e['minor']) for e in es[first:] if e['kind']==0})
            first_token=next(t for label,minor,t in tokens if label=='any' and minor==3)
            downgrade=len(events);offer(1)
            wait(lambda es:{('any',3),('exact3',3),('atleast3',3)}<={(e['label'],e['minor']) for e in es[downgrade:] if e['kind']==1})
            assert not available_since(downgrade),events[downgrade:]
            rejected=C.c_uint64()
            assert lib.sx_app_call_with(app,first_token,1,b'stale',5,500,0,None,None,C.byref(rejected))==-8
            for minor,expected in [(2,{('any',2)}),(3,{('any',3),('exact3',3),('atleast3',3)}),(4,{('any',4),('atleast3',4)})]:
                index=len(events);offer(minor)
                wait(lambda es:expected<={(e['label'],e['minor']) for e in es[index:] if e['kind']==0})
                time.sleep(.08);assert available_since(index)==expected,events[index:]
                # Repeated identical Offer only refreshes TTL; no duplicate grants.
                index=len(events);offer(minor);time.sleep(.12);assert not available_since(index),events[index:]
            completions=[]
            @COMPLETION
            def completed(_,value):
                r=value.contents
                if (r.e2e.profile,r.e2e.state)!=(0,0):
                    errors.append('unexpected E2E protection on plain method');return
                completions.append((r.kind,r.response_kind,r.return_code,r.error,C.string_at(r.data,r.length)))
            current=next(t for label,minor,t in tokens if label=='any' and minor==4)
            request_id=C.c_uint64()
            assert lib.sx_app_call_with(app,current,1,b'current',7,1500,99,C.cast(completed,C.c_void_p),None,C.byref(request_id))==0
            request_bytes,target=data.recvfrom(1500)
            assert request_bytes[12:16]==bytes([1,1,0,0]) and request_bytes[16:]==b'current'
            response=bytearray(request_bytes);response[14]=128;data.sendto(response,target)
            wait(lambda _:bool(completions))
            assert completions==[(1,0,0,0,b'current')],completions
            # SDK result preserves ordinary nonzero RESPONSE versus explicit ERROR.
            for wire_kind, business_kind in [(0x80,0),(0x81,1)]:
                before=len(completions)
                assert lib.sx_app_call_with(app,current,1,b'kind',4,1500,100+before,C.cast(completed,C.c_void_p),None,C.byref(request_id))==0
                request_bytes,target=data.recvfrom(1500)
                response=bytearray(request_bytes);response[14]=wire_kind;response[15]=0x22;data.sendto(response,target)
                wait(lambda _:len(completions)>before)
                assert completions[-1]==(1,business_kind,0x22,0,b'kind'),completions[-1]
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as competitor:
                competitor.bind(('127.0.0.1',0));index=len(events);offer(8,source=competitor)
                time.sleep(.15);assert not available_since(index),events[index:]
            # Tokens from earlier actual minors are stale, including retained aliases.
            old=next(t for label,minor,t in tokens if label=='any' and minor==2)
            request=C.c_uint64()
            assert lib.sx_app_call_with(app,old,1,b'x',1,500,0,None,None,C.byref(request))==-8
            index=len(events);offer(4,ttl=0)
            wait(lambda es:any(e['label']=='any' and e['kind']==1 and e['minor']==4 for e in es[index:]))
            index=len(events);offer(3)
            wait(lambda es:any(e['label']=='exact3' and e['kind']==0 and e['minor']==3 for e in es[index:]))
            # Replace a finite lifetime before it expires. Observe beyond the
            # old 3 s deadline, then withdraw and let a new finite Offer expire.
            index=len(events);offer(3,ttl=0xffffff);time.sleep(3.25)
            assert not [e for e in events[index:] if e['kind'] in (0,1)], events[index:]
            offer(3,ttl=0)
            wait(lambda es:any(e['label']=='exact3' and e['kind']==1 for e in es[index:]))
            index=len(events);started=time.monotonic();offer(3,ttl=3)
            wait(lambda es:any(e['label']=='exact3' and e['kind']==0 for e in es[index:]))
            wait(lambda es:any(e['label']=='exact3' and e['kind']==1 for e in es[index:]),timeout=4)
            assert time.monotonic()-started>=3
            assert not errors,errors
            assert 'non-standard SD port configuration' in (out/'daemon.log').read_text()
            for event in events:
                if event['kind'] in (0,1):
                    if event['label']=='exact3':assert event['minor']==3,('nonmatching unavailable metadata',event)
                    if event['label']=='atleast3':assert event['minor']>=3,('nonmatching unavailable metadata',event)
                    if event['label']=='exact1':assert event['minor']==1,('nonmatching unavailable metadata',event)
            print('PASS public C/Rust discovery: config minimum2; actual1/2/3/4; Exact/AtLeast/Any; repeated Offers; minor replacement; StopOffer; stale token; undeclared-instance gate')
        finally:
            if app.value:
                for watch in watches:lib.sx_app_stop_watch_service(app,watch)
                for _,_,token in tokens:lib.sx_app_release_service(app,token)
                assert lib.sx_app_deinit(app)==0
            daemon.send_signal(signal.SIGINT);daemon.wait(timeout=8);log.close();peer.close();multicast.close();data.close()
            (out/'events.json').write_text(json.dumps(events,indent=2)+'\n');(out/'wire.json').write_text(json.dumps(wire,indent=2)+'\n')
if __name__=='__main__':main()
