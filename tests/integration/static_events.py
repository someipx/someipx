#!/usr/bin/env python3
"""Static UDP delivery, dynamic endpoint precedence, and explicit SD peer replacement."""
import socket,tempfile,pathlib,subprocess,time,os
from network_smoke import ROOT,request,recv,port
key={'domain':'static','service_id':4660,'instance_id':1,'major':1}
source,endpoint=port(socket.SOCK_DGRAM),port(socket.SOCK_DGRAM)
common=f'''schema_version=1
[[domains]]
name="static"
interface="{'lo0' if os.uname().sysname=='Darwin' else 'lo'}"
address="127.0.0.1"
'''
service=f'''[[services]]
udp_port={source}
groups=[1]
domain="static"
service_id=4660
instance_id=1
major=1
STATIC
[[services.events]]
id=32769
transport="udp"
groups=[1]
[[services.events]]
id=32770
transport="udp"
groups=[1]
[[services.fields]]
name="value"
notifier=32770
'''
provider_config=common+service.replace('STATIC',f'static_subscribers=[{{group=1,endpoint="127.0.0.1:{endpoint}"}}]')
consumer_config=common+service.replace('STATIC',f'static_subscription={{groups=[1],local_endpoint="127.0.0.1:{endpoint}"}}').replace('[[services]]','[[remote_services]]\naddress="127.0.0.1"').replace('[[services.events]]','[[remote_services.events]]').replace('[[services.fields]]','[[remote_services.fields]]')
with tempfile.TemporaryDirectory(prefix='someipx-static-') as tmp:
 tmp=pathlib.Path(tmp);processes=[];apps=[];logs=[]
 try:
  for i,config in enumerate([provider_config,consumer_config]):
   cfg=tmp/f'{i}.toml';cfg.write_text(config);path=tmp/f'{i}.sock';log=open(tmp/f'{i}.log','w+');logs.append(log)
   p=subprocess.Popen([str(ROOT/'target/debug/someipxd'),'--log-console', '--socket',str(path),'--config',str(cfg)],stdout=log,stderr=log);processes.append(p)
   for _ in range(200):
    if path.exists():break
    assert p.poll() is None;time.sleep(.01)
   app=socket.socket(socket.AF_UNIX);app.settimeout(5);app.connect(str(path));apps.append(app)
  provider,consumer=apps
  ps=request(provider,None,1,{'Attach':{'name':'remote-field-provider','config':provider_config}})['Attached']['session']
  handle=request(provider,ps,2,{'RegisterEvent':{'service':key,'event':32769}})['Handle']['handle']
  field=request(provider,ps,3,{'RegisterField':{'service':key,'field':1,'getter':None,'setter':None,'notifier':32770,'initial':[42]}})['Handle']['handle']
  cs=request(consumer,None,1,{'Attach':{'name':'sd-field-consumer','config':consumer_config}})['Attached']['session']
  request(consumer,cs,2,{'Use':{'service':key}})
  sub=request(consumer,cs,3,{'Subscribe':{'service':key,'events':[32769,32770]}})['Handle']['handle']
  deadline=time.monotonic()+5
  while True:
   assert time.monotonic()<deadline
   if recv(consumer).get('Event',{}).get('Subscription',{}).get('state')=='Active':break
  request(provider,ps,4,{'Provide':{'service':key}})
  while True:
   assert time.monotonic()<deadline
   if recv(consumer).get('Event',{}).get('Notification',{}).get('payload')==[42]:break
  # A late application shares the established static relationship. Only its
  # known Field value is replayed; an ordinary Event has no stored initial.
  request(provider,ps,5,{'Publish':{'handle':handle,'payload':[17]}})
  while recv(consumer).get('Event',{}).get('Notification',{}).get('payload')!=[17]:pass
  late=socket.socket(socket.AF_UNIX);late.settimeout(2);late.connect(str(tmp/'1.sock'));apps.append(late)
  ls=request(late,None,1,{'Attach':{'name':'remote-late-consumer','config':consumer_config}})['Attached']['session']
  request(late,ls,2,{'Use':{'service':key}})
  late_sub=request(late,ls,3,{'Subscribe':{'service':key,'events':[32769,32770]}})['Handle']['handle']
  late.settimeout(.05);end=time.monotonic()+1;initial=[];active=[]
  while time.monotonic()<end:
   try:m=recv(late).get('Event',{})
   except socket.timeout:continue
   if 'Notification' in m:initial.append(m['Notification'])
   if m.get('Subscription',{}).get('state')=='Active':active.append(m['Subscription']['handle'])
  assert [(n['event'],n['payload']) for n in initial]==[(32770,[42])],initial
  assert active==[late_sub],active
  request(provider,ps,6,{'UpdateField':{'handle':field,'payload':[43],'notify':True}})
  for receiving in (consumer,late):
   receiving.settimeout(2)
   while True:
    n=recv(receiving).get('Event',{}).get('Notification')
    if n:assert n['event']==32770 and n['payload']==[43],n;break
  payload=bytes(i%251 for i in range(8192));request(provider,ps,7,{'Publish':{'handle':handle,'payload':list(payload)}})
  while True:
   assert time.monotonic()<deadline
   e=recv(consumer).get('Event',{}).get('Notification',{})
   if e:assert bytes(e['payload'])==payload;break
  request(consumer,cs,4,{'Release':{'handle':sub}})
  print('PASS static UDP subscription without SD / shared late Field42 and both43 / Event no replay / TP8192 / release')
 finally:
  for app in apps:app.close()
  for p in processes:p.terminate();p.wait(timeout=8)
  for log in logs:log.seek(0);print(log.read());log.close()

# Static delivery is only the fallback. A real SD peer replaces both the
# provider's business endpoint and its selected multicast destination.
import struct,threading
from discovery_smoke import packet
from sd_conformance import entry,endpoint as sd_endpoint
from sd_multicast import multicast_peer

def dynamic_overrides_static():
 control=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);control.bind(('127.0.0.1',0));control.settimeout(.05)
 sources=[]
 for _ in range(4):
  s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind(('127.0.0.1',0));s.setsockopt(socket.IPPROTO_IP,socket.IP_MULTICAST_IF,socket.inet_aton('127.0.0.1'));s.setsockopt(socket.IPPROTO_IP,socket.IP_MULTICAST_LOOP,1);sources.append(s)
 static_port,sd_port,mc1,mc2=(port(socket.SOCK_DGRAM) for _ in range(4))
 config=consumer_config.replace(f'udp_port={source}',f'udp_port={sources[0].getsockname()[1]}').replace(f'127.0.0.1:{endpoint}',f'127.0.0.1:{static_port}')
 config=config.replace('[[remote_services]]',f'''[domains.discovery]
local_port={sd_port}
target="239.255.43.74:{sd_port}"
[[remote_services]]''',1)
 target=('127.0.0.1',sd_port);lock=threading.Lock();sequence=0;stopped=threading.Event();failures=[]
 selected={'source':1,'group':('239.255.43.97',mc1),'offer':False,'accept':True}
 def emit(entries,options=b''):
  nonlocal sequence
  with lock:
   sequence+=1;control.sendto(packet(entries,options,session=sequence),target)
 def offer():
  emit(entry(1,count=1,ttl=30),sd_endpoint(sources[selected['source']].getsockname()[1]))
 def serve():
  try:
   while not stopped.is_set():
    try:b,_=control.recvfrom(65536)
    except socket.timeout:continue
    except OSError:
     if stopped.is_set():return
     raise
    size=struct.unpack('!I',b[20:24])[0]
    for at in range(24,24+size,16):
     if b[at]==0 and selected['offer']:offer()
     if b[at]==6 and int.from_bytes(b[at+9:at+12],'big'):
      group,mcport=selected['group'];accept=selected['accept']
      emit(entry(7,counter=b[at+13]&15,count=1 if accept else 0,ttl=3 if accept else 0),sd_endpoint(mcport,kind=0x14,ip=group) if accept else b'')
  except BaseException as e:failures.append(repr(e))
 thread=threading.Thread(target=serve);thread.start()
 def notification(payload):
  return struct.pack('!HHIHHBBBB',4660,32769,len(payload)+8,0,1,1,1,2,0)+payload
 with tempfile.TemporaryDirectory(prefix='someipx-static-dynamic-') as tmp:
  tmp=pathlib.Path(tmp);cfg=tmp/'config.toml';cfg.write_text(config);path=tmp/'sdk.sock';log=open(tmp/'daemon.log','w+');app=None
  p=subprocess.Popen([str(ROOT/'target/debug/someipxd'),'--log-console', '--socket',str(path),'--config',str(cfg)],stdout=log,stderr=log)
  try:
   from lifecycle_health import connect
   app=connect(str(path),p);app.settimeout(5)
   session=request(app,None,1,{'Attach':{'name':'static-and-dynamic','config':config}})['Attached']['session']
   request(app,session,2,{'Use':{'service':key}})
   request(app,session,3,{'Subscribe':{'service':key,'events':[32769]}})
   while recv(app).get('Event',{}).get('Subscription',{}).get('state')!='Active':pass
   def expect_payload(index,destination,payload):
    deadline=time.monotonic()+5;app.settimeout(.15)
    while time.monotonic()<deadline:
     sources[index].sendto(notification(payload),destination)
     try:
      # A subscription state change may precede delivery. Do not send a
      # duplicate while the first notification is still waiting on the data socket.
      while True:
       e=recv(app).get('Event',{})
       if 'Notification' in e:
        assert bytes(e['Notification']['payload'])==payload,e
        app.settimeout(5);return
     except socket.timeout:continue
    raise AssertionError(('notification missing',index,destination,payload,failures))
   def no_notification(index,destination):
    sources[index].sendto(notification(b'stale'),destination);app.settimeout(.2)
    try:
     while True:assert 'Notification' not in recv(app).get('Event',{}),'stale static/dynamic endpoint delivered'
    except socket.timeout:pass
    finally:app.settimeout(5)
   expect_payload(0,('127.0.0.1',static_port),b'static')
   selected['offer']=True;offer()
   expect_payload(1,selected['group'],b'dynamic-first')
   no_notification(0,('127.0.0.1',static_port))
   oldgroup=selected['group'];selected.update(source=2,group=('239.255.43.98',mc2));offer()
   expect_payload(2,selected['group'],b'dynamic-moved')
   no_notification(1,oldgroup)
   # A dynamic subscription rejection cannot restore static delivery behind
   # the peer's back; the live Offer remains authoritative.
   selected.update(source=3,accept=False);offer()
   deadline=time.monotonic()+5
   while True:
    assert time.monotonic()<deadline
    if recv(app).get('Event',{}).get('Subscription',{}).get('state')=='Rejected':break
   no_notification(0,('127.0.0.1',static_port))
   selected['accept']=True;offer()
   expect_payload(3,selected['group'],b'dynamic-recovered')
   assert not failures,failures
   print('PASS static fallback / SD business endpoint and multicast override / endpoint migration / NACK no static bypass / recovery',flush=True)
  finally:
   if app:app.close()
   p.terminate();p.wait(timeout=8);log.seek(0);print(log.read());log.close()
   stopped.set();control.close();thread.join(timeout=2)
   for s in sources:s.close()

dynamic_overrides_static()


def provider_static_sd_binding(output):
    """A declared SD peer supersedes only its own implicit subscriber row."""
    import json
    from lifecycle_health import connect
    from sd_conformance import option as sd_option, parse as sd_parse

    output.mkdir(parents=True)
    wire, results, sockets = [], [], []

    def udp():
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(('127.0.0.1', 0))
        sock.settimeout(.03)
        sockets.append(sock)
        return sock

    control, logical, unrelated_control = udp(), udp(), udp()
    sinks = {name: udp() for name in ['old', 'permanent', 'first', 'moved', 'unrelated']}
    sd_port, data_port = port(socket.SOCK_DGRAM), port(socket.SOCK_DGRAM)
    multicast = multicast_peer(group='239.255.43.74', port=sd_port)
    sockets.append(multicast)
    domain = f'''schema_version=1
[[domains]]
name="static-binding"
interface="{'lo0' if os.uname().sysname == 'Darwin' else 'lo'}"
address="127.0.0.1"
[domains.discovery]
local_port={sd_port}
target="239.255.43.74:{sd_port}"
[domains.discovery.offer]
initial_delay_min_ms=0
initial_delay_max_ms=0
cyclic_offer_ms=1000
'''
    configuration = domain + f'''[[services]]
domain="static-binding"
service_id=4660
instance_id=1
major=1
udp_port={data_port}
groups=[1]
static_subscribers=[
 {{group=1,endpoint="127.0.0.1:{sinks['old'].getsockname()[1]}",sd_peer="127.0.0.1:{logical.getsockname()[1]}"}},
 {{group=1,endpoint="127.0.0.1:{sinks['permanent'].getsockname()[1]}"}}
]
[[services.events]]
id=32769
transport="udp"
groups=[1]
'''
    service_key = dict(domain='static-binding', service_id=4660, instance_id=1, major=1)
    (output / 'config.toml').write_text(configuration)
    sd_sequence = 0

    def emit(entries, options=b'', physical=control):
        nonlocal sd_sequence
        sd_sequence += 1
        data = packet(entries, options, session=sd_sequence)
        physical.sendto(data, ('127.0.0.1', sd_port))
        wire.append(dict(direction='sent-SD', source=physical.getsockname(),
                         monotonic_ns=time.monotonic_ns(), hex=data.hex()))

    def reply(sock, predicate, timeout=3):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            sock.settimeout(max(.001, deadline-time.monotonic()))
            try:
                data, source = sock.recvfrom(65536)
            except socket.timeout:
                break
            wire.append(dict(direction='received-SD', source=source,
                             monotonic_ns=time.monotonic_ns(), hex=data.hex()))
            rows = sd_parse(data)
            if any(predicate(row) for row in rows):
                return rows
        raise AssertionError(('missing SD reply', predicate))

    def subscription(name, destination, ttl=3, bad=False, physical=control, associated=True):
        if associated:
            options = sd_endpoint(logical.getsockname()[1], kind=0x24)
            options += sd_option(0x7e, b'\0') if bad else sd_endpoint(sinks[destination].getsockname()[1])
            emit(entry(6, service=4660, counter=3, ttl=ttl, count=1, first=1), options, physical)
            response = logical
        else:
            emit(entry(6, service=4660, counter=4, ttl=ttl, count=1),
                 sd_endpoint(sinks[destination].getsockname()[1]), physical)
            response = physical
        if ttl:
            rows = reply(response, lambda row: row['kind'] == 7)
            assert [row['ttl'] for row in rows if row['kind'] == 7] == [0 if bad else ttl], rows
        else:
            time.sleep(.08)
        results.append(dict(case=name, accepted=bool(ttl and not bad)))

    # Keep the Unix socket path short independently of the log destination.
    with tempfile.TemporaryDirectory(prefix='sx-bs-') as ipc_temp, (output / 'daemon.log').open('w+') as log:
        ipc_path = str(pathlib.Path(ipc_temp)/'s')
        process = subprocess.Popen([str(ROOT/'target/debug/someipxd'), '--log-console', '--socket', ipc_path],
                                   stdout=log, stderr=log)
        base = provider = None
        try:
            base = connect(ipc_path, process)
            base_session = request(base, None, 1, {'Attach': dict(name='binding-domain', config=domain)})['Attached']['session']
            base_sequence = 1
            provider_sequence = 0

            def attach_provider(name):
                nonlocal provider, provider_sequence
                provider = connect(ipc_path, process)
                provider_sequence = 1
                session = request(provider, None, 1, {'Attach': dict(name=name, config=configuration)})['Attached']['session']
                return session

            provider_session = attach_provider('binding-provider')

            def command(command):
                nonlocal provider_sequence
                provider_sequence += 1
                return request(provider, provider_session, provider_sequence, command)

            def ready():
                # An Offer sent by this SD instance is the actual readiness barrier.
                reply(multicast, lambda row: row['kind'] == 1 and row['ttl'] > 0)

            event_handle = command({'RegisterEvent': dict(service=service_key, event=32769)})['Handle']['handle']
            provide_handle = command({'Provide': dict(service=service_key)})['Handle']['handle']
            ready()

            def collect(sock, seconds):
                end, values = time.monotonic()+seconds, []
                while time.monotonic() < end:
                    sock.settimeout(max(.001, end-time.monotonic()))
                    try:
                        data, source = sock.recvfrom(65536)
                    except socket.timeout:
                        break
                    wire.append(dict(direction='received-data', source=source,
                                     monotonic_ns=time.monotonic_ns(), hex=data.hex()))
                    assert source == ('127.0.0.1', data_port), source
                    assert data[:4] == struct.pack('!HH',4660,32769), data.hex()
                    values.append(list(data[16:]))
                return values

            def publish(value, expected):
                for sock in sinks.values():
                    collect(sock, .005)
                command({'Publish': dict(handle=event_handle, payload=[value])})
                actual = {name: collect(sock, .09) for name, sock in sinks.items()}
                wanted = {name: [[value]] if name in expected else [] for name in sinks}
                assert actual == wanted, (value, actual, wanted)
                results.append(dict(case=f'publication-{value}', recipients=sorted(expected)))

            publish(11, {'old','permanent'})
            subscription('unrelated-dynamic-client', 'unrelated', ttl=30,
                         physical=unrelated_control, associated=False)
            publish(12, {'old','permanent','unrelated'})
            subscription('invalid-matching-peer-does-not-override', 'first', bad=True)
            publish(13, {'old','permanent','unrelated'})
            subscription('first-matching-SD-endpoint-overrides-static', 'first', ttl=30)
            publish(14, {'first','permanent','unrelated'})
            # Change the physical source socket but preserve the advertised SD
            # endpoint; this must remain the same logical association.
            subscription('logical-peer-survives-physical-port-change', 'moved', ttl=30,
                         physical=unrelated_control)
            publish(15, {'moved','permanent','unrelated'})
            subscription('Stop-does-not-restore-static', 'moved', ttl=0)
            publish(16, {'permanent','unrelated'})
            subscription('short-TTL', 'first', ttl=1)
            publish(17, {'first','permanent','unrelated'})
            time.sleep(1.05)
            publish(18, {'permanent','unrelated'})
            subscription('later-NACK-does-not-restore-static', 'first', bad=True)
            publish(19, {'permanent','unrelated'})
            # Recover just the rejected client. Its neighbour never renews.
            subscription('NACKed-client-rejoins-same-group', 'first', ttl=30)
            publish(25, {'first','permanent','unrelated'})
            command({'Release': dict(handle=provide_handle)})
            reply(multicast, lambda row: row['kind'] == 1 and row['ttl'] == 0)
            provide_handle = command({'Provide': dict(service=service_key)})['Handle']['handle']
            ready()
            publish(20, {'permanent'})
            subscription('SD-can-establish-current-target-after-reprovide', 'moved', ttl=30)
            publish(21, {'moved','permanent'})
            # Removing the complete provider configuration starts a new static
            # row lifetime, even though the domain remains up in another app.
            provider.close(); provider = None
            reply(multicast, lambda row: row['kind'] == 1 and row['ttl'] == 0)
            deadline = time.monotonic()+5
            while True:
                base_sequence += 1
                snapshot = request(base, base_session, base_sequence, 'Snapshot')['Snapshot']['value']
                services = snapshot['diagnostics']['services']
                if not any(all(row[k] == value for k, value in service_key.items()) for row in services):
                    break
                assert time.monotonic() < deadline, snapshot
                time.sleep(.01)
            # The configuration commit precedes asynchronous descriptor cleanup.
            # Observe release of the old controlled endpoint before reserving it
            # for a new application; do not hide a cleanup leak with another port.
            deadline = time.monotonic()+5
            while True:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as released:
                    try:
                        released.bind(('127.0.0.1', data_port))
                        break
                    except OSError:
                        assert time.monotonic() < deadline, 'old provider endpoint was not released'
                time.sleep(.01)
            provider_session = attach_provider('binding-provider-fresh')
            event_handle = command({'RegisterEvent': dict(service=service_key, event=32769)})['Handle']['handle']
            command({'Provide': dict(service=service_key)})
            ready()
            publish(22, {'old','permanent'})
            print('PASS provider static SD identity / real port replacement / Stop TTL NACK no fallback / permanent peer preserved / configuration lifetime', flush=True)
        finally:
            if provider: provider.close()
            if base: base.close()
            process.terminate(); process.wait(timeout=8)
            for sock in sockets: sock.close()
            (output/'wire.json').write_text(json.dumps(wire, indent=2)+'\n')
            (output/'results.json').write_text(json.dumps(results, indent=2)+'\n')


import argparse
_arguments=argparse.ArgumentParser()
_arguments.add_argument('--output', type=pathlib.Path)
_options=_arguments.parse_args()
if _options.output:
    provider_static_sd_binding(_options.output.resolve())
else:
    with tempfile.TemporaryDirectory(prefix='sx-static-bind-') as _directory:
        provider_static_sd_binding(pathlib.Path(_directory)/'provider')
