#!/usr/bin/env python3
"""IPv6 multicast SD endpoint options and complete UDP notification payloads."""
import pathlib,tempfile,subprocess,socket,time,os
from network_smoke import ROOT,request,recv,send
from lifecycle_health import connect
from sd_multicast import ipv6_test_network, multicast_peer

INTERFACE, LOCAL = ipv6_test_network()
INDEX=socket.if_nametoindex(INTERFACE)

def port(kind, address):
 with socket.socket(socket.AF_INET6,kind) as s:
  s.bind((address,0,0,INDEX if address.startswith('fe80:') else 0));return s.getsockname()[1]

OPENSSL=os.environ.get('OPENSSL_CLI','/opt/homebrew/opt/openssl@3/bin/openssl' if os.uname().sysname=='Darwin' else 'openssl')
# Keep the longest case socket and its .status companion below macOS SUN_LEN.
with tempfile.TemporaryDirectory(prefix='sx-ipv6-') as tmp:
 tmp=pathlib.Path(tmp);cert=tmp/'cert';key=tmp/'key'
 subprocess.run([OPENSSL,'req','-x509','-newkey','rsa:2048','-nodes','-keyout',str(key),'-out',str(cert),'-days','1','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost'],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
 cases=[(LOCAL,'unicast','udp'),(LOCAL,'multicast','udp')]
 cases += [('fe80::1','unicast',t) for t in ('udp','tcp','tls','dtls')] + [('fe80::1','multicast','udp')]
 cases=[(*c,'subscription-first') for c in cases]
 cases += [('fe80::1','unicast',t,'method-first') for t in ('udp','tcp','tls','dtls')]
 for case,(address,mode,transport,order) in enumerate(cases):
  consumer_address='fe80::1' if address==LOCAL else LOCAL
  # Both are assigned to the test interface. A failed real bind is a
  # topology error, never a reason to invent an address or pretend it is online.
  port(socket.SOCK_DGRAM,consumer_address)
  sd=port(socket.SOCK_DGRAM,address);group='ff02::115'
  observer=multicast_peer(ip=address,group=group,port=sd,interface=INTERFACE)
  data=port(socket.SOCK_STREAM if transport in ('tcp','tls') else socket.SOCK_DGRAM,address)
  common=f'''schema_version=1
[[domains]]
name="secure"
interface="{INTERFACE}"
address="LOCAL_ADDRESS"
[domains.discovery]
local_port={sd}
target="[{group}]:{sd}"
[domains.discovery.offer]
cyclic_offer_ms=100
[[security_profiles]]
name="test"
trust_file="{cert}"
certificate_file="{cert}"
private_key_file="{key}"
server_name="localhost"
'''
  service=f'''[[services]]
security="test"
{'tcp_port' if transport in ('tcp','tls') else 'udp_port'}={data}
groups=[1]
domain="secure"
service_id=4660
instance_id=1
major=1
[[services.methods]]
id=1
transport="{transport}"
[[services.events]]
id=32769
transport="{transport}"
groups=[1]
[[services.events]]
id=32770
transport="{transport}"
groups=[1]
[[services.fields]]
name="value"
notifier=32770
'''
  provider_service = service
  if mode == 'multicast':
   multicast_port=port(socket.SOCK_DGRAM,address)
   provider_service=service.replace('groups=[1]\ndomain=', f'multicast_groups=[{{group=1,endpoint="[ff02::114]:{multicast_port}"}}]\ngroups=[1]\ndomain=', 1)
  provider_config=common.replace('LOCAL_ADDRESS',address)+provider_service
  consumer_config=common.replace('LOCAL_ADDRESS',consumer_address)+service.replace('[[services]]','[[remote_services]]').replace('[[services.methods]]','[[remote_services.methods]]').replace('[[services.events]]','[[remote_services.events]]').replace('[[services.fields]]','[[remote_services.fields]]')
  procs=[];apps=[];logs=[]
  try:
   for i,config in enumerate([provider_config,consumer_config]):
    path=tmp/f'{case}-{transport}-{mode}-{i}.sock';cfg=tmp/f'{case}-{transport}-{mode}-{i}.toml';cfg.write_text(config);log=open(tmp/f'{case}-{transport}-{mode}-{i}.log','w+');logs.append(log)
    p=subprocess.Popen([str(ROOT/'target/debug/someipxd'), '--socket',str(path),'--config',str(cfg)],stdout=log,stderr=log);procs.append(p)
    for _ in range(200):
     if path.exists():break
     assert p.poll() is None;time.sleep(.01)
    app=connect(str(path),p);app.settimeout(12);apps.append(app)
   provider,consumer=apps
   service_key={'domain':'secure','service_id':4660,'instance_id':1,'major':1}
   ps=request(provider,None,1,{'Attach':{'name':'provider','config':provider_config}})['Attached']['session']
   handle=request(provider,ps,2,{'RegisterEvent':{'service':service_key,'event':32769}})['Handle']['handle']
   request(provider,ps,3,{'RegisterField':{'service':service_key,'field':1,'getter':None,'setter':None,'notifier':32770,'initial':[42]}})
   request(provider,ps,7,{'RegisterMethod':{'service':service_key,'method':1}})
   request(provider,ps,4,{'Provide':{'service':service_key}})
   # The actual multicast packet must retain the provider's configured source.
   deadline=time.monotonic()+3
   while True:
    assert time.monotonic()<deadline
    try:
     datagram,source=observer.recvfrom(65536)
    except socket.timeout as error:
     view=request(provider,ps,8,'Snapshot')['Snapshot']['value']
     raise AssertionError(f'no Offer from {address}%{INTERFACE} to [{group}]:{sd}: '
                          f"SD={view['diagnostics'].get('sd')}, services={view['objects']['services']}") from error
    if len(datagram)>30 and datagram[24]==1 and datagram[28:30]==b'\x12\x34':
     assert source[0].split('%')[0]==address and source[1]==sd,source
     if address.startswith('fe80:'):assert source[3]==INDEX,source
     break
   cs=request(consumer,None,1,{'Attach':{'name':'consumer','config':consumer_config}})['Attached']['session']
   use=request(consumer,cs,3,{'Use':{'service':service_key}})['Handle']['handle']
   snapshot_sequence=[1000]
   def snapshot(app,session):
    snapshot_sequence[0]+=1
    return request(app,session,snapshot_sequence[0],'Snapshot')['Snapshot']['value']
   def rpc(seq):
    deadline=time.monotonic()+4
    while True:
     view=snapshot(consumer,cs)
     if any(s['service']==service_key and s['providers'] for s in view['objects']['services']):break
     assert time.monotonic()<deadline,view['objects']['services'];time.sleep(.02)
    payload=list(b'IPv6 shared association')
    send(consumer,{'id':seq,'session':cs,'command':{'Call':{'service':service_key,'method':1,'payload':payload,'timeout_ms':4000,'fire_and_forget':False}}})
    while True:
     invocation=recv(provider).get('Event',{}).get('Invocation')
     if invocation:break
    assert invocation['payload']==payload
    request(provider,ps,seq+200,{'Reply':{'token':invocation['token'],'message_type':128,'return_code':0,'payload':payload}})
    while True:
     result=recv(consumer).get('Result',{})
     if result.get('id')==seq:
      assert result['result']['Ok']['Response']['payload']==payload,result;break
    return invocation['context']['origin']['Network']['peer']
   first_peer=rpc(40) if order=='method-first' else None
   sub=request(consumer,cs,4,{'Subscribe':{'service':service_key,'events':[32769,32770]}})['Handle']['handle']
   active=False;initial=False
   deadline=time.monotonic()+10
   while not(active and initial):
    assert time.monotonic()<deadline,(transport,active,initial)
    e=recv(consumer).get('Event',{})
    active=active or e.get('Subscription',{}).get('state')=='Active'
    initial=initial or e.get('Notification',{}).get('payload')==[42]
   peer=rpc(50)
   assert peer[1:peer.index(']')].split('%')[0]==consumer_address,(consumer_address,peer)
   if first_peer is not None:assert first_peer==peer,(first_peer,peer)
   view=snapshot(consumer,cs)
   associations=[c for c in view['connections']['active'] if c['role']=='outbound' and c['transport']==transport]
   assert len(associations)==1 and associations[0]['local']==peer,associations
   shared_local=associations[0]['local']
   server=snapshot(provider,ps)['connections']
   if transport in ('udp','dtls'):
    listeners=[c for c in server['active'] if c['role']=='listener' and c['transport']==transport]
    assert listeners,server
    sockets=associations+listeners
    if mode=='multicast':
     groups=[c for c in view['connections']['active'] if c['role']=='event_multicast']
     assert groups,view['connections']
     sockets+=groups
    for endpoint in sockets:
     assert endpoint['udp_buffers']['receive_actual_bytes']>0 and 'udp_socket_drops' in endpoint,endpoint
   if transport in ('tcp','tls','dtls'):
    accepted=[c for c in server['active']+server['recent_closed'] if c['role']=='inbound' and c['transport']==transport]
    assert len(accepted)==1 and accepted[0]['peer']==peer,accepted
    if transport=='dtls':assert accepted[0]['udp_buffers']['send_actual_bytes']>0,accepted
   payload=bytes(i%251 for i in range(65536));request(provider,ps,5,{'Publish':{'handle':handle,'payload':list(payload)}})
   deadline=time.monotonic()+10
   while True:
    assert time.monotonic()<deadline,(transport,"publish timeout")
    e=recv(consumer).get('Event',{}).get('Notification',{})
    if e:assert e['event']==32769 and bytes(e['payload'])==payload;break
   request(consumer,cs,5,{'Release':{'handle':sub}});time.sleep(.2)
   request(provider,ps,6,{'Publish':{'handle':handle,'payload':[7]}})
   consumer.settimeout(.3)
   try:
    while True:assert not recv(consumer).get('Event',{}).get('Notification'), 'notification after release'
   except socket.timeout:pass
   consumer.settimeout(12)
   assert rpc(60)==shared_local,'releasing subscription replaced method association'
   request(consumer,cs,902,{'Release':{'handle':use}})
   deadline=time.monotonic()+3
   while True:
    view=snapshot(consumer,cs)
    if not any(c['role']=='outbound' and c['transport']==transport for c in view['connections']['active']):break
    assert time.monotonic()<deadline,view['connections'];time.sleep(.02)
   print(f'PASS IPv6 provider={address} consumer={consumer_address}%{INTERFACE} SD multicast / {mode} notifications / {transport.upper()} {order} / one physical association / RR / Field initial / TP65536 / independent release / cleanup',flush=True)
  finally:
   for app in apps:app.close()
   for p in procs:
    p.terminate()
    try:p.wait(timeout=8)
    except subprocess.TimeoutExpired:p.kill();p.wait()
   for log in logs:log.seek(0);print(log.read());log.close()
   observer.close()
