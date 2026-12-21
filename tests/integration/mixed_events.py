#!/usr/bin/env python3
"""Mixed UDP/TCP eventgroup subscription and independent transport notification delivery."""
import pathlib,tempfile,subprocess,socket,time,os
from network_smoke import ROOT,port,request,recv
from sd_multicast import ipv6_test_network

INTERFACE, LOCAL = ipv6_test_network()
OPENSSL=os.environ.get('OPENSSL_CLI','/opt/homebrew/opt/openssl@3/bin/openssl' if os.uname().sysname=='Darwin' else 'openssl')
with tempfile.TemporaryDirectory(prefix='someipx-secure-events-') as tmp:
 tmp=pathlib.Path(tmp);cert=tmp/'cert';key=tmp/'key'
 subprocess.run([OPENSSL,'req','-x509','-newkey','rsa:2048','-nodes','-keyout',str(key),'-out',str(cert),'-days','1','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost'],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
 for transport in ['udp']:
  sd1=sd2=port(socket.SOCK_DGRAM);data=port(socket.SOCK_STREAM if transport in ('tcp','tls') else socket.SOCK_DGRAM)
  common=f'''schema_version=1
[[domains]]
name="secure"
interface="{INTERFACE}"
address="SOURCE_ADDRESS"
[domains.discovery]
local_port=LOCAL_SD
target="[ff02::4376]:LOCAL_SD"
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
  tcp_data=port(socket.SOCK_STREAM)
  service=service.replace(f'udp_port={data}',f'udp_port={data}\ntcp_port={tcp_data}')
  service=service.replace('id=32770\ntransport="udp"','id=32770\ntransport="tcp"')
  provider_config=common.replace('SOURCE_ADDRESS',LOCAL).replace('LOCAL_SD',str(sd1))+service
  consumer_config=common.replace('SOURCE_ADDRESS','fe80::1').replace('LOCAL_SD',str(sd2))+service.replace('[[services]]',f'[[remote_services]]\naddress="{LOCAL}"').replace('[[services.events]]','[[remote_services.events]]').replace('[[services.fields]]','[[remote_services.fields]]')
  procs=[];apps=[];logs=[]
  try:
   for i,config in enumerate([provider_config,consumer_config]):
    path=tmp/f'{transport}-{i}.sock';cfg=tmp/f'{transport}-{i}.toml';cfg.write_text(config);log=open(tmp/f'{transport}-{i}.log','w+');logs.append(log)
    p=subprocess.Popen([str(ROOT/'target/debug/someipxd'),'--log-console', '--socket',str(path),'--config',str(cfg)],stdout=log,stderr=log);procs.append(p)
    for _ in range(200):
     if path.exists():break
     assert p.poll() is None;time.sleep(.01)
    app=socket.socket(socket.AF_UNIX);app.settimeout(12);app.connect(str(path));apps.append(app)
   provider,consumer=apps
   service_key={'domain':'secure','service_id':4660,'instance_id':1,'major':1}
   ps=request(provider,None,1,{'Attach':{'name':'provider','config':provider_config}})['Attached']['session']
   handle=request(provider,ps,2,{'RegisterEvent':{'service':service_key,'event':32769}})['Handle']['handle']
   field=request(provider,ps,3,{'RegisterField':{'service':service_key,'field':1,'getter':None,'setter':None,'notifier':32770,'initial':[42]}})
   request(provider,ps,4,{'Provide':{'service':service_key}})
   cs=request(consumer,None,1,{'Attach':{'name':'consumer','config':consumer_config}})['Attached']['session']
   request(consumer,cs,3,{'Use':{'service':service_key}})
   sub=request(consumer,cs,4,{'Subscribe':{'service':service_key,'events':[32769]}})['Handle']['handle']
   tcp_sub=request(consumer,cs,40,{'Subscribe':{'service':service_key,'events':[32770]}})['Handle']['handle']
   active=False;initial=False
   deadline=time.monotonic()+10
   while not(active and initial):
    assert time.monotonic()<deadline,(transport,active,initial)
    e=recv(consumer).get('Event',{})
    active=active or e.get('Subscription',{}).get('state')=='Active'
    initial=initial or e.get('Notification',{}).get('payload')==[42]
   payload=bytes(i%251 for i in range(65536));request(provider,ps,5,{'Publish':{'handle':handle,'payload':list(payload)}})
   deadline=time.monotonic()+10
   while True:
    assert time.monotonic()<deadline,(transport,"publish timeout")
    e=recv(consumer).get('Event',{}).get('Notification',{})
    if e:assert e['event']==32769 and bytes(e['payload'])==payload;break
   request(consumer,cs,5,{'Release':{'handle':sub}})
   time.sleep(.2)
   request(provider,ps,40,{'UpdateField':{'handle':field['Handle']['handle'],'payload':[43],'notify':True}})
   while True:
    assert time.monotonic()<deadline,'TCP Field lost after UDP consumer exit'
    e=recv(consumer).get('Event',{})
    status=e.get('Subscription',{})
    if status.get('handle')==tcp_sub:
     assert status.get('state')=='Active',('TCP subscription disturbed by UDP exit',status)
    note=e.get('Notification',{})
    if note:
     assert note['event']==32770 and note['payload']==[43],('unexpected TCP initial replay',note)
     break
   request(consumer,cs,41,{'Release':{'handle':tcp_sub}});time.sleep(.2)
   request(provider,ps,6,{'Publish':{'handle':handle,'payload':[7]}})
   consumer.settimeout(.3)
   try:
    while True:assert not recv(consumer).get('Event',{}).get('Notification'), 'notification after release'
   except socket.timeout:pass
   print('PASS mixed UDP+TCP group / TCP Field initial / UDP TP65536 / partial release preserves TCP / final release',flush=True)
  finally:
   for app in apps:app.close()
   for p in procs:
    p.terminate()
    try:p.wait(timeout=8)
    except subprocess.TimeoutExpired:p.kill();p.wait()
   for log in logs:log.seek(0);print(log.read());log.close()
