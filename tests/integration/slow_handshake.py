#!/usr/bin/env python3
"""A mixed UDP/TLS group waits for TLS; SD timers and IPC still progress."""
from log_record import parse_record
import os,socket,pathlib,tempfile,subprocess,time,signal,argparse,json,shutil,select
parser=argparse.ArgumentParser();parser.add_argument("--output",type=pathlib.Path);args=parser.parse_args();snapshots={}
from network_smoke import ROOT,request,port
from discovery_smoke import packet,entry,option
from sd_multicast import multicast_peer,unicast_peer,sd_endpoint
openssl=os.environ.get('OPENSSL_CLI','/opt/homebrew/opt/openssl@3/bin/openssl' if os.uname().sysname=='Darwin' else 'openssl')
with tempfile.TemporaryDirectory(prefix='someipx-slow-handshake-') as tmp:
 tmp=pathlib.Path(tmp);cert=tmp/'cert';keyfile=tmp/'key'
 subprocess.run([openssl,'req','-x509','-newkey','rsa:2048','-nodes','-keyout',str(keyfile),'-out',str(cert),'-days','1','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost'],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
 group='239.255.43.82';sd=multicast_peer(group=group);local_sd=sd.getsockname()[1]
 control=unicast_peer(exclude_ports=(local_sd,));udp_peer=unicast_peer(exclude_ports=(local_sd,control.getsockname()[1]))
 blackhole=socket.socket();blackhole.bind(('127.0.0.1',0));blackhole.listen();blackhole.settimeout(2)
 local_data=port(socket.SOCK_DGRAM)
 config=f'''schema_version=1
[[domains]]
name="slow"
interface="{'lo0' if os.uname().sysname=='Darwin' else 'lo'}"
address="127.0.0.1"
[domains.discovery]
local_port={local_sd}
target="{group}:{local_sd}"
[domains.discovery.find]
[domains.discovery.offer]
repetitions=0
cyclic_offer_ms=40
[[security_profiles]]
name="trust"
trust_file="{cert}"
server_name="localhost"
handshake_timeout_ms=2000
[[services]]
domain="slow"
service_id=4660
instance_id=1
major=1
udp_port={local_data}
groups=[1]
[[services.events]]
id=32769
transport="udp"
groups=[1]
[[remote_services]]
address="127.0.0.1"
domain="slow"
service_id=9029
instance_id=1
major=1
tcp_port={blackhole.getsockname()[1]}
udp_port={udp_peer.getsockname()[1]}
security="trust"
groups=[1]
[[remote_services.events]]
id=32769
transport="udp"
groups=[1]
[[remote_services.events]]
id=32770
transport="tls"
groups=[1]
'''
 cfg=tmp/'config.toml';cfg.write_text(config+f'\n[logging]\nfile = "{tmp/"device.log"}"\n');path=tmp/'ipc.sock';log=open(tmp/'log','w+')
 process=subprocess.Popen([str(ROOT/'target/debug/someipxd'),'--socket',str(path),'--config',str(cfg)],stdout=log,stderr=log)
 app=None;accepted=None
 try:
  for _ in range(300):
   if path.exists():break
   assert process.poll() is None;time.sleep(.01)
  app=socket.socket(socket.AF_UNIX);app.settimeout(1);app.connect(str(path))
  session=request(app,None,1,{'Attach':{'name':'timing-test','config':config}})['Attached']['session']
  local={'domain':'slow','service_id':4660,'instance_id':1,'major':1};remote=dict(local,service_id=9029)
  request(app,session,2,{'RegisterEvent':{'service':local,'event':32769}})
  request(app,session,3,{'Provide':{'service':local}})
  request(app,session,4,{'Use':{'service':remote}})
  subscription=request(app,session,5,{'Subscribe':{'service':remote,'events':[32769]}})['Handle']['handle']
  deadline=time.monotonic()+2
  while True:
   assert time.monotonic()<deadline
   data,_=sd.recvfrom(2048)
   if len(data)>30 and data[24]==0 and data[28:30]==b'\x23\x45':break
  offer=bytearray(entry(1,count=3));offer[4:6]=b'\x23\x45'
  endpoint=bytearray(option(blackhole.getsockname()[1]));endpoint[9]=6
  control.sendto(packet(bytes(offer),option(udp_peer.getsockname()[1])+bytes(endpoint)+sd_endpoint(control)),(group,local_sd))
  accepted,_=blackhole.accept();accepted.settimeout(1)
  assert accepted.recv(4096), 'TLS ClientHello was never sent'
  # The peer holds the connection open without sending any handshake response.
  start=time.monotonic();snapshots['handshaking']=request(app,session,6,'Snapshot')['Snapshot']['value'];ipc_elapsed=time.monotonic()-start
  assert ipc_elapsed<.25,('slow handshake blocked IPC',ipc_elapsed)
  timestamps=[];deadline=time.monotonic()+.4;sd.settimeout(.15)
  while time.monotonic()<deadline:
   ready,_,_=select.select([sd,control],[],[],max(0,deadline-time.monotonic()))
   if not ready:break
   source_socket=ready[0]
   data,source=source_socket.recvfrom(2048)
   if source==control.getsockname():continue  # The independent peer's multicast Offer loops back too.
   if source_socket is sd:assert source==('127.0.0.1',local_sd),source
   length=int.from_bytes(data[20:24],'big')
   assert not any(data[i]==6 and data[i+4:i+6]==b'\x23\x45' and int.from_bytes(data[i+9:i+12],'big')>0 for i in range(24,24+length,16)), 'mixed group subscribed before TLS association was established'
   if len(data)>30 and data[24]==1 and data[28:30]==b'\x12\x34':timestamps.append(time.monotonic())
  assert len(timestamps)>=5,('SD Offer timer stalled',timestamps)
  assert max(b-a for a,b in zip(timestamps,timestamps[1:]))<.15
  # TLS notification interest uses the same outbound physical owner as RR.
  # Identify that one concrete peer/service, not an obsolete event-only role.
  tls=[c for c in snapshots['handshaking']['connections']['active'] if c['role']=='outbound' and c['transport']=='tls' and c['domain']=='slow']
  assert len(tls)==1 and tls[0]['state']=='handshaking',tls
  assert tls[0]['peer']==f'127.0.0.1:{blackhole.getsockname()[1]}' and tls[0]['services']==[remote],tls
  deadline=time.monotonic()+4;sequence=7
  while True:
   snapshots['failed']=request(app,session,sequence,'Snapshot')['Snapshot']['value'];sequence+=1
   if snapshots['failed']['connections']['metrics']['handshake_failures']>0:break
   assert time.monotonic()<deadline;time.sleep(.02)
  assert snapshots['failed']['core_ready']
  affected=[f for f in snapshots['failed']['connections']['health']['affected'] if f['domain']=='slow' and remote in f['services']]
  assert len(affected)==1 and affected[0]['role']=='outbound' and affected[0]['transport']=='tls',affected
  assert affected[0]['peer']==tls[0]['peer'] and affected[0]['error_kind']=='TimedOut',affected
  request(app,session,sequence,{'Release':{'handle':subscription}});sequence+=1
  deadline=time.monotonic()+2
  while True:
   snapshots['unsubscribed']=request(app,session,sequence,'Snapshot')['Snapshot']['value'];sequence+=1
   if snapshots['unsubscribed']['connections']['health']['unresolved']==0:break
   assert time.monotonic()<deadline;time.sleep(.02)
  assert snapshots['unsubscribed']['connections']['metrics']['abandoned_recoveries']>=1
  assert snapshots['unsubscribed']['connections']['metrics']['recoveries']==0
  print('PASS mixed UDP/TLS group waits for all associations; unsubscribe abandons recovery while Use remains; stalled handshake does not block SD 40ms Offer or IPC Snapshot')
 except Exception:
  log.flush();log.seek(0);print(log.read());raise
 finally:
  if app:app.close()
  if accepted:accepted.close()
  process.send_signal(signal.SIGINT);process.wait(timeout=8);sd.close();control.close();udp_peer.close();blackhole.close()
  if args.output:
   args.output.mkdir(parents=True,exist_ok=True);(args.output/'snapshots.json').write_text(json.dumps(snapshots,indent=2)+'\n');(args.output/'config.toml').write_text(config);shutil.copyfile(cert,args.output/'certificate.pem');shutil.copyfile(tmp/'device.log',args.output/'daemon.log')
  log.close()
 failures=[r['text'] for r in map(parse_record,(tmp/'device.log').read_text().splitlines()) if r['target']=='network.connection']
 assert any('previous=Handshaking' in r and 'error=TimedOut' in r and 'transport=tls' in r and tls[0]['peer'] in r for r in failures),failures
