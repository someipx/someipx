#!/usr/bin/env python3
"""Detach the sole config owner: old TCP connections must die before replacement."""
import os,pathlib,socket,subprocess,tempfile,time
from network_smoke import ROOT,port,request,recv,wire,exact
pnum=port(socket.SOCK_STREAM)
config=f'''schema_version=1
[[domains]]
name="local"
interface="{'lo0' if os.uname().sysname=='Darwin' else 'lo'}"
address="127.0.0.1"
[[services]]
tcp_port={pnum}
domain="local"
service_id=4660
instance_id=1
major=1
[[services.methods]]
id=1
transport="tcp"
'''
key={'domain':'local','service_id':4660,'instance_id':1,'major':1}
with tempfile.TemporaryDirectory(prefix='someipx-generation-') as tmp:
 path=pathlib.Path(tmp)/'ipc';log=open(pathlib.Path(tmp)/'log','w+')
 daemon=subprocess.Popen([str(ROOT/'target/debug/someipxd'),'--log-console', '--socket',str(path)],stdout=log,stderr=log)
 apps=[];connections=[]
 try:
  for _ in range(200):
   if path.exists():break
   assert daemon.poll() is None;time.sleep(.01)
  def attach(name):
   app=socket.socket(socket.AF_UNIX);app.settimeout(5);app.connect(str(path));apps.append(app)
   session=request(app,None,1,{'Attach':{'name':name,'config':config}})['Attached']['session']
   request(app,session,2,{'RegisterMethod':{'service':key,'method':1}})
   request(app,session,3,{'Provide':{'service':key}})
   return app,session
  first,session=attach('first')
  stale=socket.create_connection(('127.0.0.1',pnum),timeout=3);connections.append(stale)
  stale.sendall(wire(b'old generation'))
  while True:
   invocation=recv(first).get('Event',{}).get('Invocation')
   if invocation:break
  request(first,session,4,{'Reply':{'token':invocation['token'],'message_type':128,'return_code':0,'payload':invocation['payload']}})
  assert exact(stale,16)[14]==128 and exact(stale,len(b'old generation'))==b'old generation'
  first.shutdown(socket.SHUT_RDWR);first.close()
  assert stale.recv(1)==b'', 'connection survived owner detach'
  deadline=time.monotonic()+5
  while True:
   probe=socket.socket();probe.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
   try:probe.bind(('127.0.0.1',pnum));break
   except OSError:
    assert time.monotonic()<deadline, 'old endpoint not released'
    time.sleep(.01)
   finally:probe.close()
  second,session=attach('second')
  fresh=socket.create_connection(('127.0.0.1',pnum),timeout=3);connections.append(fresh);fresh.sendall(wire(b'fresh generation'))
  while True:
   event=recv(second).get('Event',{}).get('Invocation')
   if event:break
  request(second,session,4,{'Reply':{'token':event['token'],'message_type':128,'return_code':0,'payload':event['payload']}})
  header=exact(fresh,16);assert header[14]==128 and exact(fresh,len(b'fresh generation'))==b'fresh generation'
  # A well-formed source address can be temporarily absent at startup. Its
  # declarations must be retained offline, not reject unrelated live owners.
  offline_config=config.replace('name="local"','name="offline"').replace('domain="local"','domain="offline"').replace('address="127.0.0.1"','address="192.0.2.1"')
  offline=socket.socket(socket.AF_UNIX);offline.settimeout(5);offline.connect(str(path));apps.append(offline)
  offline_session=request(offline,None,1,{'Attach':{'name':'offline-provider','config':offline_config}})['Attached']['session']
  offline_key=dict(key,domain='offline')
  request(offline,offline_session,2,{'RegisterMethod':{'service':offline_key,'method':1}})
  request(offline,offline_session,3,{'Provide':{'service':offline_key}})
  deadline=time.monotonic()+2;sequence=4
  while True:
   snapshot=request(offline,offline_session,sequence,'Snapshot')['Snapshot']['value'];sequence+=1
   pending=next(s for s in snapshot['objects']['services'] if s['service']['domain']=='offline')
   if not pending['domain_online']:break
   assert time.monotonic()<deadline;time.sleep(.01)
  assert pending['providers']==1 and not pending['transport_ready'],pending
  assert not any(c.get('local','') and str(c['local']).startswith('192.0.2.1:') for c in snapshot['connections']['active'])
  fresh.sendall(wire(b'healthy after offline attach',session=2))
  while True:
   event=recv(second).get('Event',{}).get('Invocation')
   if event:break
  request(second,session,5,{'Reply':{'token':event['token'],'return_code':0,'payload':event['payload']}})
  header=exact(fresh,16)
  assert header[10:12]==b'\0\2' and exact(fresh,len(b'healthy after offline attach'))==b'healthy after offline attach'
  offline.shutdown(socket.SHUT_RDWR);offline.close()
  deadline=time.monotonic()+3;sequence=6
  while True:
   snapshot=request(second,session,sequence,'Snapshot')['Snapshot']['value'];sequence+=1
   if 'offline' not in snapshot['objects']['offline_domains']:
    assert not any(s['service']['domain']=='offline' for s in snapshot['objects']['services']),snapshot
    break
   assert time.monotonic()<deadline,'removed offline domain metadata survived detach'
   time.sleep(.01)
  fresh.sendall(wire(b'healthy after domain removal',session=3))
  while True:
   event=recv(second).get('Event',{}).get('Invocation')
   if event:break
  request(second,session,sequence,{'Reply':{'token':event['token'],'return_code':0,'payload':event['payload']}})
  header=exact(fresh,16)
  assert header[10:12]==b'\0\3' and exact(fresh,len(b'healthy after domain removal'))==b'healthy after domain removal'
  print('PASS TCP endpoint generation / offline source retained then removed / live peer unaffected')
 finally:
  for app in apps:app.close()
  for connection in connections:connection.close()
  daemon.terminate()
  try:daemon.wait(timeout=5)
  except subprocess.TimeoutExpired:daemon.kill();daemon.wait()
  log.seek(0);print(log.read());log.close()
