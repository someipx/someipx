#!/usr/bin/env python3
"""Independent peer checks automatic TP reception, FF/Event silence, and application error isolation."""
from log_record import parse_record
import json,struct,socket,tempfile,pathlib,subprocess,time,os,signal
from network_smoke import ROOT,port,request,recv,wire,segments,udp_result
from ipc import exact
udp,tcp=port(socket.SOCK_DGRAM),port(socket.SOCK_STREAM)
config=f'''schema_version=1
[[domains]]
name="errors"
interface="{'lo0' if os.uname().sysname=='Darwin' else 'lo'}"
address="127.0.0.1"
[[services]]
domain="errors"
service_id=4660
instance_id=1
major=1
udp_port={udp}
tcp_port={tcp}
groups=[1]
[[services.methods]]
id=1
transport="udp"
[[services.methods]]
id=2
transport="tcp"
fire_and_forget=true
[[services.methods]]
id=3
transport="udp"
[[services.methods]]
id=4
transport="tcp"
[[services.fields]]
name="read-only"
getter=3
[[services.fields]]
name="tcp-read-only"
getter=4
[[services.events]]
id=32769
transport="udp"
groups=[1]
'''
key={'domain':'errors','service_id':4660,'instance_id':1,'major':1}
with tempfile.TemporaryDirectory(prefix='someipx-gateway-errors-') as tmp:
 tmp=pathlib.Path(tmp);cfg=tmp/'config';cfg.write_text(config+f'\n[logging]\nfile = "{tmp/"device.log"}"\n');path=tmp/'ipc.sock';log=open(tmp/'log','w+')
 process=subprocess.Popen([str(ROOT/'target/debug/someipxd'),'--socket',str(path),'--config',str(cfg)],stdout=log,stderr=log)
 app=peer=None
 try:
  # Wait for the IPC socket to accept connections rather than stopping as soon
  # as the path inode appears, and verify UDP/TCP service endpoints are bound
  # before sending the first datagram or stream frame.
  deadline=time.monotonic()+5
  while True:
   assert process.poll() is None, 'daemon exited before accepting IPC'
   app=socket.socket(socket.AF_UNIX);app.settimeout(3)
   try:
    app.connect(str(path))
    break
   except (FileNotFoundError, ConnectionRefusedError):
    app.close();app=None
    if time.monotonic()>=deadline:raise
    time.sleep(.01)
  session=request(app,None,1,{'Attach':{'name':'provider','config':config}})['Attached']['session']
  request(app,session,2,{'RegisterMethod':{'service':key,'method':1}})
  request(app,session,3,{'RegisterMethod':{'service':key,'method':2}})
  field=request(app,session,40,{'RegisterField':{'service':key,'field':1,'getter':3,'setter':None,'notifier':None,'initial':[42]}})
  request(app,session,42,{'RegisterField':{'service':key,'field':2,'getter':4,'setter':None,'notifier':None,'initial':[43]}})
  request(app,session,4,{'Provide':{'service':key}})
  ep_deadline=time.monotonic()+5
  while True:
   assert process.poll() is None, 'daemon exited before binding service endpoints'
   snap=request(app,session,43,'Snapshot')['Snapshot']['value']
   active=snap['connections']['active']
   udp_ready=any(c['transport']=='udp' and c['local']==f'127.0.0.1:{udp}' and c['socket_ready'] for c in active)
   tcp_ready=any(c['transport']=='tcp' and c['local']==f'127.0.0.1:{tcp}' and c['socket_ready'] for c in active)
   if udp_ready and tcp_ready:break
   assert time.monotonic()<ep_deadline, active
   time.sleep(.01)
  peer=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);peer.bind(('127.0.0.1',0));peer.settimeout(3)
  def invocation():
   deadline=time.monotonic()+3
   while True:
    assert time.monotonic()<deadline
    event=recv(app).get('Event',{}).get('Invocation')
    if event:return event
  # Receiver also accepts a peer using TP for a small complete payload.
  payload=b'x'*1000
  for offset,chunk,more in [(0,payload[:992],1),(992,payload[992:],0)]:
   peer.sendto(wire(struct.pack('!I',offset|more)+chunk,session=1,kind=0x20),('127.0.0.1',udp))
  event=invocation();assert bytes(event['payload'])==payload
  context=event['context'];origin=context['origin']['Network']
  assert origin['peer']==f"127.0.0.1:{peer.getsockname()[1]}" and origin['transport']=='Udp',origin
  assert origin['session_id']==1 and context['trace_id']==event['token'] and context['daemon_boot']
  assert 0 < context['deadline_unix_ms']-int(time.time()*1000) <= 5000,context
  request(app,session,5,{'Reply':{'token':event['token'],'message_type':129,'return_code':1,'payload':[]}})
  result,_=peer.recvfrom(2048);assert result[14:16]==b'\x81\x01',result.hex()
  # An explicit application error must leave the shared UDP endpoint available.
  peer.sendto(wire(b'ok',session=2),('127.0.0.1',udp));event=invocation()
  request(app,session,6,{'Reply':{'token':event['token'],'return_code':0,'payload':[111,107]}})
  result,_=peer.recvfrom(2048);assert result[14:16]==b'\x80\x00' and result[16:]==b'ok'
  # Replay the 48-fragment arrival order observed on the real Mac->WSL link.
  payload=bytes(i%251 for i in range(65536))
  fragments=segments(payload,session=5)
  assert len(fragments)==48
  for index in list(range(17))+list(range(41,48))+list(range(17,41)):
   peer.sendto(fragments[index],('127.0.0.1',udp))
  event=invocation();assert bytes(event['payload'])==payload
  request(app,session,7,{'Reply':{'token':event['token'],'return_code':0,'payload':event['payload']}})
  assert udp_result(peer,expected_size=65536)==payload
  # A configured FF on another transport and a configured Event never answer
  # even when the sender forges Message Type REQUEST.
  peer.settimeout(.15)
  for method in (2,32769):
   for version in (1,2):
    forged=bytearray(wire(b'',method=method,session=3));forged[12]=version
    peer.sendto(forged,('127.0.0.1',udp))
    try:peer.recvfrom(2048);raise AssertionError('error response to configured FF/Event')
    except socket.timeout:pass
  malformed=bytearray(wire(b'',session=4));malformed[12]=2
  peer.sendto(malformed,('127.0.0.1',udp));peer.settimeout(2)
  result,_=peer.recvfrom(2048);assert result[14:16]==b'\x81\x07'
  # Header errors precede unknown service/method checks (FO Figure 4.12).
  # Unknown identities are not configured FF/Event and must not become silent.
  for service_id,method in [(0x9999,1),(4660,9)]:
   bad=bytearray(wire(b'',method=method,session=10));bad[:2]=struct.pack('!H',service_id);bad[12]=2
   peer.sendto(bad,('127.0.0.1',udp))
   result,_=peer.recvfrom(2048);assert result[14:16]==b'\x81\x07',result.hex()
   with socket.create_connection(('127.0.0.1',tcp),timeout=2) as stream:
    stream.sendall(bad)
    result=exact(stream,16);assert result[14:16]==b'\x81\x07',result.hex()
  malformed=bytearray(wire(b'',method=9,session=11));malformed[4:8]=struct.pack('!I',9)
  peer.sendto(malformed,('127.0.0.1',udp))
  result,_=peer.recvfrom(2048);assert result[14:16]==b'\x81\x09',result.hex()
  # Error categories preserve request identity and never echo request payload.
  for offset,value,code in [(0,0x9999,2),(2,9,3),(13,2,8)]:
   bad=bytearray(wire(b'bad-request',session=9))
   if offset<4:bad[offset:offset+2]=struct.pack('!H',value)
   else:bad[offset]=value
   peer.sendto(bad,('127.0.0.1',udp))
   result,_=peer.recvfrom(2048)
   assert result[14:16]==bytes([0x81,code]) and len(result)==16,result.hex()
   assert result[:4]==bad[:4] and result[8:12]==bad[8:12] and result[13]==bad[13]
  # A non-empty Getter request is a malformed message, not an unspecified failure.
  peer.sendto(wire(b'not-empty',method=3,session=6),('127.0.0.1',udp))
  result,_=peer.recvfrom(2048);assert result[14:16]==b'\x81\x09',result.hex()
  peer.sendto(wire(b'',method=3,session=7),('127.0.0.1',udp))
  result,_=peer.recvfrom(2048);assert result[14:16]==b'\x80\x00' and result[16:]==b'\x2a',result.hex()
  # Figure 4.12: protocol precedes service, service precedes interface,
  # and interface precedes member lookup. UDP framing is checked first (00910).
  def compound(service_id=4660,major=1,method=9,protocol=1,number=100):
   data=bytearray(wire(b'',method=method,session=number))
   data[:2]=struct.pack('!H',service_id);data[12]=protocol;data[13]=major
   return data
  cases=[
   ('protocol-before-all-identities',dict(service_id=0x9999,major=2,method=9,protocol=2),7),
   ('service-before-interface-and-member',dict(service_id=0x9999,major=2,method=9),2),
   ('interface-before-member',dict(major=2,method=9),8),
   ('unknown-member',dict(method=9),3),
  ]
  for index,(label,changes,code) in enumerate(cases):
   bad_session=100+index*4;good_session=bad_session+1
   bad=compound(number=bad_session,**changes)
   peer.sendto(bytes(bad)+wire(b'',method=3,session=good_session),('127.0.0.1',udp))
   replies={}
   for _ in range(2):
    answer,_=peer.recvfrom(2048);replies[int.from_bytes(answer[10:12],'big')]=answer
   assert set(replies)=={bad_session,good_session},(label,replies)
   assert replies[bad_session][:4]==bad[:4] and replies[bad_session][8:14]==bad[8:12]+bytes([1,bad[13]]),(label,replies)
   assert replies[bad_session][14:]==bytes([129,code]),(label,replies)
   assert replies[good_session][14:]==b'\x80\0\x2a',(label,replies)
  prefix=wire(b'',method=3,session=120)
  damaged=compound(service_id=0x9999,major=2,method=9,protocol=2,number=121)
  suffix=wire(b'',method=3,session=122)
  peer.sendto(prefix+bytes(damaged)+suffix,('127.0.0.1',udp))
  replies={}
  for _ in range(3):
   answer,_=peer.recvfrom(2048);replies[int.from_bytes(answer[10:12],'big')]=answer
  assert {number:answer[14:] for number,answer in replies.items()}=={120:b'\x80\0\x2a',121:b'\x81\x07',122:b'\x80\0\x2a'},replies
  # An unknowable trailing boundary must not suppress an earlier valid frame.
  damaged=compound(service_id=0x9999,major=2,method=9,protocol=2,number=124)
  damaged[4:8]=struct.pack('!I',4096)
  peer.sendto(wire(b'',method=3,session=123)+bytes(damaged),('127.0.0.1',udp))
  replies={}
  for _ in range(2):
   answer,_=peer.recvfrom(2048);replies[int.from_bytes(answer[10:12],'big')]=answer
  assert {number:answer[14:] for number,answer in replies.items()}=={123:b'\x80\0\x2a',124:b'\x81\x09'},replies
  for index,method in enumerate((2,32769)):
   bad=compound(method=method,protocol=2,major=2,number=130+index*2)
   good_session=131+index*2
   peer.sendto(bytes(bad)+wire(b'',method=3,session=good_session),('127.0.0.1',udp))
   answer,_=peer.recvfrom(2048)
   assert int.from_bytes(answer[10:12],'big')==good_session and answer[14:]==b'\x80\0\x2a',answer.hex()
   peer.settimeout(.1)
   try:peer.recvfrom(2048);raise AssertionError('compound error answered configured FF/Event')
   except socket.timeout:pass
   peer.settimeout(2)
  def stream_frame(stream):
   header=exact(stream,16)
   return header+exact(stream,int.from_bytes(header[4:8],'big')-8)
  for index,(label,changes,code) in enumerate(cases[1:]):
   bad_session=140+index*4;good_session=bad_session+1
   bad=compound(number=bad_session,**changes)
   with socket.create_connection(('127.0.0.1',tcp),timeout=2) as stream:
    stream.sendall(bytes(bad)+wire(b'',method=4,session=good_session))
    replies={}
    for _ in range(2):
     answer=stream_frame(stream);replies[int.from_bytes(answer[10:12],'big')]=answer
    assert set(replies)=={bad_session,good_session},(label,replies)
    assert replies[bad_session][:4]==bad[:4] and replies[bad_session][8:14]==bad[8:12]+bytes([1,bad[13]]),(label,replies)
    assert replies[bad_session][14:]==bytes([129,code]),(label,replies)
    assert replies[good_session][14:]==b'\x80\0\x2b',(label,replies)
    stream.sendall(wire(b'',method=4,session=good_session+1))
    answer=stream_frame(stream)
    assert int.from_bytes(answer[10:12],'big')==good_session+1 and answer[14:]==b'\x80\0\x2b',answer.hex()
  # Selected TCP policy: a framing/protocol failure closes this stream; a
  # valid suffix cannot resynchronize it. A new connection must remain usable.
  for bad_session,protocol,length,code in [(160,2,8,7),(164,1,7,9)]:
   bad=compound(service_id=0x9999,major=2,method=9,protocol=protocol,number=bad_session)
   bad[4:8]=struct.pack('!I',length)
   with socket.create_connection(('127.0.0.1',tcp),timeout=2) as stream:
    stream.sendall(bytes(bad)+wire(b'',method=4,session=bad_session+1))
    answer=stream_frame(stream)
    assert answer[:4]==bad[:4] and answer[8:12]==bad[8:12] and answer[13]==2,answer.hex()
    assert answer[14:]==bytes([129,code]),answer.hex()
    assert stream.recv(1)==b'', 'failed stream accepted a suffix after losing framing'
   with socket.create_connection(('127.0.0.1',tcp),timeout=2) as stream:
    stream.sendall(wire(b'',method=4,session=bad_session+2))
    answer=stream_frame(stream)
    assert int.from_bytes(answer[10:12],'big')==bad_session+2 and answer[14:]==b'\x80\0\x2b',answer.hex()
  # Configured accessors remain known after withdrawal, but the application is not ready.
  request(app,session,41,{'Release':{'handle':field['Handle']['handle']}})
  peer.sendto(wire(b'',method=3,session=8),('127.0.0.1',udp))
  result,_=peer.recvfrom(2048);assert result[14:16]==b'\x81\x04',result.hex()
  print('PASS standard method error categories / Getter malformed/not-ready/recovery / receive TP small and captured 64KiB reordering / application error isolation / configured FF+Event silence / compound UDP/TCP error precedence and healthy-frame recovery')
 except Exception:
  log.flush();log.seek(0);print(log.read());raise
 finally:
  if app:app.close()
  if peer:peer.close()
  process.send_signal(signal.SIGINT);process.wait(timeout=8);log.close()
 ingress=[r['text'] for r in map(parse_record,(tmp/'device.log').read_text().splitlines()) if r['target']=='network.ingress']
 assert any('stage=decode' in r and 'svc=0x9999 method=0x0001' in r and 'ses=0x000a' in r for r in ingress),ingress
 assert any('stage=decode' in r and 'reason=Length' in r and 'svc=0x' in r for r in ingress),ingress
 assert any('stage=lookup' in r and 'rc=0x' in r and 'peer=' in r for r in ingress),ingress
