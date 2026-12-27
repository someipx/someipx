"""Real daemon + independent Python TLS/OpenSSL DTLS clients (macOS runnable).
Run after cargo build -p someipx-daemon. Temporary identities are test-only.
"""
import json, os, pathlib, select, shutil, socket, ssl, struct, subprocess, tempfile, threading, time
ROOT=pathlib.Path(__file__).resolve().parents[3]
OPENSSL=os.environ.get('OPENSSL_CLI','/opt/homebrew/opt/openssl@3/bin/openssl' if os.uname().sysname=='Darwin' else 'openssl')
TP_TIMEOUT_TEST_MS=int(os.environ.get('TP_TIMEOUT_TEST_MS','1000'))
def port(udp=False):
 s=socket.socket(type=socket.SOCK_DGRAM if udp else socket.SOCK_STREAM);s.bind(('127.0.0.1',0));p=s.getsockname()[1];s.close();return p
import sys
sys.path.insert(0,str(ROOT/'tests/integration'))
from ipc import send, recv, exact as readn
def wire(service,payload):return struct.pack('!HHIHHBBBB',service,1,len(payload)+8,1,1,1,1,0,0)+payload
def outn(process,n,timeout=8):
 deadline=time.monotonic()+timeout;data=b''
 while len(data)<n:
  remaining=deadline-time.monotonic()
  if remaining<=0:raise TimeoutError('OpenSSL response deadline')
  ready,_,_=select.select([process.stdout],[],[],remaining)
  if not ready:raise TimeoutError('OpenSSL response deadline')
  chunk=os.read(process.stdout.fileno(),n-len(data))
  if not chunk:raise RuntimeError('OpenSSL EOF: '+process.stderr.read().decode())
  data+=chunk
 return data
with tempfile.TemporaryDirectory(prefix='someipx-security-') as tmp:
 tmp=pathlib.Path(tmp);cert=tmp/'cert.pem';key=tmp/'key.pem';ipc=tmp/'daemon.sock';tlsport=port();dtlsport=port(True)
 def openssl(*args):
  subprocess.run([OPENSSL,*map(str,args)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
 # The trusted root is not sent by the server. Successful verification requires
 # the complete leaf+intermediate chain and the SECOND CA in the trust bundle.
 root=tmp/'root.pem';rootkey=tmp/'root.key';intermediate=tmp/'intermediate.pem';intermediatekey=tmp/'intermediate.key';leaf=tmp/'leaf.pem';trust=tmp/'trust.pem'
 openssl('req','-x509','-newkey','rsa:2048','-nodes','-keyout',rootkey,'-out',root,'-days','1','-subj','/CN=SomeIPRoot','-addext','basicConstraints=critical,CA:TRUE','-addext','keyUsage=critical,keyCertSign,cRLSign','-addext','subjectKeyIdentifier=hash','-addext','authorityKeyIdentifier=keyid,issuer')
 unrelated=tmp/'unrelated.pem'
 openssl('req','-x509','-key',rootkey,'-out',unrelated,'-days','1','-subj','/CN=UnrelatedRoot','-addext','basicConstraints=critical,CA:TRUE','-addext','subjectKeyIdentifier=hash','-addext','authorityKeyIdentifier=keyid,issuer')
 openssl('req','-new','-newkey','rsa:2048','-nodes','-keyout',intermediatekey,'-out',tmp/'intermediate.csr','-subj','/CN=SomeIPIntermediate')
 (tmp/'intermediate.ext').write_text('basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n')
 openssl('x509','-req','-in',tmp/'intermediate.csr','-CA',root,'-CAkey',rootkey,'-CAcreateserial','-out',intermediate,'-days','1','-extfile',tmp/'intermediate.ext')
 openssl('req','-new','-newkey','rsa:2048','-nodes','-keyout',key,'-out',tmp/'leaf.csr','-subj','/CN=localhost')
 (tmp/'leaf.ext').write_text('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n')
 openssl('x509','-req','-in',tmp/'leaf.csr','-CA',intermediate,'-CAkey',intermediatekey,'-CAcreateserial','-out',leaf,'-days','1','-extfile',tmp/'leaf.ext')
 cert.write_bytes(leaf.read_bytes()+intermediate.read_bytes());trust.write_bytes(unrelated.read_bytes()+root.read_bytes())
 # Non-regular paths and encrypted keys fail with stdin still open; an
 # accidental default OpenSSL password prompt would block this child.
 fifo=tmp/'never-written.fifo';os.mkfifo(fifo)
 encrypted=tmp/'encrypted.key';openssl('pkcs8','-topk8','-in',key,'-out',encrypted,'-passout','pass:test')
 big=tmp/'too-big.pem'
 with big.open('wb') as output:output.truncate(4*1024*1024+1)
 padded=tmp/'padded-ca.pem';certificate=root.read_bytes();padded.write_bytes(certificate+b'\n#'+b'x'*(4*1024*1024-len(certificate)-2))
 budget_profiles='schema_version=1\n'+''.join(f'[[security_profiles]]\nname="budget{i}"\ntrust_file="{padded}"\n' for i in range(9))
 def rejected(label,text,reason,raw_path=None):
  config_path=raw_path or tmp/(label+'.toml')
  if raw_path is None:config_path.write_text(text)
  path=tmp/(label+'.sock');child=subprocess.Popen([str(ROOT/'target/debug/someipxd'), '--socket',str(path),'--config',str(config_path)],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
  try:
   child.wait(timeout=8);stdout,stderr=child.communicate(timeout=1)
  except subprocess.TimeoutExpired:
   child.kill();child.communicate();raise AssertionError(label+' blocked while stdin remained open')
  assert child.returncode!=0 and not path.exists(),(label,child.returncode)
  assert reason.encode() in stderr,(label,stderr)
  assert b'Enter PEM' not in stderr and b'pass phrase:' not in stderr,(label,stderr)
 rejected('fifo-config','', 'ordinary file',fifo)
 rejected('fifo-trust',f'schema_version=1\n[[security_profiles]]\nname="fifo"\ntrust_file="{fifo}"\n','ordinary file')
 for label,certificate_path,key_path in [('fifo-certificate',fifo,key),('fifo-key',cert,fifo),('encrypted-key',cert,encrypted)]:
  rejected(label,f'schema_version=1\n[[security_profiles]]\nname="bad"\ntrust_file="{trust}"\ncertificate_file="{certificate_path}"\nprivate_key_file="{key_path}"\n','encrypted private keys' if label=='encrypted-key' else 'ordinary file')
 rejected('oversized-trust',f'schema_version=1\n[[security_profiles]]\nname="large"\ntrust_file="{big}"\n','4 MiB')
 rejected('profile-setup-budget',budget_profiles,'32 MiB')
 print('PASS bounded ordinary-file configuration/PEM inputs, FIFO rejection, noninteractive encrypted-key rejection and setup byte budget')
 # Eight cached 4 MiB profiles fill the setup allowance. Reusing them must
 # still charge their original weight when an unrelated profile is added.
 quota_config=tmp/'quota.toml';quota_config.write_text('schema_version=1\n'+''.join(f'[[security_profiles]]\nname="budget{i}"\ntrust_file="{padded}"\n' for i in range(8)))
 quota_ipc=tmp/'quota.sock';quota_log=open(tmp/'quota.log','w+')
 quota_daemon=subprocess.Popen([str(ROOT/'target/debug/someipxd'), '--socket',str(quota_ipc),'--config',str(quota_config)],stdout=quota_log,stderr=quota_log)
 try:
  deadline=time.monotonic()+8
  while not quota_ipc.exists():
   assert quota_daemon.poll() is None and time.monotonic()<deadline
   time.sleep(.01)
  attempt=socket.socket(socket.AF_UNIX);attempt.settimeout(5);attempt.connect(str(quota_ipc))
  extra=f'schema_version=1\n[[security_profiles]]\nname="overflow"\ntrust_file="{root}"\n'
  send(attempt,{'id':1,'session':None,'command':{'Attach':{'name':'overflow','config':extra}}})
  error=recv(attempt)['Result']['result']['Err'];assert '32 MiB' in error['message'],error;attempt.close()
  observer=socket.socket(socket.AF_UNIX);observer.settimeout(5);observer.connect(str(quota_ipc))
  send(observer,{'id':1,'session':None,'command':{'Attach':{'name':'observer','config':'schema_version=1'}}})
  assert 'Attached' in recv(observer)['Result']['result']['Ok'];observer.close()
 finally:
  quota_daemon.send_signal(__import__('signal').SIGINT);quota_daemon.wait(timeout=8);quota_log.close()
 assert quota_daemon.returncode==0
 print('PASS cached security profiles keep charging setup quota; rejected extension preserves accepted configuration')

 config=f'''schema_version=1
[[domains]]
name="secure"
interface="{'lo0' if os.uname().sysname=='Darwin' else 'lo'}"
address="127.0.0.1"
tp_reassembly_timeout_ms={TP_TIMEOUT_TEST_MS}
[domains.socket_buffers]
udp_receive_bytes=786432
udp_send_bytes=786432
tcp_receive_bytes=131072
tcp_send_bytes=196608
[[security_profiles]]
name="test"
trust_file="{trust}"
certificate_file="{cert}"
private_key_file="{key}"
server_name="localhost"
'''
 for sid,transport,p in [(100,'tls',tlsport),(101,'dtls',dtlsport)]:
  config+=f'''[[services]]
security="test"
{"tcp_port" if transport=="tls" else "udp_port"}={p}
domain="secure"
service_id={sid}
instance_id=1
major=1
[[services.methods]]
id=1
transport="{transport}"
'''
 cfg=tmp/'config.toml';cfg.write_text(config)
 log=open(tmp/'daemon.log','w+')
 daemon=subprocess.Popen([str(ROOT/'target/debug/someipxd'), '--socket',str(ipc)],stdout=log,stderr=log,env=dict(os.environ,SSL_CERT_FILE=str(fifo)))
 provider=None;consumer=None;consumer_daemon=None;clients=[]
 try:
  for _ in range(200):
   if ipc.exists():break
   if daemon.poll() is not None:raise RuntimeError('daemon failed')
   time.sleep(.01)
  provider=socket.socket(socket.AF_UNIX);provider.connect(str(ipc));provider.settimeout(10)
  send(provider,{'id':1,'session':None,'command':{'Attach':{'name':'test-provider','config':config}}})
  attached=recv(provider);assert 'Ok' in attached['Result']['result'],attached;session=attached['Result']['result']['Ok']['Attached']['session'];seq=1
  for sid in [100,101]:
   service={'domain':'secure','service_id':sid,'instance_id':1,'major':1}
   for command in [{'RegisterMethod':{'service':service,'method':1}},{'Provide':{'service':service}}]:
    seq+=1;send(provider,{'id':seq,'session':session,'command':command})
    while True:
     event=recv(provider)
     if event.get('Result',{}).get('id')==seq:
      assert 'Ok' in event['Result']['result'],event;break
  stop=threading.Event();seen_transports={100:set(),101:set()};last_origin={}
  def echo():
   global seq
   try:
    while not stop.is_set():
     event=recv(provider).get('Event',{}).get('Invocation')
     if event and not event['fire_and_forget']:
      origin=event['context']['origin']['Network']
      seen_transports[event['service']['service_id']].add(origin['transport'])
      last_origin[event['service']['service_id']]=origin
      assert origin['client_id']!=0,origin
      seq+=1;send(provider,{'id':seq,'session':session,'command':{'Reply':{'token':event['token'],'message_type':128,'return_code':0,'payload':event['payload']}}})
   except (OSError,EOFError):pass
  thread=threading.Thread(target=echo,daemon=True);thread.start()
  # Keep prepared contexts stable across unrelated attaches. The independent
  # peers retain a separate CA copy; daemon paths genuinely disappear here.
  client_trust=tmp/'client-trust.pem';shutil.copyfile(trust,client_trust)
  loaded_paths={path:path.with_suffix(path.suffix+'.loaded') for path in [trust,cert,key]}
  for path,loaded in loaded_paths.items():path.rename(loaded)
  unrelated_app=socket.socket(socket.AF_UNIX);unrelated_app.connect(str(ipc));unrelated_app.settimeout(3)
  send(unrelated_app,{'id':1,'session':None,'command':{'Attach':{'name':'unrelated-context-user','config':'schema_version=1'}}})
  assert 'Attached' in recv(unrelated_app)['Result']['result']['Ok']
  unrelated_app.close()
  # Endpoint preparation failure must leave previously active services intact.
  occupied=socket.socket();occupied.bind(('127.0.0.1',0));occupied.listen()
  failed=socket.socket(socket.AF_UNIX);failed.connect(str(ipc));failed.settimeout(3)
  occupied_port=occupied.getsockname()[1]
  bad_config=config[:config.index('[[services]]')]+f'''[[services]]
tcp_port={occupied.getsockname()[1]}
domain="secure"
service_id=102
instance_id=1
major=1
[[services.methods]]
id=1
transport="tcp"
'''
  send(failed,{'id':1,'session':None,'command':{'Attach':{'name':'port-conflict','config':bad_config}}})
  rejected=recv(failed);assert 'Err' in rejected['Result']['result'],rejected
  failed.close();occupied.close()
  retry=socket.socket(socket.AF_UNIX);retry.connect(str(ipc));retry.settimeout(3)
  # A different definition for the same service and application must now work.
  fixed_config=bad_config.replace(f'tcp_port={occupied_port}',f'tcp_port={port()}')
  send(retry,{'id':1,'session':None,'command':{'Attach':{'name':'port-conflict','config':fixed_config}}})
  accepted=recv(retry);assert 'Ok' in accepted['Result']['result'],accepted;retry.close()
  print('PASS occupied endpoint rejects attach without retained config; subsequent corrected attach succeeds')
  context=ssl.create_default_context(cafile=str(client_trust))
  with context.wrap_socket(socket.create_connection(('127.0.0.1',tlsport),timeout=3),server_hostname='localhost') as client:
   payload=bytes(range(256))*16;client.sendall(wire(100,payload));h=readn(client,16);assert h[14]==128;assert readn(client,struct.unpack('!I',h[4:8])[0]-8)==payload
  print('PASS daemon TLS independent Python client 4096-byte RR')
  try:
   with context.wrap_socket(socket.create_connection(('127.0.0.1',tlsport),timeout=3),server_hostname='wrong.invalid'):raise AssertionError('accepted wrong hostname')
  except ssl.SSLCertVerificationError:print('PASS TLS hostname mismatch rejected')
  args=[OPENSSL,'s_client','-dtls1_2','-connect',f'127.0.0.1:{dtlsport}','-CAfile',str(client_trust),'-verify_return_error','-verify_hostname','localhost','-quiet']
  client=subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE);clients.append(client)
  payload=b'independent DTLS SOME/IP';start=time.monotonic();client.stdin.write(wire(101,payload));client.stdin.flush();h=outn(client,16);assert h[14]==128;assert outn(client,struct.unpack('!I',h[4:8])[0]-8)==payload
  print(f'PASS daemon DTLS independent OpenSSL RR ({time.monotonic()-start:.3f}s cold handshake)')
  if 'TP_TIMEOUT_TEST_MS' in os.environ:
   assert TP_TIMEOUT_TEST_MS in (80,240)
   def tp_piece(offset,more,data,session):
    body=struct.pack('!I',offset|more)+data
    return struct.pack('!HHIHHBBBB',101,1,len(body)+8,1,session,1,1,0x20,0)+body
   if os.environ.get('SECURE_TEST_EVIDENCE'):
    output=pathlib.Path(os.environ['SECURE_TEST_EVIDENCE']);output.mkdir(parents=True,exist_ok=True)
    (output/'config.toml').write_text(config)
    shutil.copyfile(loaded_paths[cert],output/'certificate.pem');shutil.copyfile(client_trust,output/'trust.pem')
    (output/'tp-vectors.json').write_text(json.dumps(dict(timeout_ms=TP_TIMEOUT_TEST_MS,gap_ms=140,first=tp_piece(0,1,b'a'*16,2).hex(),last=tp_piece(16,0,b'z',2).hex(),expected='expired' if TP_TIMEOUT_TEST_MS==80 else 'complete'),indent=2)+'\n')
   client.stdin.write(tp_piece(0,1,b'a'*16,2));client.stdin.flush()
   time.sleep(.14)
   client.stdin.write(tp_piece(16,0,b'z',2));client.stdin.flush()
   if TP_TIMEOUT_TEST_MS==80:
    try:outn(client,1,timeout=.35);raise AssertionError('expired DTLS TP was delivered')
    except TimeoutError:pass
   else:
    h=outn(client,16);assert h[14]==128 and outn(client,17)==b'a'*16+b'z'
   client.stdin.write(tp_piece(16,0,b'n',3));client.stdin.flush()
   time.sleep(.01)
   client.stdin.write(tp_piece(0,1,b'a'*16,3));client.stdin.flush()
   h=outn(client,16);assert outn(client,17)==b'a'*16+b'n'
   print(f'PASS independent OpenSSL DTLS TP timeout={TP_TIMEOUT_TEST_MS}ms / gap=140ms / new-session recovery')
  bad_args=args.copy();bad_args[bad_args.index('localhost')]='wrong.invalid'
  bad=subprocess.Popen(bad_args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE);clients.append(bad)
  stdout,stderr=bad.communicate(wire(101,b'must not route'),timeout=8)
  assert bad.returncode!=0 and not stdout,(bad.returncode,stdout,stderr)
  print('PASS DTLS hostname mismatch rejected without application response')
  print('PASS prepared TLS/DTLS contexts survive missing PEM paths and unrelated configuration attaches')
  for path,loaded in loaded_paths.items():loaded.rename(path)
  # A second daemon exercises the real remote proxy and outbound TLS/DTLS paths.
  remote_config=config.replace('[[services]]','[[remote_services]]\naddress="127.0.0.1"').replace('[[services.methods]]','[[remote_services.methods]]')
  remote_config=remote_config.replace(f'tp_reassembly_timeout_ms={TP_TIMEOUT_TEST_MS}',f'tp_reassembly_timeout_ms={TP_TIMEOUT_TEST_MS}\nclient_id_prefix={{value=42,bits=8}}')
  remote_path=tmp/'remote.toml';remote_path.write_text(remote_config);remote_ipc=tmp/'consumer.sock'
  consumer_daemon=subprocess.Popen([str(ROOT/'target/debug/someipxd'), '--socket',str(remote_ipc),'--config',str(remote_path)],stdout=log,stderr=log)
  for _ in range(200):
   if remote_ipc.exists():break
   if consumer_daemon.poll() is not None:raise RuntimeError('consumer daemon failed')
   time.sleep(.01)
  consumer=socket.socket(socket.AF_UNIX);consumer.connect(str(remote_ipc));consumer.settimeout(10)
  send(consumer,{'id':1,'session':None,'command':{'Attach':{'name':'test-consumer','config':remote_config}}})
  consumer_session=recv(consumer)['Result']['result']['Ok']['Attached']['session'];consumer_seq=1
  # A remote declaration does not itself request service use. Acquire the
  # method interest before waiting for proxy registration; transport remains
  # lazy until the first Call (PRS_SOMEIP_00708).
  for sid in [100,101]:
   consumer_seq+=1
   send(consumer,{'id':consumer_seq,'session':consumer_session,'command':{'Use':{'service':{'domain':'secure','service_id':sid,'instance_id':1,'major':1}}}})
   while True:
    used=recv(consumer).get('Result',{})
    if used.get('id')==consumer_seq:break
   assert 'Handle' in used['result']['Ok'],used
  deadline=time.monotonic()+5
  while True:
   consumer_seq+=1;send(consumer,{'id':consumer_seq,'session':consumer_session,'command':'Snapshot'})
   while True:
    snapshot=recv(consumer).get('Result',{})
    if snapshot.get('id')==consumer_seq:break
   view=snapshot['result']['Ok']['Snapshot']['value']
   services=view['objects']['services']
   if all(any(s['service']['service_id']==sid and s['providers']>0 and s['discovered'] and s['domain_online'] for s in services) for sid in [100,101]):break
   assert time.monotonic()<deadline,('remote providers did not become available',services)
   time.sleep(.01)
  assert not any(c['role']=='outbound' for c in view['connections']['active']),view['connections']
  assert all(not s['transport_ready'] for s in services if s['service']['service_id'] in [100,101]),services
  for sid in [100,101]:
   payload=bytes(range(256))*256
   consumer_seq+=1
   send(consumer,{'id':consumer_seq,'session':consumer_session,'command':{'Call':{'service':{'domain':'secure','service_id':sid,'instance_id':1,'major':1},'method':1,'payload':list(payload),'timeout_ms':8000,'fire_and_forget':False}}})
   while True:
    result=recv(consumer).get('Result',{})
    if result.get('id')==consumer_seq:break
   response=result['result']['Ok']['Response'];assert response['message_type']==128 and response['return_code']==0,response
   assert bytes(response['payload'])==payload
   consumer_seq+=1;send(consumer,{'id':consumer_seq,'session':consumer_session,'command':'Snapshot'})
   while True:
    snapshot=recv(consumer).get('Result',{})
    if snapshot.get('id')==consumer_seq:break
   view=snapshot['result']['Ok']['Snapshot']['value']
   secure_transport='tls' if sid==100 else 'dtls'
   ready=[c for c in view['connections']['active'] if c['role']=='outbound' and any(s['service_id']==sid for s in c['services'])]
   assert len(ready)==1 and ready[0]['transport']==secure_transport and ready[0]['state']=='ready',ready
   if secure_transport=='dtls':
    buffers=ready[0]['udp_buffers']
    assert buffers['receive_requested_bytes']==buffers['send_requested_bytes']==786432,buffers
    assert buffers['receive_actual_bytes']>0 and buffers['send_actual_bytes']>0,buffers
    assert 'udp_socket_drops' in ready[0],ready
   else:
    assert 'udp_buffers' not in ready[0] and 'udp_socket_drops' not in ready[0],ready
   assert ready[0]['peer']==f'127.0.0.1:{tlsport if sid==100 else dtlsport}',ready
   assert any(s['service']['service_id']==sid and s['transport_ready'] for s in view['objects']['services']),view['objects']['services']
   assert not any(c['role']=='outbound' and c['transport'] in ('tcp','udp') for c in view['connections']['active']),view['connections']
   assert seen_transports[sid]=={'Tls' if sid==100 else 'Dtls'},seen_transports
   assert last_origin[sid]['peer']==ready[0]['local'] and last_origin[sid]['client_id']>>8==42,last_origin
   print(f'PASS two-daemon {"TLS" if sid==100 else "DTLS TP"} outbound + inbound 65536-byte RR')
  stale=context.wrap_socket(socket.create_connection(('127.0.0.1',tlsport),timeout=3),server_hostname='localhost')
  stop.set();provider.shutdown(socket.SHUT_RDWR);provider.close();provider=None;thread.join(timeout=2)
  stale.settimeout(7)
  assert stale.recv(1)==b'', 'old security generation remained usable after owner detach'
  stale.close()
  deadline=time.monotonic()+7
  while True:
   probe=socket.socket();probe.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
   try:probe.bind(('127.0.0.1',tlsport));break
   except OSError:
    assert time.monotonic()<deadline,'old TLS listener not released'
    time.sleep(.01)
   finally:probe.close()
  provider=socket.socket(socket.AF_UNIX);provider.connect(str(ipc));provider.settimeout(10)
  send(provider,{'id':1,'session':None,'command':{'Attach':{'name':'test-provider-next','config':config}}})
  session=recv(provider)['Result']['result']['Ok']['Attached']['session'];seq=1
  # Connect as soon as prepare commits, before registering/providing or waiting for worker polling.
  fresh_socket=socket.create_connection(('127.0.0.1',tlsport),timeout=8)
  service={'domain':'secure','service_id':100,'instance_id':1,'major':1}
  for command in [{'RegisterMethod':{'service':service,'method':1}},{'Provide':{'service':service}}]:
   seq+=1;send(provider,{'id':seq,'session':session,'command':command})
   while True:
    event=recv(provider)
    if event.get('Result',{}).get('id')==seq:assert 'Ok' in event['Result']['result'];break
  stop.clear();thread=threading.Thread(target=echo,daemon=True);thread.start()
  with context.wrap_socket(fresh_socket,server_hostname='localhost') as fresh:
   fresh.sendall(wire(100,b'new generation'));h=readn(fresh,16);assert readn(fresh,struct.unpack('!I',h[4:8])[0]-8)==b'new generation'
  print('PASS detach joins old secure connections; replacement generation accepts fresh TLS connection')


 finally:
  for c in clients:
   if c.poll() is None:c.kill()
   c.wait()
  if consumer is not None:consumer.close()
  if consumer_daemon is not None:
   consumer_daemon.terminate()
   try:consumer_daemon.wait(timeout=3)
   except subprocess.TimeoutExpired:consumer_daemon.kill();consumer_daemon.wait()
  if provider is not None:provider.close()
  daemon.terminate()
  try:daemon.wait(timeout=3)
  except subprocess.TimeoutExpired:daemon.kill();daemon.wait()
  log.seek(0);print(log.read());log.close()
