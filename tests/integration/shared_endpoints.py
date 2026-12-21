#!/usr/bin/env python3
"""Two services share one endpoint; removing an owner preserves the other's connection."""
import os,pathlib,select,socket,ssl,struct,subprocess,tempfile,threading,time
from network_smoke import ROOT,port,request,recv,send,exact
OPENSSL=os.environ.get('OPENSSL_CLI','/opt/homebrew/opt/openssl@3/bin/openssl' if os.uname().sysname=='Darwin' else 'openssl')
def frame(sid,payload):return struct.pack('!HHIHHBBBB',sid,1,len(payload)+8,1,1,1,1,0,0)+payload
def readout(p,n):
 b=b'';deadline=time.monotonic()+8
 while len(b)<n:
  left=deadline-time.monotonic()
  if left<=0 or not select.select([p.stdout],[],[],max(left,0))[0]:raise TimeoutError('DTLS reply')
  part=os.read(p.stdout.fileno(),n-len(b))
  if not part:raise EOFError(p.stderr.read())
  b+=part
 return b
with tempfile.TemporaryDirectory(prefix='someipx-shared-') as tmp:
 tmp=pathlib.Path(tmp);cert=tmp/'cert';key=tmp/'key'
 subprocess.run([OPENSSL,'req','-x509','-newkey','rsa:2048','-nodes','-keyout',str(key),'-out',str(cert),'-days','1','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost'],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
 for transport in ['udp','tcp','tls','dtls']:
  datagram=transport in ['udp','dtls'];pnum=port(socket.SOCK_DGRAM if datagram else socket.SOCK_STREAM);path=tmp/f'{transport}.sock';log=open(tmp/f'{transport}.log','w+')
  daemon=subprocess.Popen([str(ROOT/'target/debug/someipxd'),'--log-console', '--socket',str(path)],stdout=log,stderr=log);apps=[];client=None;openssl=None;threads=[]
  try:
   for _ in range(200):
    if path.exists():break
    assert daemon.poll() is None;time.sleep(.01)
   for sid in [100,101]:
    config=f'''schema_version=1
[[domains]]
name="local"
interface="{'lo0' if os.uname().sysname=='Darwin' else 'lo'}"
address="127.0.0.1"
[[security_profiles]]
name="test"
trust_file="{cert}"
certificate_file="{cert}"
private_key_file="{key}"
server_name="localhost"
[[services]]
{'security="test"' if transport in ['tls','dtls'] else ''}
{'udp_port' if datagram else 'tcp_port'}={pnum}
domain="local"
service_id={sid}
instance_id=1
major=1
[[services.methods]]
id=1
transport="{transport}"
'''
    app=socket.socket(socket.AF_UNIX);app.settimeout(10);app.connect(str(path));apps.append(app)
    session=request(app,None,1,{'Attach':{'name':f'owner-{sid}','config':config}})['Attached']['session'];sk={'domain':'local','service_id':sid,'instance_id':1,'major':1}
    request(app,session,2,{'RegisterMethod':{'service':sk,'method':1}});request(app,session,3,{'Provide':{'service':sk}})
    def echo(app=app,session=session):
     seq=4
     try:
      while True:
       invocation=recv(app).get('Event',{}).get('Invocation')
       if invocation:
        send(app,{'id':seq,'session':session,'command':{'Reply':{'token':invocation['token'],'message_type':128,'return_code':0,'payload':invocation['payload']}}});seq+=1
     except (OSError,EOFError):pass
    thread=threading.Thread(target=echo,daemon=True);thread.start();threads.append(thread)
   if transport=='dtls':
    openssl=subprocess.Popen([OPENSSL,'s_client','-dtls1_2','-connect',f'127.0.0.1:{pnum}','-CAfile',str(cert),'-verify_return_error','-verify_hostname','localhost','-quiet'],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
   elif transport=='udp':client=socket.socket(type=socket.SOCK_DGRAM);client.settimeout(5)
   else:
    client=socket.create_connection(('127.0.0.1',pnum),timeout=5)
    if transport=='tls':client=ssl.create_default_context(cafile=str(cert)).wrap_socket(client,server_hostname='localhost')
   def exchange(sid):
    payload=f'service-{sid}'.encode();b=frame(sid,payload)
    if openssl:
     openssl.stdin.write(b);openssl.stdin.flush();h=readout(openssl,16);body=readout(openssl,struct.unpack('!I',h[4:8])[0]-8)
    elif datagram:client.sendto(b,('127.0.0.1',pnum));reply,_=client.recvfrom(2048);h,body=reply[:16],reply[16:]
    else:client.sendall(b);h=exact(client,16);body=exact(client,struct.unpack('!I',h[4:8])[0]-8)
    return h,body
   def call(sid):
    h,body=exchange(sid);payload=f'service-{sid}'.encode()
    assert struct.unpack('!H',h[:2])[0]==sid and h[14:16]==b'\x80\0' and body==payload,(h,body)
   for _ in range(4):call(100);call(101)
   apps[0].shutdown(socket.SHUT_RDWR);apps[0].close();threads[0].join(timeout=1)
   deadline=time.monotonic()+5
   while True:
    gone,_=exchange(100)
    if gone[14:16]==b'\x81\x02':break
    assert time.monotonic()<deadline, 'removed service remains in endpoint table'
    time.sleep(.01)
   for _ in range(4):call(101)
   print(f'PASS {transport.upper()} shared endpoint / ServiceID routing / same connection survives other owner detach',flush=True)
  finally:
   if client:client.close()
   if openssl:openssl.kill();openssl.wait()
   for app in apps:app.close()
   daemon.terminate()
   try:daemon.wait(timeout=8)
   except subprocess.TimeoutExpired:daemon.kill();daemon.wait()
   log.seek(0);print(log.read());log.close()
