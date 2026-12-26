"""Independent stdlib implementation of the canonical binary, dual-lane IPC.

Dictionaries make test expectations readable; no JSON framing is sent to daemon.
"""
import array
import json
import os
import select
import socket
import struct
import weakref
from collections import deque

ERRORS = ['InvalidConfig','Conflict','NotOwner','StaleHandle','AlreadyReleased','Unavailable','Timeout','Cancelled','Disconnected','ResourceExhausted','InvalidMessage','Unsupported','Transport','Internal']
RESOURCE_CAUSES = [None,'ItemsExhausted','BytesExhausted','SingleItemTooLarge','IdSpaceExhausted','AllocFailed']
STATES = ['WaitingService','WaitingTransport','PendingAck','Active','Rejected','Expired','Recovering','Closed']
PEERS = weakref.WeakKeyDictionary()

def exact(stream, size):
    result = bytearray()
    use_recvmsg = stream.family == socket.AF_UNIX and not hasattr(stream, 'getpeercert')
    ancbuf = socket.CMSG_SPACE(struct.calcsize('i') * 4)
    while len(result) < size:
        if use_recvmsg:
            chunk, ancdata, _, _ = stream.recvmsg(size - len(result), ancbuf)
            for level, ctype, data in ancdata:
                if level == socket.SOL_SOCKET and ctype == socket.SCM_RIGHTS:
                    fds = array.array('i')
                    fds.frombytes(data[:len(data) - (len(data) % fds.itemsize)])
                    for fd in fds:
                        os.close(fd)
        else:
            chunk = stream.recv(size - len(result))
        if not chunk: raise EOFError()
        result.extend(chunk)
    return bytes(result)

class Encoder:
    def __init__(self): self.meta=bytearray(); self.payload=b''
    def number(self, fmt, value): self.meta.extend(struct.pack('!'+fmt,value))
    def string(self, value):
        value=value.encode(); self.number('I',len(value)); self.meta.extend(value)
    def session(self, value):
        for key in ['boot','id','generation']: self.number('Q',value[key])
    def key(self, value):
        self.string(value['domain']); self.number('H',value['service_id']); self.number('H',value['instance_id']); self.number('B',value['major'])
    def option(self, fmt, value):
        self.number('B',value is not None)
        if value is not None: self.number(fmt,value)
    def events(self, values):
        self.number('I',len(values))
        for value in values: self.number('H',value)
    def opt_str(self, value):
        self.number('B', value is not None)
        if value is not None: self.string(value)
    def error(self, value):
        self.number('B', ERRORS.index(value['code']))
        self.string(value['message'])
        cause = value.get('resource_cause')
        self.number('B', 0 if cause is None else RESOURCE_CAUSES.index(cause))
    def grant_key(self, value):
        self.number('Q', value['issuer_boot']); self.number('Q', value['grant_id'])
    def command(self, command):
        name,fields=(command,{}) if isinstance(command,str) else next(iter(command.items()))
        tags={'Attach':1,'Close':2,'Find':3,'Provide':4,'Use':5,'Release':6,'RegisterMethod':7,'RegisterEvent':8,'RegisterField':9,'Subscribe':10,'Publish':11,'UpdateField':12,'Call':13,'Reply':14,'Cancel':15,'Snapshot':16,'BindData':18,'AcquireService':19,'CallWithToken':20,'SubscribeWithToken':21,'RequireServiceTokens':22,'TraceRequests':23,'CallbackObservation':24,'DirectDetach':27,'ReloadSecurity':30,'PauseDomain':31,'ResumeDomain':32}
        wire_prefix=fields.get('initial_wire_prefix' if name=='RegisterField' else 'wire_prefix')
        tag=tags[name] | (WIRE_PREFIX_FLAG if wire_prefix is not None else 0)
        self.number('B',tag)
        if name=='Attach': self.string(fields['name']); self.string(fields['config'])
        elif name=='BindData': self.session(fields['session']); self.string(fields['credential'])
        elif name=='Find':
            self.string(fields['domain']); self.number('H',fields['service_id']); self.option('H',fields.get('instance_id')); self.option('B',fields.get('major')); self.option('I',fields.get('minor'))
        elif name in ['Provide','Use']: self.key(fields['service'])
        elif name=='AcquireService': self.key(fields['service']); self.number('I',fields['minor'])
        elif name=='Release': self.number('Q',fields['handle'])
        elif name=='RegisterMethod':
            self.key(fields['service']); self.number('H',fields['method'])
        elif name=='RegisterEvent':
            self.key(fields['service']); self.number('H',fields['event'])
        elif name=='RegisterField':
            self.key(fields['service']); self.number('H',fields['field'])
            for key in ['getter','setter','notifier']: self.option('H',fields.get(key))
            initial=fields.get('initial'); self.number('B',initial is not None)
            if initial is not None: self.payload=bytes(initial)
        elif name in ['Subscribe','SubscribeWithToken']:
            self.key(fields['service']) if name=='Subscribe' else self.number('Q',fields['handle'])
            self.events(fields['events'])
        elif name in ['Publish','UpdateField']:
            self.number('Q',fields['handle']); self.payload=bytes(fields['payload'])
            if name=='UpdateField': self.number('B',fields['notify'])
        elif name in ['Call','CallWithToken']:
            self.key(fields['service']) if name=='Call' else self.number('Q',fields['handle'])
            self.number('H',fields['method']); self.payload=bytes(fields['payload']); self.number('Q',fields['timeout_ms'])
            if name=='Call': self.number('B',fields['fire_and_forget'])
        elif name=='Reply':
            self.number('B',fields.get('confirm',True)); self.number('Q',fields['token']); self.number('B',fields.get('message_type',128)); self.number('B',fields['return_code']); self.payload=bytes(fields['payload']); self.number('B',fields.get('sdk_failure',0))
            if wire_prefix is not None:
                raw=bytes(wire_prefix); assert len(raw)==8; self.meta.extend(raw)
                wire_prefix=None
            timing=fields.get('timing'); self.number('B',timing is not None)
            if timing is not None:
                for field in ('sdk_received','callback_started','reply_submitted','write_started'): self.number('Q',timing[field])
        elif name=='CallbackObservation': self.number('Q',fields['token']); self.number('B',fields['state'])
        elif name=='TraceRequests':
            for field in ('service_id','method','seconds'): self.number('H',fields[field])
            self.number('B',fields.get('include_direct',False))
        elif name=='Cancel': self.number('Q',fields['operation']); self.number('B',fields.get('deadline_elapsed',False))
        elif name=='DirectDetach':
            self.grant_key(fields['key']); self.number('Q',fields['generation']); self.error(fields['reason'])
        elif name in ('PauseDomain','ResumeDomain'):
            self.string(fields['domain'])
        if wire_prefix is not None:
            raw=bytes(wire_prefix); assert len(raw)==8; self.meta.extend(raw)
        return int(name in ['Publish','UpdateField','Call','CallWithToken'] or (name=='Reply' and bool(self.payload)) or name=='BindData' or (name=='RegisterField' and fields.get('initial') is not None))

def frame(request):
    enc=Encoder(); enc.number('Q',request['id']); enc.number('B',request.get('session') is not None)
    if request.get('session') is not None: enc.session(request['session'])
    lane=enc.command(request['command'])
    return struct.pack('!4sHHII',b'SXIP',2,lane,len(enc.meta)+len(enc.payload),len(enc.meta))+enc.meta+enc.payload,lane

WIRE_PREFIX_FLAG = 0x80

class Decoder:
    def __init__(self, meta, payload): self.meta=meta; self.payload=list(payload); self.pos=0
    def option(self, fmt): return self.number(fmt) if self.number('B') else None
    def number(self, fmt):
        size=struct.calcsize('!'+fmt); value=struct.unpack_from('!'+fmt,self.meta,self.pos)[0]; self.pos+=size; return value
    def string(self):
        size=self.number('I'); data=self.meta[self.pos:self.pos+size]; self.pos+=size; return data.decode()
    def request_context(self):
        context = {k: self.number('Q') for k in ('daemon_boot', 'trace_id', 'deadline_unix_ms')}
        if self.number('B'):
            context['deadline_local'] = dict(kind=self.number('B'), deadline_ns=self.number('Q'))
        else:
            context['deadline_local'] = None
        origin = self.number('B')
        if origin == 0:
            context['origin'] = 'Unknown'
        elif origin == 1:
            context['origin'] = {'Local': dict(application=self.string(), session_id=self.number('Q'))}
        elif origin in (4, 6):
            size = 4 if origin == 4 else 16
            addr = socket.inet_ntop(socket.AF_INET if origin == 4 else socket.AF_INET6, self.meta[self.pos:self.pos+size])
            self.pos += size
            if origin == 6:
                self.number('I')  # flow information is not part of the printable endpoint
                scope = self.number('I')
                addr = '[' + addr + ('%' + str(scope) if scope else '') + ']'
            peer = f"{addr}:{self.number('H')}"
            transport = ['Local', 'Udp', 'Tcp', 'Tls', 'Dtls'][self.number('B')]
            context['origin'] = {'Network': dict(peer=peer, transport=transport, client_id=self.number('H'), session_id=self.number('H'))}
        else:
            raise ValueError('invalid request origin')
        return context
    def session(self): return {key:self.number('Q') for key in ['boot','id','generation']}
    def key(self): return dict(domain=self.string(),service_id=self.number('H'),instance_id=self.number('H'),major=self.number('B'))
    def opt_str(self): return self.string() if self.number('B') else None
    def opt_error(self): return self.error() if self.number('B') else None
    def grant_key(self): return dict(issuer_boot=self.number('Q'), grant_id=self.number('Q'))
    def direct_role(self):
        tag=self.number('B')
        if tag==0: return 'Caller'
        if tag==1: return 'Provider'
        raise AssertionError(('direct role',tag))
    def direct_peer_ref(self):
        return dict(session=self.session(), application=self.string())
    def control_resource_ref(self):
        return dict(session=self.session(), handle=self.number('Q'))
    def direct_grant(self):
        return dict(channel=self.number('Q'),key=self.grant_key(),generation=self.number('Q'),role=self.direct_role(),
                    service=self.key(),minor=self.number('I'),
                    methods=[self.number('H') for _ in range(self.number('I'))],
                    fire_and_forget=[self.number('H') for _ in range(self.number('I'))],
                    subscription=self.number('Q') or None,
                    provider_resource=self.control_resource_ref(),
                    token_resource=self.control_resource_ref(),
                    peer=self.direct_peer_ref())
    def error(self):
        code=ERRORS[self.number('B')]; message=self.string(); cause=RESOURCE_CAUSES[self.number('B')]
        return dict(code=code,message=message,resource_cause=cause)
    def wire_prefix(self, has_prefix):
        if not has_prefix:
            return None
        data=self.meta[self.pos:self.pos+8]; self.pos+=8; assert len(data)==8; return bytes(data)
    def client_id_map(self):
        count=self.number('I')
        return {self.string():self.number('H') for _ in range(count)}
    def reply(self):
        raw_tag=self.number('B')
        has_prefix=bool(raw_tag & WIRE_PREFIX_FLAG)
        tag=raw_tag & ~WIRE_PREFIX_FLAG
        if has_prefix and tag != 4: raise AssertionError(('reply wire_prefix tag',tag))
        if tag==1: return {'Attached':dict(session=self.session(),local_client_id=self.number('H'),e2e_client_ids=self.client_id_map())}
        if tag==2: return {'Handle':dict(handle=self.number('Q'))}
        if tag==3: return 'Accepted'
        if tag==4:
            mt=self.number('B'); rc=self.number('B'); prefix=self.wire_prefix(has_prefix)
            out=dict(message_type=mt,return_code=rc,payload=self.payload)
            if prefix is not None: out['wire_prefix']=prefix
            return {'Response':out}
        if tag==5: return {'Snapshot':dict(value=json.loads(self.string()))}
        if tag==6: return {'BindRequired':dict(session=self.session(),credential=self.string())}
        raise AssertionError(('reply tag',tag))
    def event(self):
        raw_tag=self.number('B')
        has_prefix=bool(raw_tag & WIRE_PREFIX_FLAG)
        tag=raw_tag & ~WIRE_PREFIX_FLAG
        if has_prefix and tag not in (4,8,9): raise AssertionError(('event wire_prefix tag',tag))
        if tag==1: return {'Discovered':dict(service=self.key(),minor=self.number('I'),available=bool(self.number('B')))}
        if tag==2: return {'Service':dict(service=self.key(),minor=self.option('I'),discovered=bool(self.number('B')),transport_ready=bool(self.number('B')))}
        if tag==3: return {'Subscription':dict(handle=self.number('Q'),state=STATES[self.number('B')])}
        if tag in [4,8]:
            subscription=self.number('Q') if tag==8 else None
            service=self.key(); event=self.number('H'); prefix=self.wire_prefix(has_prefix)
            out=dict(subscription=subscription,service=service,event=event,payload=self.payload)
            if prefix is not None: out['wire_prefix']=prefix
            return {'Notification':out}
        if tag==10: return {'InspectCallback':dict(token=self.number('Q'))}
        if tag==9:
            sampled=bool(self.number('B')); token=self.number('Q'); service=self.key(); method=self.number('H'); ff=bool(self.number('B')); ctx=self.request_context(); prefix=self.wire_prefix(has_prefix)
            out=dict(sampled=sampled,token=token,service=service,method=method,payload=self.payload,fire_and_forget=ff,context=ctx)
            if prefix is not None: out['wire_prefix']=prefix
            return {'Invocation':out}
        if tag==6: return {'Gap':dict(dropped=self.number('Q'))}
        if tag==7: return {'Closed':dict(reason=self.error())}
        if tag==11: return {'DirectAttach':dict(grant=self.direct_grant())}
        if tag==13: return {'DirectDetach':dict(key=self.grant_key(),generation=self.number('Q'),reason=self.error(),drain=bool(self.number('B')))}
        raise AssertionError(('event tag',tag))

def read(stream):
    magic,version,lane,size,metadata=struct.unpack('!4sHHII',exact(stream,16))
    assert magic==b'SXIP' and version==2 and lane in [0,1]
    assert 0<metadata<=size<=32*1024*1024
    body=exact(stream,size); decoder=Decoder(body[:metadata],body[metadata:]); tag=decoder.number('B')
    if tag==1:
        ident=decoder.number('Q'); ok=decoder.number('B'); value={'Result':dict(id=ident,result={'Ok':decoder.reply()} if ok else {'Err':decoder.error()})}
    elif tag==2: value={'Event':decoder.event()}
    else: raise AssertionError(('server tag',tag))
    assert decoder.pos==metadata,(decoder.pos,metadata,value)
    return value

def send(stream, request):
    encoded,lane=frame(request)
    if isinstance(request['command'],dict) and 'Attach' in request['command']:
        stream.sendall(encoded); first=read(stream); result=first.get('Result',{}).get('result',{})
        state={'data':None,'pending':deque()}; PEERS[stream]=state
        if 'Err' in result: state['pending'].append(first); return
        binding=result['Ok']['BindRequired']; data=socket.socket(socket.AF_UNIX); data.settimeout(stream.gettimeout()); data.connect(stream.getpeername())
        bind,_=frame(dict(id=request['id'],session=binding['session'],command={'BindData':binding}))
        data.sendall(bind); assert read(data)['Result']['result']=={'Ok':'Accepted'}
        state['data']=data; weakref.finalize(stream,data.close)
        ready=read(stream); assert ready['Result']['result']['Ok']['Attached']['session']==binding['session']
        state['pending'].append(ready); return
    state=PEERS.get(stream)
    (state['data'] if lane and state else stream).sendall(encoded)

def recv(stream):
    state=PEERS.get(stream)
    if not state: return read(stream)
    if state['pending']: return state['pending'].popleft()
    lanes=[stream]+([state['data']] if state['data'] is not None else [])
    ready,_,_=select.select(lanes,[],[],stream.gettimeout())
    if not ready: raise socket.timeout('IPC receive deadline')
    return read(ready[0])
