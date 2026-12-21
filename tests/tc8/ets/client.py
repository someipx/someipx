"""Observe the ETS client through its UDP controls and its actual SD traffic."""
import json
import socket
import subprocess
from select import select
from time import monotonic, sleep
from struct import pack

import wire
from discovery import HOST, SERVICE

INSTANCE = 0xf4


def command(sd,peer,method,payload=b'\0'):
    peer.session += 1
    data = wire.message(SERVICE,method,(0x421 << 16) | peer.session,
                        message_type=1,payload=payload)
    peer.net.send(data)
    sd.record['requests'].append(data.hex())

def find(e):
    return (e['type'],e['service'],e['instance'],e['major']) == (0,SERVICE,INSTANCE,1)

def offer(sd,port,ttl,protocol=17):
    sd.send([wire.entry(1,SERVICE,INSTANCE,1,ttl=ttl,minor=0,count1=1)],
            [wire.ipv4_option(HOST,port,protocol)])

def subscription(sd,positive=True):
    msg,e=sd.receive(sd.net,lambda e:(e['type'],e['service'],e['instance'],e['major'],e.get('eventgroup'))
                    ==(6,SERVICE,INSTANCE,1,50) and bool(e['ttl'])==positive)
    return msg,e

def check_value(sd,peer,getter,value,last):
    end=monotonic()+2
    while monotonic()<end:
        peer.session+=1
        request=wire.message(SERVICE,getter,request=(0x421<<16)|peer.session)
        peer.net.send(request)
        sd.record['requests'].append(request.hex())
        data=peer.net.recv(512)
        sd.record['replies'].append(data.hex())
        want=lambda b:wire.message(SERVICE,getter,request=(0x421<<16)|peer.session,message_type=0x80,payload=bytes([b]))
        if data==want(value): return
        assert data==want(last),data.hex()
        sleep(.01)
    raise AssertionError('ETS client did not deliver the event')



def activation(number,sd,peer):
    def observe(sock, seconds, forbidden):
        deadline=monotonic()+seconds
        while (left:=deadline-monotonic())>0 and select([sock],[],[],left)[0]:
            data,source=sock.recvfrom(65535)
            if source!=(HOST,sd.sd): continue
            for raw in wire.split_datagram(data):
                sd.record['replies'].append(raw.hex())
                assert not any(forbidden(e) for e in wire.decode(raw).entries), (sd.record['case'],raw.hex())

    with socket.socket(type=socket.SOCK_DGRAM) as remote:
        remote.bind((HOST,0))
        if number in (99,100,101,98):
            command(sd,peer,47)
            sd.receive(sd.broadcast,find)
            if number==99:
                # Activating the client must not withdraw the local server.
                sd.receive(sd.broadcast,lambda e: e['type']==1 and e['service']==SERVICE and e['instance']==1 and e['ttl'])
                peer.exchange(number,[(8,b'A',b'A')])
            elif number==100:
                for _ in range(3):
                    sd.receive(sd.broadcast,find)
                observe(sd.broadcast,.85,find)
            elif number==101:
                offer(sd,remote.getsockname()[1],0)
                observe(sd.broadcast,.85,find)
            elif number==98:
                for _ in range(3):
                    offer(sd,remote.getsockname()[1],3)
                    observe(sd.net,.15,lambda e:e['type']==6 and e['service']==SERVICE and e['instance']==INSTANCE)
                offer(sd,remote.getsockname()[1],0)
            command(sd,peer,48)
            # Drain Finds already sent before deactivation; the following observation
            # must remain quiet past the next scheduled repetition.
            observe(sd.broadcast,.12,lambda _:False)
            observe(sd.broadcast,.45,find)
            sd.record['result']='PASS'

            return

        def notify(sock,value,last, *, restore=False):
            msg,e=subscription(sd)
            opts=[msg.options[i] for n in (1,2) for i in range(e[f'index{n}'],e[f'index{n}']+e[f'count{n}'])]
            (opt,)=[o for o in opts if o.get('protocol')==17 and o['type']==4]
            assert opt['address']==HOST and opt['port']
            sd.send([wire.entry(7,SERVICE,INSTANCE,1,ttl=e['ttl'],eventgroup=50,reserved=e['reserved']&15)])
            # The client's Getter persists across cases. Deliver a final zero through
            # the same subscription and observe it before deactivating the client.
            for seq, (current, previous) in enumerate([(value,last)]+([(0,value)] if restore else []), 1):
                raw = wire.message(SERVICE,0x8001,request=seq,message_type=2,payload=bytes([current]))
                sock.sendto(raw,(HOST,opt['port']))
                sd.record['requests'].append(raw.hex())
                check_value(sd,peer,60,current,previous)

        start=monotonic()
        command(sd,peer,47,b'\x01' if number==84 else b'\0')
        sd.receive(sd.broadcast,find)
        if number==84: assert monotonic()-start>=.98
        command(sd,peer,50,pack('>II',0,10))
        offer(sd,remote.getsockname()[1],10)
        if number in (84,106):
            subscription(sd)
        elif number==105:
            notify(remote,8,0,restore=True)
        else:
            notify(remote,9,0)
            with socket.socket(type=socket.SOCK_DGRAM) as restarted:
                restarted.bind((HOST,0))
                sd.seq=0  # The next Offer has Session 1 and a replacement UDP endpoint.
                offer(sd,restarted.getsockname()[1],10)
                notify(restarted,10,9,restore=True)
        command(sd,peer,48)
        subscription(sd,positive=False)
        offer(sd,remote.getsockname()[1],0)
        sd.record['result']='PASS' if number in (84,106) else 'PASS_WITH_CORRECTION'
        if number in (82,105):
            sd.record['reason']='explicit subscribe control as specified by §5.1.4 and ETS_098'




def secondary_profile(number,profile,sd,peer,stack,ctl,ipc):
    tcp=profile=='tcp'
    remote=stack.enter_context(socket.socket(type=socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM))
    remote.bind((HOST,0))
    port=remote.getsockname()[1]
    if tcp and number!=97:
        remote.listen()
        remote.settimeout(3)
    elif tcp:
        remote.close()  # A bound socket can silently drop SYN on macOS. Use a closed port.
    else:
        remote.setsockopt(socket.IPPROTO_IP,socket.IP_MULTICAST_IF,socket.inet_aton(HOST))
        remote.setsockopt(socket.IPPROTO_IP,socket.IP_MULTICAST_LOOP,1)

    multicast_port=None
    if not tcp:
        with socket.socket(type=socket.SOCK_DGRAM) as reserve:
            reserve.bind((HOST,0))
            multicast_port=reserve.getsockname()[1]

    def subscribe():
        stream=None
        if tcp:
            stream,source=remote.accept()
            stack.enter_context(stream)
            stream.settimeout(3)
        msg,e=subscription(sd)
        opts=[msg.options[i] for n in (1,2) for i in range(e[f'index{n}'],e[f'index{n}']+e[f'count{n}'])]
        endpoint,=[o for o in opts if o['type']==4 and o.get('protocol')==(6 if tcp else 17)]
        if tcp:
            assert (endpoint['address'],endpoint['port'])==source
        else:
            assert endpoint['address']==HOST and endpoint['port']
        options=[] if tcp else [wire.ipv4_option('239.255.43.73',multicast_port,17,0x14)]
        sd.send([wire.entry(7,SERVICE,INSTANCE,1,ttl=e['ttl'],eventgroup=50,
                            reserved=e['reserved']&15,count1=len(options))],options)
        return stream

    command(sd,peer,47)
    sd.receive(sd.broadcast,find)
    command(sd,peer,50,pack('>II',0,10))
    offer(sd,port,10,6 if tcp else 17)
    if number==97:
        # An unused local TCP port rejects the first connection.
        # Require the daemon to report this exact peer before permitting a retry.
        target=f'{HOST}:{port}'
        deadline=monotonic()+3
        while monotonic()<deadline:
            reply=subprocess.check_output([ctl,'--socket',ipc,'status'],timeout=2)
            faults=json.loads(reply)['Ok']['Snapshot']['value']['connections']['health']['affected']
            refused=next((f for f in faults if f['peer']==target and f['error_kind']=='ConnectionRefused'),None)
            if refused: break
            sleep(.03)
        else: raise AssertionError(('first TCP attempt was not refused',target,faults))
        sd.record['first_connection_error']=refused
        remote=stack.enter_context(socket.socket(type=socket.SOCK_STREAM))
        remote.bind((HOST,port))
        remote.listen()
        remote.settimeout(3)
        offer(sd,port,10,6)
    stream=subscribe()
    if number==81:
        # Observe the old stream close and the replacement connection's source port.
        previous=stream.getpeername()
        sd.seq=0
        offer(sd,port,10,6)
        assert stream.recv(1)==b''
        replacement=subscribe()
        assert replacement.getpeername()!=previous
    elif number!=97:
        if not tcp:
            # Membership is installed asynchronously when the multicast Ack is consumed.
            sleep(.15)
        for seq, (current, previous) in enumerate([(8,0), (0,8)], 1):
            raw=wire.message(SERVICE,0x8003 if tcp else 0x800b,request=seq,message_type=2,
                             payload=bytes([current]))
            if tcp:
                stream.sendall(raw)
            else:
                remote.sendto(raw,('239.255.43.73',multicast_port))
            sd.record['requests'].append(raw.hex())
            check_value(sd,peer,59 if tcp else 61,current,previous)
    command(sd,peer,48)
    subscription(sd,positive=False)
    offer(sd,port,0,6 if tcp else 17)
    if number==97:
        sd.record['result']='PASS'
        return
    sd.record.update(result='PASS_WITH_CORRECTION',
                     reason='explicit subscribe control as specified by §5.1.4 and ETS_098')
