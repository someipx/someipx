import socket
import struct
from struct import pack
from select import select
from time import monotonic,sleep
from wire import split_datagram

SERVICE=0x0101
HEADER=struct.Struct('>HHIHHBBBB')
def frame(b):return pack('>I',len(b))+b

def exact(stream,n):
    buf = bytearray()
    while len(buf)<n:
        chunk = stream.recv(n-len(buf))
        assert chunk, 'early TCP close'
        buf.extend(chunk)
    return bytes(buf)


def read_tcp(stream):
    head = exact(stream, HEADER.size)
    length = int.from_bytes(head[4:8], 'big') - 8
    assert 0 <= length <= 65535, length
    return head + exact(stream, length)


def message(method, session, kind, rc, body):
    return HEADER.pack(SERVICE, method, len(body)+8, 0x421, session, 1, 1, kind, rc) + body


def p04(prefix, counter, data_id, value):
    assert len(prefix)==8
    head = pack('>HHI', 20+len(value), counter, data_id)
    crc = 0xffffffff
    # Independent bitwise CRC-32/AUTOSAR (reflected polynomial).
    for octet in prefix + head + value:
        crc ^= octet
        for _ in range(8):
            crc = (crc >> 1) ^ (0xc8df352f if crc & 1 else 0)
    return head + pack('>I', crc ^ 0xffffffff) + value


class Peer:
    def __init__(self, net, stream, report):
        self.net = net
        self.stream = stream
        self.report = report
        self.session = 0

    def e2e_echo(self, number, params):
        method, data_id, value = params['method'], params['data_id'], bytes([params['value']])
        row = dict(case=f'SOMEIP_ETS_{number:03d}', transport='UDP', requests=[], replies=[], result='FAIL')
        self.report.append(row)
        for counter, fault, rc in [(0,None,0),(0,None,11),(7,None,12),(8,'crc',13),(8,'id',13),(8,'client',13),(8,'session',13),(8,'type',13),(8,'rc',13),(8,None,0)]:
            self.session += 1
            prefix=bytearray(message(method,self.session,0,0,b'')[8:16])
            index={'client':0,'session':3,'type':6,'rc':7}.get(fault)
            if index is not None: prefix[index]^=1
            body = bytearray(p04(prefix,counter,data_id+(fault=='id'),value))
            if fault=='crc': body[8] ^= 1
            raw=message(method,self.session,0,0,body)
            row['requests'].append(raw.hex())
            self.net.send(raw)
            reply=self.net.recv(65535)
            row['replies'].append(reply.hex())
            expected = b'' if fault else p04(message(method,self.session,0x81 if rc else 0x80,rc,b'')[8:16],counter,data_id,b'' if rc else value)
            assert reply==message(method,self.session,0x81 if rc else 0x80,rc,expected), reply.hex()
        row['result']='PASS'

    def exchange(self, case, probes, *, single_datagram=False, transport=None, notification=None):
        # Compare complete replies by Session ID: UDP may batch or reorder them.
        requests, pending = [], {}
        for method, body, expected in probes:
            self.session += 1
            requests.append(message(method, self.session, 0, 0, body))
            kind, rc = (0x81, 9) if expected is None else (0x80, 0)
            pending[self.session] = message(method, self.session, kind, rc, expected or b'')
        record = dict(case=f'SOMEIP_ETS_{case:03d}' if case is not None else None,
                      transport=transport or ('TCP' if probes[0][0] in (10,42,43) else 'UDP'),
                      requests=[m.hex() for m in requests], expected=[m.hex() for m in pending.values()],
                      replies=[], result='FAIL')
        self.report.append(record)
        if record['transport'] == 'TCP':
            self.stream.sendall(b''.join(requests))
        elif single_datagram:
            self.net.send(b''.join(requests))
        else:
            for request in requests:
                self.net.send(request)
        end = monotonic() + 3
        while pending or notification is not None:
            if record['transport'] == 'TCP':
                replies = [read_tcp(self.stream)]
            else:
                self.net.settimeout(max(0.001, end - monotonic()))
                replies = split_datagram(self.net.recv(65535))
            for reply in replies:
                record['replies'].append(reply.hex())
                seq = int.from_bytes(reply[10:12], 'big')
                if notification is not None and reply[14] == 2:
                    event, value = notification
                    assert seq and reply == HEADER.pack(SERVICE,event,8+len(value),0,seq,1,1,2,0)+value
                    notification = None
                    continue
                want = pending.pop(seq, None)
                if reply != want:
                    raise AssertionError((record['case'], seq, reply.hex(), want and want.hex()))
        record['result']='PASS'

def lifecycle(number,tester, discovery, stack):
    """Observe service withdrawal and the new offer, not just an eventual Getter."""
    sd = discovery.broadcast
    def stop_and_resume(number, *, check_connection=False):
        suspend = number in (89,164)
        tester.session += 1
        raw = message(2 if suspend else 1, tester.session, 1, 0, pack('>II',0,1) if suspend else b'')
        sd.setblocking(False)
        try:
            while sd.recv(65535): pass
        except BlockingIOError:
            pass
        t0 = monotonic()
        tester.net.send(raw)
        discovery.record['requests'].append(raw.hex())
        def matches(e):
            return (e['type'],e['service'],e['instance'],e['major'])==(1,SERVICE,1,1)
        discovery.receive(sd,lambda e: matches(e) and e['ttl']==0)
        if check_connection:
            # A FIN is readable as EOF; the tester, not the server, closes this connection.
            assert not select([tester.stream],[],[],.2)[0], 'server sent data or closed the stream after StopOffer'
            tester.stream.close()
        if number==164:
            # Only traffic for this fixture is present on the SD and business sockets.
            # On a loaded VM, select() can wake slightly past the 1.0 s suspension;
            # reject any business packet or any SD packet arriving before t0 + 0.95 s,
            # while letting a late wakeup proceed to verify the post-suspension Offer.
            ready = select([sd,tester.net],[],[],max(0,t0+.90-monotonic()))[0]
            if ready:
                assert tester.net not in ready, 'business traffic during suspension'
                assert monotonic()-t0 >= .95, 'traffic during suspension'
        msg,e = discovery.receive(sd,lambda e: matches(e) and e['ttl']>0)
        discovery.record['reoffer_after_seconds'] = monotonic()-t0
        assert discovery.record['reoffer_after_seconds'] >= .98
        endpoints = [msg.options[i] for run in (1,2) for i in range(e[f'index{run}'], e[f'index{run}']+e[f'count{run}'])]
        assert (tester.net.getpeername()) in {(o['address'],o['port']) for o in endpoints if o.get('protocol')==17}
        discovery.record['result']='PASS'

    def value(case,method,request,expected):
        tester.exchange(case,[(method,request,expected)])

    if number==59:
        value(59,39,b'*',b'*')
        value(59,38,b'',b'*')
        tester.session += 1
        invalid = bytearray(message(1,tester.session,1,0,b''))
        invalid[13] = 2
        tester.net.send(invalid)
        discovery.record['requests'].append(invalid.hex())
        assert not select([tester.net],[],[],.3)[0]
        discovery.record['result']='PASS'
        value(59,38,b'',b'*')
        value(59,39,b'+',b'+')
        stop_and_resume(59)
        value(59,38,b'',b'\x07')
        # Step 7 conflicts with resetInterface (§5.1.4) and ETS_146: record both answers.
        row = tester.report[-1]
        row.update(result='DIFFERS_FROM_TC8', reason='reset restores the initial Field value',
                   tc8_expected=message(38,tester.session,0x80,0,b'+').hex())

        return
    if number in (146,164):
        case=number
        value(case,38,b'',b'\x07')
        value(case,39,b'!',b'!')
        start = monotonic()
        stop_and_resume(case)
        if case == 146:
            sleep(max(0,3-(monotonic()-start)))
        value(case,38,b'',b'\x07')

        return
    if number==37:
        value(37,10,b'Z',b'Z')
        stop_and_resume(37,check_connection=True)
        return
    peers=[]
    for _ in range(4):
        sock=stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
        sock.connect(tester.net.getpeername())
        peers.append(Peer(sock,tester.stream,tester.report))
    for visit in range(2):
        current=b'\x07'
        for i,(getter,setter,initial,new) in enumerate([
            (38,39,current,b'A'),(37,None,b'\x01',None),(38,39,b'A',b'B'),
            (40,41,frame(b'\x01\x02'),frame(b'AB')),
        ]):
            peers[i].exchange(89,[(getter,b'',initial)])
            if setter:
                peers[i].exchange(89,[(setter,new,new)])
        if not visit: stop_and_resume(89)
    # Both visits deliberately write these Fields. Leave the running provider
    # ready for the next subscription and check its state through its Getters.
    for getter, setter, initial in ((38,39,b'\x07'), (40,41,frame(b'\x01\x02'))):
        value(89,setter,initial,initial)
        value(89,getter,b'',initial)
