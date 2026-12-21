"""Discovery and field checks for the independent loopback ETS peer."""
import os
import socket
from time import monotonic, sleep
from select import select
import struct

import wire

HOST = '127.0.0.1'
GROUP = '239.255.43.71'
SERVICE = 0x0101


class Discovery:
    def __init__(self, stack, sd, report, source=HOST, net=None):
        self.sd = sd
        self.report = report
        self.seq = 0
        if net is None:
            net = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
            net.bind((source, 0))
        self.net = net
        self.net.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(HOST))
        self.broadcast = stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
        self.broadcast.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, 'SO_REUSEPORT'):
            self.broadcast.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        self.broadcast.bind((GROUP, sd))
        self.broadcast.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                                  socket.inet_aton(GROUP) + socket.inet_aton(HOST))

    def start(self, number):
        self.record = dict(case=f'SOMEIP_ETS_{number:03d}', transport='SD', requests=[], replies=[], result='FAIL')
        self.report.append(self.record)

    def send(self, entries, options=(), multicast=False, flags=0xc0):
        self.seq += 1
        data = wire.discovery(entries, options, session=self.seq,flags=flags)
        self.net.sendto(data, (GROUP if multicast else HOST, self.sd))
        self.record['requests'].append(data.hex())

    def receive(self, sock, predicate):
        end = monotonic() + 2
        while monotonic() < end:
            sock.settimeout(max(.001, end-monotonic()))
            raw, addr = sock.recvfrom(65535)
            if addr != (HOST, self.sd):
                continue
            for frame in wire.split_datagram(raw):
                msg = wire.decode(frame)
                self.record['replies'].append(frame.hex())
                for entry in msg.entries:
                    if predicate(entry):
                        assert (msg.protocol,msg.interface,msg.message_type,msg.return_code)==(1,1,2,0)
                        return msg, entry
        raise TimeoutError(self.record['case'])


    @staticmethod
    def offered(e):
        return (e['type'],e['service'],e['instance'],e['major'],e.get('minor')) == (1,SERVICE,1,1,0) and e['ttl'] > 0

    @staticmethod
    def check_endpoints(msg, entry, udp, tcp):
        options = [msg.options[i] for n in (1,2)
                   for i in range(entry[f'index{n}'],entry[f'index{n}']+entry[f'count{n}'])]
        assert {(o['address'],o['protocol'],o['port']) for o in options if o['type']==4} == {
            (HOST,6,tcp),(HOST,17,udp)}

    def offer(self, sock, udp, tcp):
        msg, entry = self.receive(sock, self.offered)
        self.check_endpoints(msg, entry, udp, tcp)
        return msg.request

    def session_wrap(self, count, udp, tcp):
        # Only one Find outstanding. Cyclic or PRS_SOMEIPSD_00423 half-cycle
        # multicast announcements belong to a different counter and never
        # substitute for a missing unicast reply.
        entry = wire.entry(0, SERVICE, 1, 1, minor=0)
        self.net.connect((HOST, self.sd))
        self.broadcast.setblocking(False)
        try:
            while self.broadcast.recv(65535):
                pass
        except BlockingIOError:
            pass
        # Synchronize with a fresh Offer so Find #1 arrives within the first
        # half of cyclic_offer_ms (400 ms) and gets a unicast response.
        self.offer(self.broadcast, udp, tcp)
        self.record['replies'].clear()
        self.broadcast.setblocking(False)
        try:
            while self.broadcast.recv(65535):
                pass
        except BlockingIOError:
            pass
        self.net.setblocking(False)
        try:
            while self.net.recv(65535):
                pass
        except BlockingIOError:
            pass
        self.net.settimeout(2)
        # Offset the tester's counter by one: copying the Find header into the
        # Offer must fail, including on either side of the tester's own wrap.
        primer = wire.discovery([wire.entry(0, SERVICE+1, 1, 1, minor=0)], session=1)
        self.net.send(primer)
        self.record['unmatched_find'] = primer.hex()
        self.record['checked_unicast_offers'] = 0
        self.record['multicast_find_responses'] = 0
        last_raw = None
        start = monotonic()
        i = 0
        find_index = 1
        multicast_responses = 0
        while i < count:
            session = i % 65535 + 1
            reboot = i < 65535
            find = wire.discovery([entry], session=find_index % 65535 + 1,
                                  flags=0xc0 if find_index < 65535 else 0x40)
            find_index += 1
            self.net.send(find)
            deadline = monotonic() + 2.0
            raw = None
            while raw is None:
                remaining = deadline - monotonic()
                ready = select([self.net, self.broadcast], [], [], remaining)[0] if remaining > 0 else []
                if not ready:
                    self.record['elapsed_seconds'] = monotonic() - start
                    self.record['last_sent_find'] = find.hex()
                    if last_raw is not None:
                        self.record['last_received_offer'] = last_raw.hex()
                    raise TimeoutError('timed out')
                if self.net in ready:
                    raw = self.net.recv(65535)
                    if self.broadcast in ready:
                        try:
                            while self.broadcast.recv(65535):
                                pass
                        except BlockingIOError:
                            pass
                    break
                # Only multicast became readable. Under host scheduling pauses
                # >= half of cyclic_offer_ms, PRS_SOMEIPSD_00423 legitimately
                # answers a Find via multicast and resets the cyclic timer
                # without advancing the peer's unicast Session ID counter.
                saw_multicast_offer = False
                try:
                    while True:
                        mraw, maddr = self.broadcast.recvfrom(65535)
                        if maddr != (HOST, self.sd):
                            continue
                        for frame in wire.split_datagram(mraw):
                            mmsg = wire.decode(frame)
                            for mentry in mmsg.entries:
                                if self.offered(mentry):
                                    assert (mmsg.protocol, mmsg.interface, mmsg.message_type, mmsg.return_code) == (1, 1, 2, 0)
                                    self.check_endpoints(mmsg, mentry, udp, tcp)
                                    saw_multicast_offer = True
                except BlockingIOError:
                    pass
                if saw_multicast_offer:
                    # Wait briefly in case a cyclic multicast Offer raced ahead
                    # of a unicast reply that is already on the way.
                    grace = min(0.05, max(0.0, deadline - monotonic()))
                    if select([self.net], [], [], grace)[0]:
                        raw = self.net.recv(65535)
                        break
                    multicast_responses += 1
                    self.record['multicast_find_responses'] = multicast_responses
                    assert multicast_responses <= 64, (
                        f'too many multicast Find responses ({multicast_responses}) '
                        f'at checked_unicast_offers={i}'
                    )
                    break
            if raw is None:
                continue
            last_raw = raw
            msg = wire.decode(raw)
            assert (msg.is_sd, msg.protocol, msg.interface, msg.message_type, msg.return_code) == (True,1,1,2,0)
            assert len(msg.entries) == 1 and self.offered(msg.entries[0]), raw.hex()
            self.check_endpoints(msg, msg.entries[0], udp, tcp)
            assert (msg.request, bool(msg.flags & 0x80)) == (session, reboot), (i+1,raw.hex())
            i += 1
            self.record['checked_unicast_offers'] = i
            if i == 1 or i >= 65535:
                self.record['requests'].append(find.hex())
                self.record['replies'].append(raw.hex())
        self.record['elapsed_seconds'] = monotonic() - start

    def check_find(self, params, udp, tcp):
        for major, minor in params['queries']:
            self.offer(self.broadcast,udp,tcp)
            for i in range(params['count']):
                options=[wire.ipv4_option(HOST,udp)] if params['endpoint'] else []
                self.send([wire.entry(0,SERVICE,1,major,minor=minor,count1=len(options))],options,params['multicast'])
                if i+1<params['count']: sleep(.1)
            self.offer(self.net,udp,tcp)
            self.net.setblocking(False)
            try:
                while self.net.recv(65535): pass
            except BlockingIOError:
                pass

    def flag_zero(self, udp, tcp):
        # Synchronize with a fresh cyclic Offer. A second multicast Offer well
        # before the 400 ms cycle cannot be the next periodic announcement.
        self.broadcast.setblocking(False)
        try:
            while self.broadcast.recv(65535): pass
        except BlockingIOError:
            pass
        self.offer(self.broadcast,udp,tcp)
        self.net.setblocking(False)
        try:
            while self.net.recv(65535): pass
        except BlockingIOError:
            pass
        t0=monotonic()
        self.send([wire.entry(0,SERVICE,1,1,minor=0)],multicast=True,flags=0x80)
        self.offer(self.broadcast,udp,tcp)
        elapsed=monotonic()-t0
        assert elapsed < .2, elapsed
        assert not select([self.net],[],[],.15)[0], 'unexpected unicast Offer'
        self.record.update(result='DIFFERS_FROM_TC8', multicast_response_seconds=elapsed,
                           reason='default policy sends a multicast rather than unicast Offer')

    def subscription(self, options, *, group=5, ttl=20, service=SERVICE, instance=1, major=1,
                     accepted=True, together=False, split=False, count=None):
        args = dict(kind=6,service=service,instance=instance,major=major,eventgroup=group,
                    count1=count if count is not None else (1 if split else len(options)),index2=1 if split else 0,count2=1 if split else 0)
        entries = ([wire.entry(**args,ttl=0)] if together else []) + [wire.entry(**args,ttl=ttl)]
        self.send(entries, options)
        if ttl:
            _, e = self.receive(self.net, lambda e: (e['type'],e['service'],e['instance'],e['major'],e.get('eventgroup'))
                                == (7,service,instance,major,group))
            assert e['ttl'] == (ttl if accepted else 0), e

    def initial(self, notices, wanted):
        seen = set()
        end = monotonic()+2
        while seen != set(wanted) and monotonic()<end:
            notices.settimeout(max(.001,end-monotonic()))
            data = notices.recv(65535)
            for frame in wire.split_datagram(data):
                msg = wire.decode(frame)
                self.record['replies'].append(frame.hex())
                assert (msg.service,msg.protocol,msg.interface,msg.message_type,msg.return_code)==(SERVICE,1,1,2,0)
                assert msg.request >> 16 == 0 and msg.request & 65535
                assert msg.method not in seen and msg.payload == wanted[msg.method]
                seen.add(msg.method)
        assert seen == set(wanted)


    def address(self, number, stack):
        if number==163:
            with socket.socket(type=socket.SOCK_DGRAM) as listener:
                listener.bind((HOST,0))
                denied=next(ip for ip in ('127.0.0.3','127.0.0.4')
                            if ip!=os.environ.get('SOMEIPX_ETS_ALTERNATE_IP'))
                self.subscription([wire.ipv4_option(denied,listener.getsockname()[1])],accepted=False)
            self.record.update(result='PASS_WITH_CORRECTION',reason='use an unlisted loopback IP instead of the public IP in step 1')
            return
        alternate=os.environ['SOMEIPX_ETS_ALTERNATE_IP']
        if number==120:
            notices=stack.enter_context(socket.socket(type=socket.SOCK_DGRAM))
            notices.bind((alternate,0))  # Only an address actually owned by this host can be used.
            endpoint=wire.ipv4_option(*notices.getsockname())
            self.subscription([endpoint])
            self.initial(notices,{0x8005:b'\x01',0x8006:b'\x07',0x8007:b'\0\0\0\x02\x01\x02'})
            self.subscription([endpoint],ttl=0)
            self.record.update(result='PASS_WITH_CORRECTION',subscription_source=self.net.getsockname(),
                               received_at=notices.getsockname(),reason='return ACK to tester SD endpoint, not to DUT itself')
        else:
            with socket.socket(type=socket.SOCK_DGRAM) as listener:
                listener.bind((HOST,0))
                other=Discovery(stack,self.sd,self.report,source=alternate)
                other.record=self.record
                other.subscription([wire.ipv4_option(HOST,listener.getsockname()[1])],accepted=False)
                other.record['result']='PASS'

    def multiple_groups(self, notices, stream, read_tcp):
        with socket.socket(type=socket.SOCK_DGRAM) as other:
            other.bind((HOST,0))
            ep = wire.ipv4_option(*other.getsockname())
            tcp = wire.ipv4_option(*stream.getsockname(),protocol=6)
            entries = [wire.entry(6,SERVICE,1,1,ttl=20,eventgroup=g,count1=2 if g==2 else 1)
                       for g in (2,5,6)]
            self.send(entries,[ep,tcp])
            pending={2,5,6}
            end=monotonic()+2
            while pending:
                self.net.settimeout(max(.001,end-monotonic()))
                data,source=self.net.recvfrom(65535)
                assert source==(HOST,self.sd)
                for raw in wire.split_datagram(data):
                    msg=wire.decode(raw)
                    self.record['replies'].append(raw.hex())
                    for e in msg.entries:
                        if e['type']!=7: continue
                        assert (e['service'],e['instance'],e['major'],e['ttl'])==(SERVICE,1,1,20)
                        pending.remove(e['eventgroup'])
            msg=wire.decode(read_tcp(stream))
            self.record['replies'].append(msg.raw.hex())
            assert (msg.method,msg.payload)==(0x8008,b'\x09')
            for g in (2,5,6):
                self.subscription([ep,tcp] if g==2 else [ep],group=g,ttl=0)
        self.record['result']='PASS'


    def reboot_history(self, notices, initial):
        ep=wire.ipv4_option(*notices.getsockname())
        for multicast in (True,False):
            for seq in (4,5,1):
                if seq==5: sleep(1)
                if multicast:
                    # Multicast and unicast are read from separate sockets. Wait for the
                    # Find response before sending the Subscribe from this reboot.
                    self.broadcast.setblocking(False)
                    try:
                        while self.broadcast.recv(65535): pass
                    except BlockingIOError:
                        pass
                    offered=lambda e: e['type']==1 and e['service']==SERVICE and e['ttl']>0
                    self.receive(self.broadcast,offered)
                    self.seq=seq-1
                    self.send([wire.entry(0,SERVICE,1,1,minor=0)],multicast=True)
                    self.receive(self.net,offered)
                self.seq=seq-1
                self.subscription([ep])
                if seq==5:
                    assert not select([notices],[],[],.25)[0], 'renewal replayed the Field initial values'
                else:
                    self.initial(notices,initial)
            self.subscription([ep],ttl=0)
        self.record['result']='PASS'

    def reboot_events(self, notices, stream, read_tcp, events, initial):
        ep=wire.ipv4_option(*notices.getsockname())
        tcp=wire.ipv4_option(*stream.getsockname(),protocol=6)
        self.seq=0
        self.subscription([ep,tcp],group=2)
        self.initial(notices,initial)
        msg = wire.decode(read_tcp(stream))
        self.record['replies'].append(msg.raw.hex())
        assert (msg.method,msg.payload)==(0x8008,b'\x09')
        trigger=wire.message(SERVICE,3,0x4210094,message_type=1,payload=struct.pack('>III',0,3,1))
        events.send(trigger)
        self.record['requests'].append(trigger.hex())
        self.initial(notices,{0x8001:b'*'})
        for duplicate in (False,True):
            self.seq=4
            self.send([wire.entry(0,SERVICE,1,1,minor=0)])
            if duplicate:
                assert not select([notices],[],[],1.3)[0], 'notification after peer reboot'
            else:
                self.initial(notices,{0x8001:b'+'})
        self.record['result']='PASS'


    def reject_subscription(self, params, notices, stream):
        ep=wire.ipv4_option(*notices.getsockname())
        args=params.copy()
        kind=args.pop('endpoint','udp')
        with socket.socket(type=socket.SOCK_STREAM) as unused:
            unused.bind((HOST,0))
            opts={'udp':[ep], 'port_zero':[wire.ipv4_option(HOST,0)],'none':[],
                  'unspecified':[wire.ipv4_option('0.0.0.0',notices.getsockname()[1])],
                  'unconnected_tcp':[ep,wire.ipv4_option(*unused.getsockname(),protocol=6)],
                  'unknown':[ep,wire.ipv4_option(*stream.getsockname(),protocol=6,kind=0x77)]}[kind]
            self.subscription(opts,accepted=False,**args)

    def subscribe_case(self, number, notices, stream, read_tcp, initial):
        ep=wire.ipv4_option(*notices.getsockname())
        tcp_ep=wire.ipv4_option(*stream.getsockname(),protocol=6)
        if number in (92,111):
            if number == 92:
                self.subscription([ep],ttl=0)
            else:
                self.send([], [ep])
            # No unicast reply to this request; an immediate valid subscription
            # on this same socket afterwards proves the return path is live.
            self.net.settimeout(.25)
            try:
                data = self.net.recv(65535)
            except socket.timeout:
                pass
            else:
                raise AssertionError((number, data.hex()))
            self.subscription([ep])
            self.initial(notices,initial)
            self.subscription([ep],ttl=0)
            self.record['result'] = 'PASS'
        elif number==155:
            for _ in range(2):
                self.subscription([ep])
                self.initial(notices,initial)
                self.subscription([ep],ttl=0)
                assert not select([self.net,notices],[],[],.1)[0]
            self.record.update(result='PASS_WITH_CORRECTION',reason='send Subscribe again after StopSubscribe')
        else:
            both = number in (86,173)
            group = 2 if both else 5
            udp_ep = ep
            if number == 144:
                opt = bytearray(ep); opt[3] = opt[8] = 0x55; udp_ep = bytes(opt)
            opts = [udp_ep,tcp_ep] if both else [udp_ep]
            for iteration in range(2 if number in (107,173) else 1):
                if number == 175:
                    # Empty, valid Configuration option outside the referenced run.
                    self.subscription(opts+[bytes.fromhex('0002010000')],group=group,count=len(opts))
                else:
                    self.subscription(opts,group=group,split=(number==173 and iteration==0),
                                  together=(number==107 and iteration==1))
                self.initial(notices,initial)
                if both:
                    msg = wire.decode(read_tcp(stream))
                    self.record['replies'].append(msg.raw.hex())
                    assert (msg.service,msg.method,msg.payload,msg.message_type,msg.return_code)==(SERVICE,0x8008,b'\x09',2,0)
                if number==173 and iteration==0:
                    self.subscription(opts,group=group,ttl=0)
            self.subscription(opts,group=group,ttl=0)
            self.record['result'] = 'PASS'

    def event_case(self, number, params, notices, stream, read_tcp, events, multicast, initial):
        ep=wire.ipv4_option(*notices.getsockname())
        tcp_ep=wire.ipv4_option(*stream.getsockname(),protocol=6)
        method,event,group=(params[k] for k in ("method","event","group"))
        opts = [ep,tcp_ep] if group==2 else [ep]
        self.subscription(opts,group=group,ttl=3 if number==95 else 20)
        if group!=6:
            self.initial(notices,initial)
        if group==2:
            msg = wire.decode(read_tcp(stream))
            self.record['replies'].append(msg.raw.hex())
            assert (msg.service,msg.method,msg.payload)==(SERVICE,0x8008,b'\x09')
        if number==95:
            sleep(3.2)
        elif number==108:
            self.subscription(opts,group=group,ttl=0)
        request = wire.message(SERVICE,method,0x4210000+number,message_type=1,payload=struct.pack('>III',0,1,1))
        events.send(request)
        self.record['requests'].append(request.hex())
        if number in (95,108):
            notices.settimeout(.4)
            try:
                data = notices.recv(65535)
            except socket.timeout:
                pass
            else:
                raise AssertionError((number,data.hex()))
        else:
            if event==0x8003:
                raw = read_tcp(stream)
            else:
                receiver = multicast if group==6 else notices
                receiver.settimeout(2)
                raw = receiver.recv(65535)
            self.record['replies'].append(raw.hex())
            msg = wire.decode(raw)
            assert (msg.service,msg.method,msg.protocol,msg.interface,msg.message_type,msg.return_code)==(SERVICE,event,1,1,2,0)
            assert msg.request>>16==0 and msg.request & 65535
            if number==149:
                from methods import p04
                assert msg.payload==p04(raw[8:16],0,params['data_id'],b'*'), msg.payload.hex()
            else:
                assert msg.payload==(b'\0\0\0\x02*\xff' if method==4 else b'*')
            self.subscription(opts,group=group,ttl=0)
        self.record['result'] = 'PASS'
