"""Cross-session races on one local daemon, using only valid product operations."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import os
from pathlib import Path
import select
import socket
import subprocess
import tempfile
import threading
import time

from async_load import close_app
from ipc import PEERS
from lifecycle_health import connect
from network_smoke import ROOT, port, recv, send, wire
from service_tokens import Peer

KEY = dict(domain='race',service_id=4660,instance_id=1,major=1)


def race(pool, *jobs):
    gate = threading.Barrier(len(jobs),timeout=3)
    def start(job):
        gate.wait()
        return job()
    return [f.result(timeout=6) for f in [pool.submit(start, job) for job in jobs]]


def overload(provider, udp):
    # Submit one new call at a time while retaining its reply route. The old
    # per-application count no longer rejects at 128; the UDP socket still has
    # a bounded route table (UDP_PENDING_ROUTES), with explicit overflow and recovery.
    udp_pending_routes = 1024
    with socket.socket(type=socket.SOCK_DGRAM) as net:
        net.connect(('127.0.0.1',udp)); net.settimeout(2)
        pending = []
        for seq in range(1, udp_pending_routes + 2):
            payload = seq.to_bytes(2,'big')
            net.send(wire(payload,session=seq))
            stop=time.monotonic()+2
            while True:
                lanes=[net,provider.socket,PEERS[provider.socket]['data']]
                ready=select.select(lanes,[],[],max(0,stop-time.monotonic()))[0]
                assert ready,'valid call neither delivered nor refused'
                if net in ready:
                    reply=net.recv(2048)
                    assert reply == wire(b'',session=seq,kind=0x81)[:15]+bytes([4]), reply.hex()
                    break
                provider.read()
                if provider.events and 'Invocation' in provider.events[-1]:
                    pending.append(provider.events.pop()['Invocation'])
                    break
            if len(pending)!=seq:
                break
        assert (len(pending), seq) == (udp_pending_routes, udp_pending_routes + 1), (
            'unexpected UDP reply route limit', len(pending), seq)
        for call in pending:
            provider.ok({'Reply':dict(token=call['token'],return_code=0,payload=call['payload'])})
            seq=int.from_bytes(bytes(call['payload']),'big')
            assert net.recv(2048)==wire(bytes(call['payload']),session=seq,kind=0x80)
        recovery_session = udp_pending_routes + 2
        net.send(wire(b'recovered',session=recovery_session))
        call=provider.event('Invocation')
        provider.ok({'Reply':dict(token=call['token'],return_code=0,payload=call['payload'])})
        assert net.recv(2048)==wire(b'recovered',session=recovery_session,kind=0x80)
        return len(pending)


def method_handover(pool, path, config, caller, anchor):
    register = {'RegisterMethod': dict(service=KEY, method=2)}
    current = Peer(path, 'first-owner', config)
    try:
        handle = current.ok(register)['Handle']['handle']
        current.ok({'Provide': dict(service=KEY)})
        for cycle in range(8):
            successor = Peer(path, f'next-owner-{cycle}', config)
            try:
                successor.ok({'Provide': dict(service=KEY)})
                def retire():
                    if cycle % 2:
                        close_app(current.socket)
                    else:
                        current.ok({'Release': dict(handle=handle)})

                _, result = race(pool, retire, lambda: successor.command(register))
                # Close returns before the daemon necessarily processes EOF.
                # Only an ownership conflict is valid until retirement completes.
                deadline = time.monotonic() + 2
                while 'Err' in result:
                    assert result['Err']['code'] == 'Conflict' and time.monotonic() < deadline, result
                    time.sleep(.005)
                    result = successor.command(register)
                handle = result['Ok']['Handle']['handle']
                for method, owner in [(2, successor), (1, anchor)]:
                    marker = [cycle, method]
                    call = caller.submit({'Call': dict(service=KEY, method=method, payload=marker,
                                                       timeout_ms=1000, fire_and_forget=False)})
                    invocation = owner.event('Invocation')
                    assert invocation['payload'] == marker
                    owner.ok({'Reply': dict(token=invocation['token'], return_code=0, payload=marker)})
                    assert caller.result(call)['Ok']['Response']['payload'] == marker
            except BaseException:
                close_app(successor.socket)
                raise
            close_app(current.socket)
            current = successor
        current.ok({'Release': dict(handle=handle)})
    finally:
        close_app(current.socket)


def run():
    with tempfile.TemporaryDirectory(prefix='sx-race-') as tmp, ExitStack() as stack:
        path=str(Path(tmp)/'sdk')
        daemon=subprocess.Popen([ROOT/'target/debug/someipxd','--socket',path])
        def stop():
            daemon.terminate();daemon.wait(timeout=8)
        stack.callback(stop)
        connect(path,daemon).close()
        pool=stack.enter_context(ThreadPoolExecutor(max_workers=6))
        udp=port(socket.SOCK_DGRAM)
        config=f"""schema_version=1
[[domains]]
name="race"
interface="{'lo0' if os.uname().sysname=='Darwin' else 'lo'}"
address="127.0.0.1"
[[services]]
domain="race"
service_id=4660
instance_id=1
major=1
udp_port={udp}
[[services.methods]]
id=1
transport="udp"
[[services.methods]]
id=2
transport="udp"
[[services.events]]
id=32769
transport="udp"
groups=[1]
"""
        anchor=Peer(path,'anchor',config);stack.callback(close_app,anchor.socket)
        def attach(i):
            with connect(path,daemon) as stream:
                try:
                    text=config if i%2==0 else config.replace('major=1','major=1\nminor=3')
                    send(stream,dict(id=1,session=None,command={'Attach':dict(name=f'attach-{i}',config=text)}))
                    result=recv(stream)['Result']['result']
                    if i%2==0: assert 'Attached' in result['Ok'],result
                    else: assert result['Err']['code']=='InvalidConfig' and 'conflicting definition' in result['Err']['message'],result
                finally:
                    close_app(stream)
        race(pool,*(lambda i=i:attach(i) for i in range(6)))
        anchor.ok({'RegisterMethod':dict(service=KEY,method=1)})
        event=anchor.ok({'RegisterEvent':dict(service=KEY,event=32769)})['Handle']['handle']
        anchor.ok({'Provide':dict(service=KEY)})
        caller=Peer(path,'caller',config);stack.callback(close_app,caller.socket)
        caller.ok({'Use':dict(service=KEY)})
        method_handover(pool, path, config, caller, anchor)
        def subscribe(app):
            return app.ok({'Subscribe':dict(service=KEY,events=[32769])})['Handle']['handle']
        old=Peer(path,'old-subscriber',config);old.ok({'Use':dict(service=KEY)})
        subscribe(old)
        for cycle in range(9):
            with ExitStack() as iteration:
                partner=Peer(path,f'partner-{cycle}',config);iteration.callback(close_app,partner.socket)
                method=partner.ok({'RegisterMethod':dict(service=KEY,method=2)})['Handle']['handle']
                partner.ok({'Provide':dict(service=KEY)})
                if cycle==0:
                    accepted=overload(anchor,udp)
                new=Peer(path,f'subscriber-{cycle}',config)
                new.ok({'Use':dict(service=KEY)})
                race(pool,lambda:close_app(old.socket),lambda:subscribe(new))
                old=new
                anchor.ok({'Publish':dict(handle=event,payload=[cycle])})
                assert old.event('Notification')['payload']==[cycle]
                call=caller.submit({'Call':dict(service=KEY,method=2,payload=[cycle],timeout_ms=3000,fire_and_forget=False)})
                inv=partner.event('Invocation')
                assert inv['payload']==[cycle]
                def cancel():
                    caller.ok({'Cancel':dict(operation=call)})
                def retire_or_reply():
                    if cycle%3==0: close_app(partner.socket);return None
                    return partner.command({'Reply':dict(token=inv['token'],return_code=0,payload=[cycle])})
                _,response=race(pool,cancel,retire_or_reply)
                result=caller.result(call)
                if response is None:
                    assert result['Err']['code'] in ('Cancelled','Disconnected'),result
                elif 'Ok' in response:
                    assert result['Ok']['Response']['payload']==[cycle]
                else:
                    assert response['Err']['code']=='StaleHandle' and result['Err']['code']=='Cancelled',(response,result)
                if cycle%3==1:
                    partner.ok({'Release':dict(handle=method)})
                state=caller.ok('Snapshot')['Snapshot']['value']
                assert state['pending_calls']==0 and call not in caller.results
        close_app(old.socket)
        print(f'PASS six concurrent attachments, {accepted} held UDP calls before E_NOT_READY, recovery, nine provider/subscriber and call races, eight method ownership handovers')


if __name__ == '__main__':
    run()
