#!/usr/bin/env python3
"""Independent SD renewal/retry/Field peer. Local IPv4 UDP/multicast only.

Provider ACK and Field data share one destination socket so actual datagram order,
not the order of reading two sockets, establishes ACK-before-initial evidence.
"""
from concurrent.futures import ThreadPoolExecutor
from async_load import close_app
from application_races import race
from service_tokens import Peer
from log_record import parse_record
import argparse
import json
import os
import pathlib
import signal
import socket
import struct
import subprocess
import tempfile
import threading
import time
from ipc import recv, send
from lifecycle_health import connect
from network_smoke import ROOT, port, request
from sd_conformance import entry, endpoint


def run(out, retry_max, retry_delay_ms=None):
    out.mkdir(parents=True)
    control=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
    control.bind(('127.0.0.1',0))
    control.setsockopt(socket.IPPROTO_IP,socket.IP_MULTICAST_IF,socket.inet_aton('127.0.0.1'))
    sd,provider_port=port(socket.SOCK_DGRAM),port(socket.SOCK_DGRAM)
    group='239.255.43.21'
    delay=retry_delay_ms if retry_delay_ms is not None else (80 if retry_max else 120)
    interface='lo0' if os.uname().sysname=='Darwin' else 'lo'
    config=f'''schema_version=1
[[domains]]
name="renewal"
interface="{interface}"
address="127.0.0.1"
[domains.discovery]
local_port={sd}
target="{group}:{sd}"
[domains.discovery.offer]
initial_delay_min_ms=0
initial_delay_max_ms=0
cyclic_offer_ms=1000
[domains.discovery.subscription]
request_response_min_ms=30
request_response_max_ms=30
retry_delay_ms={delay}
retry_max={retry_max}
[[services]]
domain="renewal"
service_id=4660
instance_id=1
major=1
udp_port={provider_port}
groups=[1,2]
[[services.events]]
id=32769
transport="udp"
groups=[1,2]
[[services.events]]
id=32770
transport="udp"
groups=[1,2]
[[services.fields]]
name="field"
notifier=32770
[[remote_services]]
address="127.0.0.1"
domain="renewal"
service_id=4661
instance_id=1
major=1
udp_port={control.getsockname()[1]}
ttl_seconds=1
groups=[1]
[[remote_services.events]]
id=32769
transport="udp"
groups=[1]
[[remote_services.events]]
id=32770
transport="udp"
groups=[1]
[[remote_services.fields]]
name="field"
notifier=32770
'''
    (out/'config.toml').write_text(config)
    wire,results,messages,errors=[],[],[],[]
    seq=0
    def emit(entries,options=b'',multicast=False):
        nonlocal seq
        seq+=1
        body=b'\xc0\0\0\0'+struct.pack('!I',len(entries))+entries+struct.pack('!I',len(options))+options
        data=struct.pack('!HHIHHBBBB',65535,33024,len(body)+8,0,seq,1,1,2,0)+body
        target=(group,sd) if multicast else ('127.0.0.1',sd)
        stamp=time.monotonic_ns();control.sendto(data,target)
        wire.append(dict(direction='sent',target=target,monotonic_ns=stamp,hex=data.hex()))
        return stamp
    def read(seconds):
        control.settimeout(max(.001,seconds))
        try:data,source=control.recvfrom(65536)
        except socket.timeout:return None
        stamp=time.monotonic_ns()
        row=dict(direction='received',source=source,monotonic_ns=stamp,hex=data.hex())
        if data[:4]==b'\xff\xff\x81\0':
            n=struct.unpack('!I',data[20:24])[0];assert n%16==0 and 28+n<=len(data)
            row['entries']=[dict(kind=data[i],service=int.from_bytes(data[i+4:i+6],'big'),ttl=int.from_bytes(data[i+9:i+12],'big'),counter=data[i+13]&15,group=int.from_bytes(data[i+14:i+16],'big'),first=data[i+1],second=data[i+2],count=data[i+3]>>4,second_count=data[i+3]&15) for i in range(24,24+n,16)]
        else:
            assert source==('127.0.0.1',provider_port),source
            assert data[14]==2 and data[15]==0,data.hex()
            row['notification']=dict(event=int.from_bytes(data[2:4],'big'),payload=data[16:].hex())
        wire.append(row);return row
    def collect(seconds):
        end=time.monotonic()+seconds;rows=[]
        while time.monotonic()<end:
            row=read(end-time.monotonic())
            if row:rows.append(row)
        return rows
    def check(name,expected,actual):
        results.append(dict(case=name,expected=expected,actual=actual,passed=expected==actual))
    def exchange(name,entries,expected_initials,options=None,expected_ttls=None):
        emit(entries,endpoint(control.getsockname()[1]) if options is None else options)
        rows=collect(.18)
        acks=[e for row in rows for e in row.get('entries',[]) if e['kind']==7]
        values=[row['notification'] for row in rows if 'notification' in row]
        if expected_ttls is None: expected_ttls=[int.from_bytes(entries[i+9:i+12],'big') for i in range(0,len(entries),16) if entries[i]==6 and int.from_bytes(entries[i+9:i+12],'big')>0]
        check(name+'-ACK-TTLs',expected_ttls,[e['ttl'] for e in acks])
        check(name+'-Field-only',[dict(event=32770,payload='2a')]*expected_initials,values)
        if values:
            kinds=['ACK' if 'entries' in r else 'Field' for r in rows]
            check(name+'-ACK-before-initial',True,kinds.index('ACK')<kinds.index('Field'))
    key=dict(domain='renewal',service_id=4660,instance_id=1,major=1)
    with tempfile.TemporaryDirectory(prefix='sx-renewal-') as tmp,(out/'console.log').open('w') as log:
        log_cfg=pathlib.Path(tmp)/'daemon-log.toml'
        log_cfg.write_text(f'schema_version = 1\n[logging]\nfile = "{out/"daemon.log"}"\n')
        daemon=subprocess.Popen([str(ROOT/'target/debug/someipxd'),'--socket',tmp+'/ipc','--config',str(log_cfg)],stdout=log,stderr=log)
        apps=[];stop=threading.Event();thread=None
        try:
            app=connect(tmp+'/ipc',daemon);apps.append(app)
            ps=request(app,None,1,{'Attach':dict(name='renewal-provider',config=config)})['Attached']['session']
            pure=request(app,ps,2,{'RegisterEvent':dict(service=key,event=32769)})['Handle']['handle']
            request(app,ps,3,{'RegisterField':dict(service=key,field=1,getter=None,setter=None,notifier=32770,initial=[42])})
            request(app,ps,4,{'Provide':dict(service=key)})
            for _ in range(30):
                emit(entry(0,ttl=0))
                if any(e['kind']==1 for r in collect(.1) for e in r.get('entries',[])):break
            else:raise AssertionError('provider not ready')
            if retry_max:
                request(app,ps,5,{'Publish':dict(handle=pure,payload=[7])})
                exchange('first-subscription',entry(6,count=1,ttl=1),1)
                # This Field group needs an explicit unicast initial-value target;
                # a multicast-only client endpoint cannot satisfy that capability.
                mc=endpoint(control.getsockname()[1],kind=0x14,ip=group)
                emit(entry(6,count=1,counter=9,ttl=1),mc);invalid=collect(.18)
                check('Field-group-multicast-only-NACK',[0],[e['ttl'] for row in invalid for e in row.get('entries',[]) if e['kind']==7])
                check('Field-group-multicast-only-no-initial',[],[row['notification'] for row in invalid if 'notification' in row])
                exchange('valid-renewal',entry(6,count=1,ttl=1),0)
                exchange('same-packet-stop-subscribe',entry(6,count=1,ttl=0)+entry(6,count=1,ttl=1),1)
                exchange('renew-after-explicit-initial',entry(6,count=1,ttl=1),0)
                exchange('other-group-separate-message',entry(6,count=1,ttl=1,eventgroup=2),1)
                # A real expiration, not a Stop, must make the next Subscribe new.
                time.sleep(1.1)
                exchange('subscribe-after-provider-TTL-expiry',entry(6,count=1,ttl=1),1)
                pair=entry(6,count=1,ttl=0)+entry(6,count=1,ttl=1)
                exchange('two-positive-entries-one-initial',pair+entry(6,count=1,ttl=1),1)
                # Entries execute in order (00263). The second Stop revokes
                # A before its batched ACK can leave: retain A's reply as NACK,
                # then ACK/initialize B, never revive A via B's protocol tuple.
                exchange('two-explicit-pairs-first-revoked-before-ACK',pair+pair,1,expected_ttls=[0,1])
                both=(entry(6,count=1,ttl=0)+entry(6,count=1,ttl=0,eventgroup=2)+entry(6,count=1,ttl=1)+entry(6,count=1,ttl=1,eventgroup=2))
                exchange('same-message-two-groups-permitted-initials',both,2)
            consumer=connect(tmp+'/ipc',daemon);apps.append(consumer)
            cs=request(consumer,None,1,{'Attach':dict(name='renewal-consumer',config=config)})['Attached']['session']
            remote=dict(key,service_id=4661)
            request(consumer,cs,2,{'Use':dict(service=remote)})
            pure_subscription=request(consumer,cs,3,{'Subscribe':dict(service=remote,events=[32769])})['Handle']['handle']
            consumer.settimeout(.1)
            def observe():
                try:
                    while not stop.is_set():
                        try:message=recv(consumer)
                        except socket.timeout:continue
                        messages.append(dict(monotonic_ns=time.monotonic_ns(),message=message))
                except (OSError,EOFError):pass
                except Exception as error:errors.append(repr(error))
            thread=threading.Thread(target=observe,daemon=True);thread.start()
            def states(index):return [r['message']['Event']['Subscription']['state'] for r in messages[index:] if 'Subscription' in r['message'].get('Event',{})]
            ep=endpoint(control.getsockname()[1])
            def offer(multicast=True,ttl=10):return emit(entry(1,service=4661,count=1,ttl=ttl),ep,multicast)
            def ack(counter,ttl=1):emit(entry(7,service=4661,counter=counter,ttl=ttl))
            def subscriptions(rows):return [r for r in rows if any(e['kind']==6 and e['service']==4661 for e in r.get('entries',[]))]
            def shape(rows):return [[e['ttl'] for e in r['entries'] if e['kind']==6 and e['service']==4661] for r in subscriptions(rows)]
            def first(timeout=2,required=True):
                end=time.monotonic()+timeout
                while time.monotonic()<end:
                    row=read(end-time.monotonic())
                    if row and any(e['kind']==6 and e['service']==4661 and e['ttl']>0 for e in row.get('entries',[])):return row
                if required:raise AssertionError('no actual Subscribe')
                return None
            def restart(multicast=True,ttl=10):
                emit(entry(1,service=4661,count=1,ttl=0),ep);collect(.12)
                return offer(multicast,ttl)
            retry_quiet=max(.22,(delay/1000.0)*1.6)
            retry_budget=max(.6,(retry_max+1)*(delay/1000.0)*2.5+.4)
            def collect_retries(expected,initial=None):
                rows=[initial] if initial is not None else []
                deadline=time.monotonic()+retry_budget
                while len(rows)<expected and time.monotonic()<deadline:
                    row=read(min(.05,deadline-time.monotonic()))
                    if row and any(e['kind']==6 and e['service']==4661 for e in row.get('entries',[])):
                        rows.append(row)
                rows.extend(subscriptions(collect(retry_quiet)))
                return rows
            index=len(messages);sent=restart()
            rows=collect_retries(1+retry_max)
            check('configured-retry-count',1+retry_max,len(rows))
            check('multicast-loss-retry-pair',[[1]]+[[0,1]]*retry_max,shape(rows))
            check('retry-counter-stable',True,len({e['counter'] for row in rows for e in row['entries'] if e['kind']==6})==1)
            if retry_max:
                shared=True
                for row in rows[1:]:
                    raw=bytes.fromhex(row['hex']);length=struct.unpack('!I',raw[20:24])[0]
                    shared &= struct.unpack('!I',raw[24+length:28+length])[0]==12
                    shared &= all(e['first']==0 and e['count']==1 and e['second_count']==0 for e in row['entries'])
                check('retry-pair-shares-one-option-run',True,shared)
            gaps=[(rows[i]['monotonic_ns']-rows[i-1]['monotonic_ns'])/1e6 for i in range(1,len(rows))]
            check('configured-retry-delay-lower-bound',True,all(g>=delay-5 for g in gaps))
            check('multicast-response-delay',True,bool(rows) and (rows[0]['monotonic_ns']-sent)/1e6>=20)
            check('retry-exhaustion-silent',[],shape(collect(.25)))
            check('no-ACK-no-Active',False,'Active' in states(index))
            counter=rows[0]['entries'][-1]['counter']
            ack(counter);time.sleep(.1)
            check('late-ACK-after-exhaustion-live-offer','Active',states(index)[-1] if states(index) else None)
            # Sharing an already ACKed pure Event group is local work: do not
            # await renewal or send another Subscribe just for another app.
            late_event=connect(tmp+'/ipc',daemon);apps.append(late_event)
            les=request(late_event,None,1,{'Attach':dict(name='late-event-consumer',config=config)})['Attached']['session']
            request(late_event,les,2,{'Use':dict(service=remote)})
            late_event_sub=request(late_event,les,3,{'Subscribe':dict(service=remote,events=[32769])})['Handle']['handle']
            late_event.settimeout(.02);end=time.monotonic()+.15;late_states=[]
            while time.monotonic()<end:
                try:status=recv(late_event).get('Event',{}).get('Subscription')
                except socket.timeout:continue
                if status and status['handle']==late_event_sub:late_states.append(status['state'])
            check('late-pure-Event-shares-existing-Active-once',1,late_states.count('Active'))
            check('late-pure-Event-no-network-resubscribe',[],shape(collect(.05)))
            late_event.close()
            offer();renew=first();check('ACKed-renewal-no-stop',[[1]],shape([renew]));ack(counter,ttl=2);collect(.05)
            offer();missing=first();unacknowledged=collect_retries(1+retry_max,missing)
            check('active-renewal-loss-recovery',[[1]]+[[0,1]]*retry_max,shape(unacknowledged))
            current=[m['message']['Event']['Subscription']['state'] for m in messages if m['message'].get('Event',{}).get('Subscription',{}).get('handle')==pure_subscription]
            check('unacknowledged-renewal-retains-live-lease','Active',current[-1] if current else None)
            ack(counter);collect(.05)
            restart(False);one=first();offer(True);two=first();offer(True);three=first()
            check('unicast-to-first-multicast-exception',[[1],[1],[0,1]],shape([one,two,three]))
            counter=three['entries'][-1]['counter'];ack(counter);collect(.05)
            # A unicast-triggered retry does not request Field initials.
            restart(False);plain=collect_retries(1+retry_max)
            check('unicast-loss-retry-exception',[[1]]*(1+retry_max),shape(plain))
            counter=plain[0]['entries'][-1]['counter'];ack(counter,ttl=0);collect(.08)
            check('NACK-stops-retries',[],shape(collect(.25)))
            restart(False);pending=first();counter=pending['entries'][-1]['counter'];index=len(messages)
            ack(counter,ttl=0)
            check('early-NACK-cancels-remaining-retries',[],shape(collect(.45)))
            check('early-NACK-reports-Rejected',True,'Rejected' in states(index))
            view=json.loads(subprocess.check_output([str(ROOT/'target/debug/someipxctl'),'--socket',tmp+'/ipc']))['Ok']['Snapshot']['value']
            reasons=[f['details'] for f in view['recent_failures'] if f['kind']=='subscription_failures']
            assert any(r['stage']=='sd_ack' and r['reason']=='PeerNack' and r['service']['service_id']==4661 for r in reasons), reasons
            if retry_max:
                # A pending subscription must not be resurrected after Offer expires.
                index=len(messages);restart(True,ttl=1);expiring=first();counter=expiring['entries'][-1]['counter'];collect(1.18)
                check('offer-expired-recovering',True,'Recovering' in states(index))
                before=len(messages);ack(counter);time.sleep(.15)
                check('late-ACK-after-offer-expiry-ignored',False,'Active' in states(before))
                # Last ACK's original 1-second lease must be refreshed by the
                # ACK for an explicit initial-value request on the shared group.
                restart();r=first();counter=r['entries'][-1]['counter'];ack(counter);collect(.08)
                time.sleep(.45)
                send(consumer,dict(id=4,session=cs,command={'Subscribe':dict(service=remote,events=[32770])}))
                initial=first(.4,False);check('new-local-Field-stop-subscribe',[[0,1]],shape([initial] if initial else []))
                def destination(row):
                    data=bytes.fromhex(row['hex']);n=struct.unpack('!I',data[20:24])[0];pos=28+n;options=[]
                    while pos<len(data):
                        size=struct.unpack('!H',data[pos:pos+2])[0];options.append(data[pos:pos+3+size]);pos+=3+size
                    opt=options[row['entries'][-1]['first']]
                    assert opt[2]==4 and opt[9]==17,opt.hex()
                    return (socket.inet_ntoa(opt[4:8]),struct.unpack('!H',opt[10:12])[0])
                def field_initial(row):
                    data=struct.pack('!HHIHHBBBB',4661,32770,9,0,1,1,1,2,0)+b'\x2a'
                    address=destination(row);control.sendto(data,address)
                    wire.append(dict(direction='sent-initial',target=address,monotonic_ns=time.monotonic_ns(),hex=data.hex()))
                before=len(messages);field_initial(initial or r);time.sleep(.03)
                early=[m for m in messages[before:] if 'Notification' in m['message'].get('Event',{})]
                check('new-Field-no-initial-before-ACK',[],early)
                ack(counter,ttl=2);collect(.67)
                current=[m['message']['Event']['Subscription']['state'] for m in messages if m['message'].get('Event',{}).get('Subscription',{}).get('handle')==pure_subscription]
                check('explicit-initial-ACK-renews-lease','Active',current[-1] if current else None)
                time.sleep(.08)
                notifications=[m['message']['Event']['Notification'] for m in messages[before:] if 'Notification' in m['message'].get('Event',{})]
                check('new-Field-consumer-receives-initial',True,any(n['event']==32770 and n['payload']==[42] for n in notifications))
                # A second application selecting the SAME Field ID is a new local
                # consumer, even though group/event membership has not changed.
                late=connect(tmp+'/ipc',daemon);apps.append(late)
                ls=request(late,None,1,{'Attach':dict(name='late-field-consumer',config=config)})['Attached']['session']
                request(late,ls,2,{'Use':dict(service=remote)})
                request(late,ls,3,{'Subscribe':dict(service=remote,events=[32770])})
                same=first(.4,False);check('same-Field-new-application-stop-subscribe',[[0,1]],shape([same] if same else []))
                old_start=len(messages);field_initial(same or r)
                # The existing consumer receives the same datagram immediately.
                # Use its delivery as the barrier instead of spending part of the
                # 80 ms retry window in repeated socket timeouts before ACK.
                end=time.monotonic()+.4
                while time.monotonic()<end:
                    if any(m['message'].get('Event',{}).get('Notification',{}).get('event')==32770
                           for m in messages[old_start:]):
                        break
                    time.sleep(.001)
                ack(counter)
                late.settimeout(.1);end=time.monotonic()+.4;active=False;premature=[]
                while time.monotonic()<end:
                    try:events=recv(late).get('Event',{})
                    except socket.timeout:continue
                    if 'Notification' in events:premature.append(events['Notification'])
                    if events.get('Subscription',{}).get('state')=='Active':active=True;break
                check('same-Field-new-app-no-initial-before-ACK',[],premature)
                initial_value=None
                if active:
                    end=time.monotonic()+.4
                    while time.monotonic()<end:
                        try:value=recv(late).get('Event',{}).get('Notification')
                        except socket.timeout:continue
                        if value:initial_value=value['payload'];break
                check('same-Field-new-application-initial',[42],initial_value)
                time.sleep(.05)
                old_values=[m for m in messages[old_start:] if m['message'].get('Event',{}).get('Notification',{}).get('event')==32770]
                check('existing-Field-consumer-not-replayed-at-new-ACK',1,len(old_values))
                check('initial-request-not-repeated-without-new-consumer',[],shape(collect(.2)))
                late.close()
                handle=next(m['message']['Result']['result']['Ok']['Handle']['handle'] for m in messages if m['message'].get('Result',{}).get('id')==4)
                send(consumer,dict(id=5,session=cs,command={'Release':dict(handle=handle)}))
                collect(.08)
            # Release the last subscriber while a new renewal is awaiting ACK;
            # keep Use alive, so this specifically tests subscription cancellation.
            offer();first()
            send(consumer,dict(id=6,session=cs,command={'Release':dict(handle=pure_subscription)}))
            canceled=shape(collect(.45))
            check('last-subscriber-cancel-sends-one-stop',[[0]],canceled)
            check('last-subscriber-cancel-no-retries',[],shape(collect(.2)))
            if (retry_max,delay)==(2,80):
                # Both serializations are legal: inherit the active group or
                # open a new one. Reply only to Subscribe actually seen on UDP.
                prior=Peer(tmp+'/ipc','handover-old',config)
                successor=Peer(tmp+'/ipc','handover-new',config)
                try:
                    for client in (prior,successor):
                        client.ok({'Use':dict(service=remote)})
                    offer()
                    prior.ok({'Subscribe':dict(service=remote,events=[32769])})
                    sub=first()
                    address=destination(sub)
                    ack(sub['entries'][-1]['counter'])
                    while prior.event('Subscription')['state']!='Active':pass
                    with ThreadPoolExecutor(max_workers=2) as pool:
                        _,joined=race(pool,lambda:close_app(prior.socket),
                                      lambda:successor.ok({'Subscribe':dict(service=remote,events=[32769])}))
                    for row in subscriptions(collect(.22)):
                        for e in row['entries']:
                            if e['kind']==6 and e['ttl']:
                                address=destination(row)
                                ack(e['counter'])
                    while successor.event('Subscription')['state']!='Active':pass
                    marker=b'after-handover'
                    control.sendto(struct.pack('!HHIHHBBBB',4661,32769,8+len(marker),0,1,1,1,2,0)+marker,address)
                    notice=successor.event('Notification')
                    check('new-user-receives-after-last-user-exit',list(marker),notice['payload'])
                    successor.ok({'Release':dict(handle=joined['Handle']['handle'])})
                    check('new-user-last-release-stops-group',[[0]],shape(collect(.2)))
                finally:
                    close_app(prior.socket);close_app(successor.socket)
            assert not errors,errors
            assert all(r['passed'] for r in results),[r for r in results if not r['passed']]
        finally:
            stop.set()
            for app in apps:app.close()
            control.close()
            if thread:thread.join(timeout=1)
            daemon.send_signal(signal.SIGINT);daemon.wait(timeout=8)
            for name,value in [('wire',wire),('results',results),('application',messages)]:
                (out/(name+'.json')).write_text(json.dumps(value,indent=2)+'\n')
            assert daemon.returncode==0,daemon.returncode
    records=list(map(parse_record,(out/'daemon.log').read_text().splitlines()))
    assert any(r['target']=='network.sd' and 'cause=withdrawn' in r['text'] for r in records)
    assert any(r['target']=='runtime.subscription' and 'state=active' in r['text'] for r in records)
    assert any(r['target']=='runtime.failure' and 'PeerNack' in r['text'] for r in records)
    print(f'PASS {len(results)} SD subscription cells retry_max={retry_max}, retry_delay_ms={delay}; local independent bytes')


def main():
    p=argparse.ArgumentParser();p.add_argument('--output',type=pathlib.Path);args=p.parse_args()
    if args.output:
        for n,d in [(2,80),(0,120),(2,140)]:run(args.output.resolve()/f'{n}-{d}',n,d)
    else:
        with tempfile.TemporaryDirectory(prefix='sx-renewal-evidence-') as tmp:
            for n,d in [(2,80),(0,120),(2,140)]:run(pathlib.Path(tmp)/f'{n}-{d}',n,d)
if __name__=='__main__':main()
