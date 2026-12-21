#!/usr/bin/env python3
"""Independent Ethernet/IPv4 PCAP assertions for physical SOME/IP-SD acceptance."""
import argparse
import ipaddress
import json
from pathlib import Path
import struct

SD_GROUP = '239.255.43.78'
SERVICE_ID = 0x6A61


def packets(path):
    data=path.read_bytes()
    magic=data[:4]
    formats={b'\xd4\xc3\xb2\xa1':('<',1e6),b'\xa1\xb2\xc3\xd4':('>',1e6),b'\x4d\x3c\xb2\xa1':('<',1e9),b'\xa1\xb2\x3c\x4d':('>',1e9)}
    order,resolution=formats[magic]
    assert struct.unpack_from(order+'I',data,20)[0]==1,'Ethernet capture required'
    offset=24
    while offset<len(data):
        seconds,fraction,size,_=struct.unpack_from(order+'IIII',data,offset);offset+=16
        frame=data[offset:offset+size];offset+=size
        assert len(frame)==size
        if len(frame)<34:continue
        protocol=struct.unpack_from('!H',frame,12)[0];start=14
        if protocol==0x8100:
            protocol=struct.unpack_from('!H',frame,16)[0];start=18
        if protocol!=0x0800:continue
        header=(frame[start]&15)*4
        if frame[start+9] not in (6,17):continue
        source=str(ipaddress.ip_address(frame[start+12:start+16]));target=str(ipaddress.ip_address(frame[start+16:start+20]))
        transport=frame[start+9];body=frame[start+header:]
        if len(body)<8:continue
        sport,dport=struct.unpack_from('!HH',body)
        yield {'time':seconds+fraction/resolution,'source':source,'target':target,'source_port':sport,'target_port':dport,'ip_ttl':frame[start+8],'protocol':transport,'body':body}


def analyse(path):
    sd=[];someip=[];tcp_segments=0
    for packet in packets(path):
        if packet['protocol']==6:
            if len(packet['body'])>20:tcp_segments+=1
            continue
        body=packet.pop('body')[8:]
        if len(body)<16:continue
        service,method,length,client,session,pv,iv,kind,rc=struct.unpack_from('!HHIHHBBBB',body)
        if service==0xffff and method==0x8100:
            assert kind==2 and pv==1 and iv==1 and rc==0
            entries_size=struct.unpack_from('!I',body,20)[0]
            for offset in range(24,24+entries_size,16):
                entry=body[offset:offset+16]
                if int.from_bytes(entry[4:6],'big')!=SERVICE_ID:continue
                sd.append({**packet,'kind':entry[0],'service':SERVICE_ID,'ttl':int.from_bytes(entry[9:12],'big'),'group':int.from_bytes(entry[14:16],'big'),'counter':entry[13]&15})
        elif service==SERVICE_ID:
            someip.append({**packet,'method':method,'kind':kind,'tp':bool(kind&0x20),'payload_bytes':len(body)-16})
    return {'sd':sd,'someip_udp':someip,'tcp_segments':tcp_segments}


def verify(case, provider, consumer):
    captures={role:analyse(case/(role+'.pcap')) for role in ['provider','consumer']}
    result=json.loads((case/'consumer-result.json').read_text())
    for role, data in captures.items():
        entries=data['sd']
        def selected(kind,source,target,ttl):
            return [entry for entry in entries if entry['kind']==kind and entry['source']==source and entry['target']==target and entry['ttl']==ttl]
        finds=[entry for entry in entries if entry['kind']==0 and entry['source']==consumer and entry['target']==SD_GROUP]
        offers=selected(1,provider,SD_GROUP,7)
        subscriptions=selected(6,consumer,provider,11)
        acknowledgements=selected(7,provider,consumer,11)
        stops=selected(1,provider,SD_GROUP,0)
        unsubs=selected(6,consumer,provider,0)
        full = result.get('scenario', 'full') == 'full'
        assert finds and len(offers)>=4 and stops and (not full or (subscriptions and acknowledgements and unsubs)),(role,{'find':len(finds),'offer':len(offers),'subscribe':len(subscriptions),'ack':len(acknowledgements),'stop':len(stops),'unsubscribe':len(unsubs)})
        assert all(entry['target_port']==30490 for entry in finds+offers+subscriptions+acknowledgements+stops+unsubs)
        udp=data['someip_udp']
        assert any(packet['source']==consumer and packet['target']==provider and packet['kind']==0 for packet in udp)
        assert any(packet['source']==provider and packet['target']==consumer and packet['kind']==0x80 for packet in udp)
        if full:
            for exchange in (subscriptions, acknowledgements, unsubs):
                assert {1,2,3}.issubset({entry['group'] for entry in exchange})
            assert any(packet['kind']==0x20 for packet in udp) and any(packet['kind']==0xa0 for packet in udp)
            assert any(packet['kind']==1 for packet in udp)
            assert any(packet['kind']==0x22 for packet in udp)
            assert any(packet['method']==0x8004 and packet['kind']==0x22 and packet['target']=='239.255.43.79' for packet in udp)
            assert data['tcp_segments']>0
        times=sorted({entry['time'] for entry in offers})
        intervals=[round((b-a)*1000,3) for a,b in zip(times,times[1:])]
        data['observations']={'find_multicast':len(finds),'offer_multicast':len(offers),'subscribe_unicast':len(subscriptions),'ack_unicast':len(acknowledgements),'stop_offer_multicast':len(stops),'stop_subscribe_unicast':len(unsubs),'offer_intervals_ms':intervals,'find_ttls':sorted({entry['ttl'] for entry in finds}),'offer_ttl':7,'subscription_and_ack_ttl':11 if subscriptions and acknowledgements else None,'sd_ip_ttls':sorted({entry['ip_ttl'] for entry in entries})}
        # First two repetition intervals are 150 and 300 ms; Main is 700 ms.
        if role=='provider':
            # Assert sender scheduling on its own NIC; receiver spacing includes
            # Wi-Fi delivery jitter and is recorded, not mistaken for timer drift.
            assert len(intervals)>=3 and 100<=intervals[0]<=250 and 230<=intervals[1]<=410,intervals
            main_intervals=intervals[2:]
            if result.get('lease_expiry_and_recovery'):
                assert sum(interval>=6800 for interval in main_intervals)==1,intervals
                assert all(580<=interval<=850 or 6800<=interval<=8500 for interval in main_intervals),intervals
            else:
                assert all(580<=interval<=850 for interval in main_intervals),intervals
        if role=='consumer' and result.get('lease_expiry_and_recovery'):
            expiry=result['lease_expired_at_unix_ms']/1000
            last_offer=max(entry['time'] for entry in offers if entry['time']<expiry)
            lease_elapsed=(expiry-last_offer)*1000
            assert 6800<=lease_elapsed<=7500,lease_elapsed
            assert not any(last_offer<entry['time']<expiry for entry in stops)
            data['observations']['lease_expiry_after_last_offer_ms']=round(lease_elapsed,3)
    output={role:{'observations':value['observations'],'tcp_segments':value['tcp_segments'],'udp_packets':len(value['someip_udp']),'sd_packets':len(value['sd'])} for role,value in captures.items()}
    (case/'packet-verification.json').write_text(json.dumps(output,indent=2)+'\n')
    return output


def main():
    parser=argparse.ArgumentParser();parser.add_argument('run',type=Path);args=parser.parse_args()
    summary=[]
    cases=json.loads((args.run/'results.json').read_text())
    assert len(cases)==2 and not (args.run/'failure.json').exists(), 'both directions must complete without a controller failure'
    for case in cases:
        summary.append({'case':case['name'],'capture':verify(args.run/case['name'],case['provider_ip'],case['consumer_ip'])})
    print(json.dumps(summary,indent=2))


if __name__=='__main__':main()
