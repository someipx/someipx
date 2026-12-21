"""Align exact TP fragment bytes across transmit PCAP, receive PCAP and socket trace."""
import argparse
import collections
import json
import mmap
from pathlib import Path
import re
import struct

PATTERN=bytes(i%251 for i in range(65536))
TRACE=struct.Struct('!HHIH')


class Capture:
    def __init__(self,path):
        self.file=open(path,'rb');self.data=mmap.mmap(self.file.fileno(),0,access=mmap.ACCESS_READ)
        self.fragments={};self.groups={};self.duplicates=0;self.conflicting_duplicates=0;self.invalid=[];self.records=0;self.truncated=0;self.times={}
        formats={b'\xd4\xc3\xb2\xa1':'<',b'\xa1\xb2\xc3\xd4':'>',b'\x4d\x3c\xb2\xa1':'<',b'\xa1\xb2\x3c\x4d':'>'}
        order=formats[self.data[:4]]
        resolution=1e9 if self.data[:4] in [b'\x4d\x3c\xb2\xa1',b'\xa1\xb2\x3c\x4d'] else 1e6
        if struct.unpack_from(order+'I',self.data,20)[0]!=1:raise ValueError('Ethernet capture required')
        pos=24
        while pos<len(self.data):
            seconds,fraction,captured,original=struct.unpack_from(order+'IIII',self.data,pos);pos+=16
            stamp=seconds+fraction/resolution
            start=pos;pos+=captured;self.records+=1
            if captured!=original:self.truncated+=1
            protocol=struct.unpack_from('!H',self.data,start+12)[0];ip=start+14
            if protocol==0x8100:protocol=struct.unpack_from('!H',self.data,start+16)[0];ip=start+18
            if protocol!=0x0800 or self.data[ip+9]!=17:continue
            if struct.unpack_from('!H',self.data,ip+6)[0]&0x3fff:raise ValueError('IP fragmentation needs separate reassembly')
            udp=ip+(self.data[ip]&15)*4
            sport,port,length,_=struct.unpack_from('!HHHH',self.data,udp)
            if sport!=31671:continue
            at=udp+8;end=udp+length
            while at<end:
                if at+16>pos:raise ValueError('snapshot omitted next SOME/IP header')
                service,method,n,client,sid,pv,iv,kind,rc=struct.unpack_from('!HHIHHBBBB',self.data,at)
                if n<8 or at+n+8>end:raise ValueError('invalid SOME/IP boundary')
                if (service,method,kind)==(0x6a61,0x8001,0x22):
                    if (client,pv,iv,rc)!=(0,1,1,0):raise ValueError('invalid notification header')
                    word,=struct.unpack_from('!I',self.data,at+16);offset=word&~15
                    size=n-12;body=at+20;limit=offset+size
                    if size<=0 or limit>65536 or (word&1 and size%16):raise ValueError('invalid TP data')
                    key=(port,sid,offset);record=(at,min(n+8,pos-at),body,size,word)
                    previous=self.times.get((port,sid),(stamp,stamp));self.times[(port,sid)]=(min(previous[0],stamp),max(previous[1],stamp))
                    if key in self.fragments:
                        self.duplicates+=1
                        old=self.fragments[key]
                        if self.data[old[0]:old[0]+old[1]]!=self.data[at:at+record[1]]:self.conflicting_duplicates+=1
                    self.fragments[key]=record
                    self.groups.setdefault((port,sid),{})[offset]=record
                    actual=self.data[body:min(body+size,pos)]
                    expected=PATTERN[offset:offset+len(actual)]
                    valid=actual[8:]==expected[8:] and int.from_bytes(actual[:8],'big')<200 if offset==0 else actual==expected
                    if not valid:self.invalid.append(key)
                at+=n+8
    def summary(self,exclude=None):
        full=0;selected_count=0;selected_fragments=0;selected_full_fragments=0;endpoints=collections.Counter();missing=collections.Counter()
        selected_times=[]
        for (port,sid),parts in self.groups.items():
            if exclude and (port,sid) in exclude:continue
            selected_times.extend(self.times[(port,sid)])
            selected_count+=1;selected_fragments+=len(parts)
            selected_full_fragments+=sum(record[1]>=record[3]+20 for record in parts.values())
            covered=0;terminal=None
            for offset,(_,_,_,size,word) in sorted(parts.items()):
                if offset>covered:break
                covered=max(covered,offset+size)
                if not word&1:terminal=offset+size
            if covered==65536 and terminal==65536:
                full+=1;endpoints[port]+=1
            else:missing[port]+=1
        return dict(pcap_packets=self.records,tp_fragments=selected_fragments,messages=selected_count,complete_messages=full,
            snapshot_truncated_packets=self.truncated,full_payload_verified_fragments=selected_full_fragments,
            first_fragment_time=min(selected_times) if selected_times else None,last_fragment_time=max(selected_times) if selected_times else None,
            incomplete_messages=selected_count-full,duplicates=self.duplicates,conflicting_duplicates=self.conflicting_duplicates,
            invalid_payload_fragments=len(self.invalid),complete_per_endpoint=dict(endpoints),incomplete_per_endpoint=dict(missing))
    def close(self):self.data.close();self.file.close()


def trace(path,pattern='*.bin'):
    result=collections.Counter()
    for file in (path/'receiver-traces').glob(pattern):
        data=file.read_bytes()
        if len(data)%TRACE.size:raise ValueError('truncated socket trace')
        for port,sid,word,_ in TRACE.iter_unpack(data):result[(port,sid,word&~15)]+=1
    return result


def udp_counter(path,mac=False):
    text=path.read_text()
    if mac:return int(re.search(r'(\d+) dropped due to full socket buffers',text).group(1))
    lines=[line.split()[1:] for line in text.splitlines() if line.startswith('Udp:')]
    return dict(zip(lines[0],map(int,lines[1])))


def align(path):
    sent=Capture(path/'vm.pcap');received=Capture(path/'mac.pcap')
    try:
        app=trace(path);warm={(key[0],key[1]) for key in trace(path,'*-warm.bin')};sk=set(sent.fragments);rk=set(received.fragments);ak=set(app)
        mismatches=0
        for key in sk&rk:
            x=sent.fragments[key];y=received.fragments[key]
            if sent.data[x[0]:x[0]+x[1]]!=received.data[y[0]:y[0]+y[1]]:mismatches+=1
        before=udp_counter(path/'vm-udp-before.txt');after=udp_counter(path/'vm-udp-after.txt')
        drops={}
        for host in ['mac','vm']:
            text=(path/(host+'-tcpdump.log')).read_text()
            match=re.search(r'(\d+) packets dropped by kernel',text)
            drops[host]=int(match.group(1)) if match else None
        return dict(transmit=sent.summary(),receive=received.summary(),transmit_measured=sent.summary(warm),receive_measured=received.summary(warm),
            fragment_compare_scope='captured SOME/IP datagram bytes; payload may be truncated' if sent.truncated or received.truncated else 'complete SOME/IP datagram bytes',missing_at_receive_capture=len(sk-rk),unexpected_at_receive_capture=len(rk-sk),
            fragment_byte_mismatches=mismatches,tcpdump_kernel_drops=drops,application_fragments=sum(app.values()),application_duplicate_fragments=sum(n-1 for n in app.values()),
            receive_capture_not_socket_trace=len(rk-ak),socket_trace_not_capture=len(ak-rk),
            mac_global_udp_socket_overflows=udp_counter(path/'mac-udp-after.txt',True)-udp_counter(path/'mac-udp-before.txt',True),
            vm_global_udp_delta={key:after[key]-before[key] for key in before},
            note='Capture includes ten warmup events and 200 measured events for each of 16 endpoints; UDP counters are host-wide.')
    finally:sent.close();received.close()


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('directory',type=Path);a=p.parse_args()
    result=align(a.directory);(a.directory/'alignment.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result,indent=2))
