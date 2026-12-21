#!/usr/bin/env python3
"""Malformed IPC frames and stalled frame deadlines with independent healthy observer."""
import json,os,pathlib,socket,struct,subprocess,tempfile,time,signal
from network_smoke import ROOT,request,send,recv

def main():
    with tempfile.TemporaryDirectory(prefix='sx-defense-') as temp:
        path=str(pathlib.Path(temp)/'sdk.sock');log=open(pathlib.Path(temp)/'log','w+')
        p=subprocess.Popen([str(ROOT/'target/debug/someipxd'),'--log-console', '--socket',path],stderr=log)
        def connect():
            s=socket.socket(socket.AF_UNIX);s.settimeout(7);s.connect(path);return s
        try:
            for _ in range(200):
                if os.path.exists(path):break
                assert p.poll() is None;time.sleep(.01)
            healthy=connect();ss=request(healthy,None,1,{'Attach':{'name':'observer','config':''}})['Attached']['session'];seq=2
            variants=[b'FAIL'+struct.pack('!HHII',2,0,20,1),b'SXIP'+struct.pack('!HHII',99,0,20,1),b'SXIP'+struct.pack('!HHII',2,0,0xffffffff,16),b'SXIP'+struct.pack('!HHII',2,0,0,0),b'SXIP'+struct.pack('!HHII',2,0,1,2),b'SXIP'+struct.pack('!HHII',2,2,1,1),b'SXIP'+struct.pack('!HHII',2,1,65537,65537)]
            for h in variants:
                bad=connect();bad.sendall(h)
                try:assert bad.recv(1)==b''
                except ConnectionResetError:pass
                bad.close();request(healthy,ss,seq,'Snapshot');seq+=1
            stalled=connect();stalled.sendall(b'S');start=time.monotonic()
            request(healthy,ss,seq,'Snapshot');seq+=1
            assert stalled.recv(1)==b'';assert time.monotonic()-start<6.5;stalled.close()
            partial=connect();ps=request(partial,None,1,{'Attach':{'name':'partial','config':''}})['Attached']['session'];partial.sendall(b'S');start=time.monotonic()
            request(healthy,ss,seq,'Snapshot');seq+=1
            assert partial.recv(1)==b'';assert time.monotonic()-start<6.5;partial.close()
            for name in ['', 'x'*129]:
                badname=connect();send(badname,{'id':1,'session':None,'command':{'Attach':{'name':name,'config':''}}});assert recv(badname)['Result']['result']['Err']['code']=='InvalidConfig';badname.close()
            for name in ['remote-user','sd-user','network-user','secure-user']:
                ordinary=connect();request(ordinary,None,1,{'Attach':{'name':name,'config':''}});ordinary.close()
            result=request(healthy,ss,seq,'Snapshot')['Snapshot']['value'];assert result['pending_calls']==0;healthy.close()
        except Exception:
            log.flush();log.seek(0);print(log.read());raise
        finally:p.send_signal(signal.SIGINT);p.wait(timeout=10)
    print('PASS malformed IPC bounds, handshake/frame deadlines, explicit application identity, healthy observer isolation')
if __name__=='__main__':main()
