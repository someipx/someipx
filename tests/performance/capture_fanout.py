"""Short dual-interface capture of one unchanged 16-target TP fanout workload."""
import argparse
import json
from pathlib import Path
import signal
import subprocess
import sys
import time

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'acceptance'))
from two_host import Host


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--output',type=Path,required=True);p.add_argument('--ssh',required=True)
    p.add_argument('--host',default='192.168.64.2');p.add_argument('--local',default='192.168.64.1')
    p.add_argument('--remote-source',required=True);p.add_argument('--remote-root',required=True)
    p.add_argument('--daemon-binary')
    p.add_argument('--snaplen',type=int,default=128,help='capture headers and sequence by default; application still verifies all payload bytes')
    p.add_argument('--capture-buffer-kib',type=int,default=8192)
    a=p.parse_args();a.output.mkdir(parents=True,exist_ok=False)
    remote_root=a.remote_root+'/'+a.output.name+'-capture'
    local=Host(Path.cwd(),a.local,'bridge100');remote=Host(remote_root,a.host,'enp0s1',ssh=a.ssh)
    remote.run(['mkdir','-p',remote_root])
    (a.output/'capture-options.json').write_text(json.dumps(dict(snaplen=a.snaplen,buffer_kib=a.capture_buffer_kib,packet_flush=False),indent=2)+'\n')
    (a.output/'mac-interface-before.txt').write_text(subprocess.check_output(['netstat','-i','-b','-I','bridge100'],text=True))
    (a.output/'mac-ip-before.txt').write_text(subprocess.check_output(['netstat','-s','-p','ip'],text=True))
    (a.output/'vm-interface-before.txt').write_bytes(remote.run(['sh','-c','cat /proc/net/dev; tc -s qdisc show dev enp0s1; ip -s link show dev enp0s1; cat /proc/net/softnet_stat'],stdout=subprocess.PIPE).stdout)
    (a.output/'mac-udp-before.txt').write_text(subprocess.check_output(['netstat','-s','-p','udp'],text=True))
    (a.output/'vm-udp-before.txt').write_bytes(remote.run(['cat','/proc/net/snmp'],stdout=subprocess.PIPE).stdout)
    handles=[];running=[]
    try:
        for name,host in [('mac',local),('vm',remote)]:
            log=open(a.output/(name+'-tcpdump.log'),'wb');handles.append(log)
            path=a.output/'mac.pcap' if name=='mac' else Path(remote_root)/'vm.pcap'
            pid=a.output/'capture.pid' if name=='mac' else Path(remote_root)/'capture.pid'
            process=host.start(['tcpdump','-n','-s',str(a.snaplen),'-B',str(a.capture_buffer_kib),'-i',host.interface,'-w',str(path),
                f'udp src port 31671 and dst host {a.local}'],pid,log,sudo=host.remote)
            running.append((host,process,pid))
            deadline=time.monotonic()+8
            while b'listening on' not in (a.output/(name+'-tcpdump.log')).read_bytes():
                if process.poll() is not None or time.monotonic()>deadline:raise RuntimeError(name+' tcpdump failed to start')
                time.sleep(.05)
        command=[sys.executable,str(Path(__file__).with_name('run_vm.py')),'--output',str(a.output/(a.output.name+'-workload')),
            '--ssh',a.ssh,'--host',a.host,'--local',a.local,'--remote-source',a.remote_source,'--remote-root',a.remote_root,
            '--stacks','someipx','--topics','fanout','--fanout-bytes','65536','--subscribers','16','--stream-only',
            '--samples','1000','--events','200','--repeats','1','--windows','1','--receiver-trace-dir',str(a.output/'receiver-traces')]
        if a.daemon_binary:command+=['--daemon-binary',a.daemon_binary]
        (a.output/'command.json').write_text(json.dumps(command,indent=2)+'\n')
        with open(a.output/'workload.log','w') as log:subprocess.run(command,check=True,stdout=log,stderr=subprocess.STDOUT)
    finally:
        for host,process,pid in reversed(running):
            host.stop(pid,sudo=host.remote)
            process.wait(timeout=10)
        for handle in handles:handle.close()
        (a.output/'mac-interface-after.txt').write_text(subprocess.check_output(['netstat','-i','-b','-I','bridge100'],text=True))
        (a.output/'mac-ip-after.txt').write_text(subprocess.check_output(['netstat','-s','-p','ip'],text=True))
        (a.output/'vm-interface-after.txt').write_bytes(remote.run(['sh','-c','cat /proc/net/dev; tc -s qdisc show dev enp0s1; ip -s link show dev enp0s1; cat /proc/net/softnet_stat'],stdout=subprocess.PIPE).stdout)
        (a.output/'mac-udp-after.txt').write_text(subprocess.check_output(['netstat','-s','-p','udp'],text=True))
        (a.output/'vm-udp-after.txt').write_bytes(remote.run(['cat','/proc/net/snmp'],stdout=subprocess.PIPE).stdout)
    remote.fetch(Path(remote_root)/'vm.pcap',a.output/'vm.pcap')
    print(a.output)


if __name__=='__main__':main()
