#!/usr/bin/env python3
"""Check multi-file deployments offline, with the configured business port occupied."""
import json
from pathlib import Path
import socket
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
CTL = ROOT / 'target/debug/someipxctl'


def main():
    def check(*files, error=None):
        result = subprocess.run([CTL, 'config', 'check', *files], capture_output=True, text=True, timeout=5)
        if error is not None:
            assert result.returncode and not result.stdout and error in result.stderr, result
            return
        assert result.returncode == 0, result.stderr
        return json.loads(result.stdout)

    with tempfile.TemporaryDirectory() as tmp, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as occupied:
        occupied.bind(('127.0.0.1', 0))
        port = occupied.getsockname()[1]
        domains, services = (Path(tmp) / name for name in ('network.toml', 'services.toml'))
        network = """schema_version=1
[[domains]]
name='fixed'
interface='eth0.100'
address='192.0.2.1'
[domains.socket_buffers]
udp_receive_bytes=524288
tcp_send_bytes=131072
[[domains]]
name='sd'
interface='loopback'
address='127.0.0.1'
[domains.discovery]
target='239.1.2.3:30490'
[domains.discovery.offer]
repetitions=7
"""
        declarations = f"""schema_version=1
[[services]]
domain='sd'
service_id=1
instance_id=1
major=1
udp_port={port}
events=[{{id=32769,transport='udp',groups=[3]}}]
fields=[{{notifier=32769}}]
[services.offer_timing]
cyclic_offer_ms=900
[[remote_services]]
domain='sd'
service_id=2
instance_id=1
major=1
udp_port=30001
methods=[{{id=1,transport='udp'}}]
[[remote_services]]
domain='fixed'
service_id=3
instance_id=1
major=1
address='192.0.2.2'
udp_port=30002
methods=[{{id=1,transport='udp'}}]
"""
        domains.write_text(network)
        services.write_text(declarations)
        check(error='requires 1..=64')
        check(services, error='unknown domain')
        report = check(services, domains)
        assert check(domains, services) == report
        fixed_domain, sd_domain = report['domains']
        assert fixed_domain['socket_buffers'] == dict(
            udp_receive_bytes=524288, udp_send_bytes=1048576,
            tcp_receive_bytes=None, tcp_send_bytes=131072,
        )
        assert sd_domain['socket_buffers'] == dict(
            udp_receive_bytes=1048576, udp_send_bytes=1048576,
            tcp_receive_bytes=None, tcp_send_bytes=None,
        )
        provider, = report['services']
        assert provider['groups'] == [3] and provider['ports']['udp_port'] == port
        assert provider['offer_timing']['repetitions'] == 7 and provider['offer_timing']['cyclic_offer_ms'] == 900
        static, dynamic = report['remote_services']
        assert static['mode'] == 'static_direct' and static['address'] == '192.0.2.2'
        assert static['ports']['udp_port'] == 30002
        assert dynamic['mode'] == 'wait_for_offer' and dynamic['ports'] is None
        assert dynamic['configured_ports']['udp_port'] == 30001
        assert not report['warnings'] and report['domains'][1]['discovery']['local_port'] == 30490
        domains.write_text(network.replace('target=', 'local_port=30491\ntarget='))
        report = check(domains, services)
        assert report['domains'][1]['discovery']['local_port'] == 30491
        assert len(report['warnings']) == 1 and all(s in report['warnings'][0] for s in ('sd', '30491', '30490'))
        domains.write_text(network.replace("interface='eth0.100'", "interface='eth0.100'\nvlan=100"))
        check(domains, services, error='unknown configuration field')
        for value in (0, 2147483648):
            domains.write_text(network.replace('tcp_send_bytes=131072', f'tcp_send_bytes={value}'))
            check(domains, services, error='domains.socket_buffers.tcp_send_bytes')
        domains.write_text(network.replace('tcp_send_bytes', 'tcp_snd_bytes'))
        check(domains, services, error='unknown configuration field')
        domains.write_text(network)
        services.write_text(declarations.replace("address='192.0.2.2'\n", ''))
        check(domains, services, error='remote_services.address')
        services.write_text(declarations.replace("events=[", "groups=[3,4]\nevents=["))
        check(domains, services, error='eventgroup 4')
        domains.write_text(network)
        e2e="e2e={profile='p04m',source_id=5,data_id=33,min_data_length=128,max_data_length=256,max_delta_counter=1}"
        remote=declarations[declarations.index('[[remote_services]]'):].split('[[remote_services]]')[1]
        def client(policy):
            return 'schema_version=1\n[[remote_services]]'+remote.replace("transport='udp'","transport='udp',"+policy)
        services.write_text(client(e2e))
        protected=check(domains,services)['remote_services'][0]['e2e']
        assert protected[0]['member']==1 and protected[0]['client_sources']==[{'source_id':5,'configuration':str(services)}]
        assert protected[0]['protection']['offset']==0 and protected[0]['protected_region']=='payload'
        ordinary=e2e.replace("p04m","p04").replace("source_id=5,","").replace("min_data_length=128","min_data_length=160")
        services.write_text(client(ordinary))
        row=check(domains,services)['remote_services'][0]['e2e'][0]
        assert row['protection']['offset']==64 and row['protected_region']=='message[8..]'
        for bits in (0,56,65):
            services.write_text(client(ordinary.replace("data_id=33",f"data_id=33,offset={bits}")))
            check(domains,services,error='offset')
        services.write_text(client(e2e))
        other=Path(tmp)/'other.toml'
        other.write_text(client(e2e.replace('source_id=5','source_id=6')))
        check(domains,services,other)
        for policy in [e2e,e2e.replace('source_id=5','source_id=6').replace('data_id=33','data_id=34')]:
            other.write_text(client(policy))
            r=subprocess.run([CTL,'config','check',domains,services,other],capture_output=True,text=True)
            assert r.returncode and str(other) in r.stderr and str(services) in r.stderr,r
        for policy,reason in [(e2e.replace('source_id=5','source_id=268435456'),'source_id'),
                              (e2e.replace("p04m","p22"),'data_id_list'),
                              (e2e.replace('min_data_length=128','min_data_length=8'),'length'),
                              (e2e.replace('source_id=5','typo=5'),'unknown')]:
            services.write_text(client(policy))
            check(domains,services,error=reason)
    print('PASS offline config check: merge, socket buffers, port hints, inheritance, groups, static routes and SD warning')


if __name__ == '__main__':
    main()
