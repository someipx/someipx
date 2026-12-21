"""Run numbered §5.1.6 cases. Keep the daemon and deployed applications running throughout the suite."""
import argparse
from collections import Counter
from contextlib import ExitStack
from datetime import datetime
import ipaddress
import json
import os
from pathlib import Path
from select import select
import socket
import subprocess
import sys
import tempfile
from time import monotonic, sleep
import traceback

from ets_tester import cases, execute

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
HOST = '127.0.0.1'
METHODS = [1,2,3,4,5,6,8,9,10,11,14,18,19,20,21,22,23,25,31,35,37,38,39,40,41,42,43,
           47,48,50,52,53,54,55,58,59,60,61,62,63,65]


def configuration(ports, profile, domain, alternate):
    udp,tcp,sd = ports
    remote_event = {'tcp':0x8003,'udp':0x8001,'multicast':0x800b}[profile]
    protocol = 'tcp' if profile=='tcp' else 'udp'
    fields = [(37,None,0x8005), (38,39,0x8006), (40,41,0x8007), (42,43,0x8008)]
    allowed = repr(alternate) if alternate else ''
    cfg = f"""schema_version=1
[[domains]]
name='{domain}'
interface='{'lo0' if sys.platform=='darwin' else 'lo'}'
address='{HOST}'
[domains.discovery]
allowed_subscriber_addresses=[{allowed}]
local_port={sd}
target='239.255.43.71:{sd}'
[domains.discovery.find]
initial_delay_min_ms=0
initial_delay_max_ms=0
repetition_base_ms=100
repetitions=3
[domains.discovery.offer]
initial_delay_min_ms=0
initial_delay_max_ms=0
cyclic_offer_ms=400
repetitions=0
request_response_min_ms=0
request_response_max_ms=0
[[services]]
domain='{domain}'
service_id=257
instance_id=1
major=1
udp_port={udp}
tcp_port={tcp}
groups=[2,5,6]
"""
    for method in METHODS:
        transport = 'tcp' if method in (10,42,43) or (method==9 and profile=='tcp') else 'udp'
        cfg += f"[[services.methods]]\nid={method}\ntransport='{transport}'\n"
        if method==11:
            cfg += "e2e={profile='p04',data_id=65547,min_data_length=160,max_data_length=168,max_delta_counter=2}\n"
        if method in (1,2,3,4,5,6,47,48,50,58):
            cfg += 'fire_and_forget=true\n'
    for event in (0x8001,0x8002,0x8003,0x8004,0x8005,0x8006,0x8007,0x8008,0x800b):
        transport, groups = ('tcp','2') if event in (0x8003,0x8008) else ('udp','2,5,6' if event==0x800b else '2,5')
        if event==0x8004: groups="2"
        cfg += f"[[services.events]]\nid={event}\ntransport='{transport}'\ngroups=[{groups}]\n"
        if event==0x8004:
            cfg += "e2e={profile='p04',data_id=98308,data_length=168,max_delta_counter=2}\n"
    for getter,setter,notifier in fields:
        cfg += f"[[services.fields]]\nname='field{getter}'\ngetter={getter}\nnotifier={notifier}\n"
        if setter:
            cfg += f'setter={setter}\n'
    cfg += f"""[[services.multicast_groups]]
group=6
endpoint='239.255.43.72:{udp}'
[[remote_services]]
domain='{domain}'
service_id=257
instance_id=244
major=1
{protocol}_port={udp}
groups=[50]
[[remote_services.events]]
id={remote_event}
transport='{protocol}'
groups=[50]
"""
    return cfg, remote_event


def reserve_ports(stack):
    ports = []
    for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM, socket.SOCK_DGRAM):
        sock = stack.enter_context(socket.socket(type=kind))
        sock.bind((HOST, 0))
        ports.append(sock.getsockname()[1])
    return ports


def stop(process, application):
    alive = process.poll() is None
    if application:
        process.stdin.close()
    elif alive:
        process.terminate()
    try:
        status = process.wait(5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()
        raise
    finally:
        if process.stdout:
            process.stdout.close()
    if not alive or status not in ((0,) if application else (-15,0)):
        raise RuntimeError(f'child {process.pid} exited with {status}')


def unavailable(case, alternate):
    if case['input'].get('alternate_required') and not alternate:
        return 'NOT_RUN', '需要另一个本机 IPv4 地址'
    return None


def start_daemon(stack, paths, ipc, err):
    daemon = subprocess.Popen([paths['daemon'], '--log-console', '--socket', ipc, '--allow-unconfigured'],
                              stdout=subprocess.DEVNULL, stderr=err)
    stack.callback(stop, daemon, False)
    deadline = monotonic() + 5
    while not ipc.exists():
        if daemon.poll() is not None or monotonic() >= deadline:
            raise RuntimeError('daemon did not create the IPC socket')
        sleep(.01)
    return daemon


def start_provider(stack, language, profiles, executable, ipc, alternate, err):
    # Reserve all deployment ports at once. They have the same host address.
    deployments = {}
    args = [executable, ipc]
    with ExitStack() as reservations:
        for profile in profiles:
            ports = reserve_ports(reservations)
            name = f'ets-{language}-{profile}'
            cfg, event = configuration(ports, profile, name, alternate)
            args.extend([cfg, str(event), name])
            deployments[profile] = ports
    app = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=err)
    stack.callback(stop, app, True)
    if not select([app.stdout], [], [], 8)[0] or app.stdout.readline().strip() != b'READY':
        raise RuntimeError(f'{language} provider did not announce readiness')
    return app, deployments


def suite(selected, languages, paths, alternate, out, explicit):
    # A method has one transport per deployment. Keep the required deployments
    # concurrently registered in different domains; never reconfigure the DUT between cases.
    profiles = dict.fromkeys(c.get('deployment', 'udp') for c in selected if not unavailable(c, alternate))
    counts = {language: Counter() for language in languages}
    failed = False
    with ExitStack() as stack:
        work = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix='sx-ets-', dir='/tmp')))
        ipc = work / 'ipc'
        log = stack.enter_context((out / 'fixture.log').open('wb'))
        daemon = start_daemon(stack, paths, ipc, log) if profiles else None
        for language in languages:
            directory = out / language
            directory.mkdir()
            with ExitStack() as providers:
                if profiles:
                    app, deployments = start_provider(providers, language, profiles, paths[language],
                                                      ipc, alternate, log)
                # Do not let earlier cases acquire this peer's first unicast Session ID.
                wrap_peer = None
                if any(case['action'] == 'session_wrap' for case in selected):
                    wrap_peer = providers.enter_context(socket.socket(type=socket.SOCK_DGRAM))
                    wrap_peer.bind((HOST, 0))
                interrupted = {}
                for case in selected:
                    row = {key: case[key] for key in ('id', 'name', 'input', 'expected')}
                    if 'tc8_expected' in case:
                        row['tc8_expected'] = case['tc8_expected']
                    row.update(provider=language, exchanges=[])
                    skipped = unavailable(case, alternate)
                    if skipped:
                        row['result'], row['reason'] = skipped
                    else:
                        profile = case.get('deployment', 'udp')
                        ports = deployments[profile]
                        row['fixture'] = dict(deployment=profile, daemon_pid=daemon.pid,
                                              provider_pid=app.pid, udp=ports[0], tcp=ports[1], sd=ports[2])
                        if profile in interrupted:
                            row.update(result='NOT_RUN_AFTER_FAILURE', reason=interrupted[profile])
                        else:
                            try:
                                if app.poll() is not None or daemon.poll() is not None:
                                    raise RuntimeError('DUT exited between cases')
                                execute(case, ports, paths['ctl'], ipc, row['exchanges'],
                                        wrap_peer if case['action'] == 'session_wrap' else None)
                                row['result'] = case.get('verdict', 'PASS')
                                if 'reason' in case:
                                    row['reason'] = case['reason']
                            except Exception:
                                row.update(result='FAIL', error=traceback.format_exc())
                                # A failed procedure may have left an active subscription or a changed Field.
                                interrupted[profile] = f"{case['id']} 未完成，该部署不再执行后续用例。"
                    status = row['result']
                    (directory / (case['id']+'.json')).write_text(json.dumps(row, ensure_ascii=False, indent=2)+'\n')
                    counts[language][status] += 1
                    print(language, case['id'], status, flush=True)
                    if status == 'FAIL':
                        print(row['error'], file=sys.stderr, flush=True)
                        if row['exchanges']:
                            summary = {
                                k: (len(v) if isinstance(v, list) else v)
                                for k, v in row['exchanges'][-1].items()
                            }
                            print(f'--- exchange summary ---\n{summary}', file=sys.stderr, flush=True)
                        log.flush()
                        tail = (out / 'fixture.log').read_text(errors='replace').splitlines()[-40:]
                        if tail:
                            print('--- fixture.log tail ---', file=sys.stderr, flush=True)
                            print('\n'.join(tail), file=sys.stderr, flush=True)
                    failed |= status == 'FAIL' or bool(explicit and status.startswith('NOT_'))
    return counts, failed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--case', action='append', default=[], help='repeat or separate IDs with commas')
    parser.add_argument('--provider', choices=('rust','c99'), action='append')
    parser.add_argument('--output-dir', type=Path, help='new or empty report directory')
    args = parser.parse_args()
    try:
        selected = cases(args.case)
        alternate = os.environ.get('SOMEIPX_ETS_ALTERNATE_IP') or None
        if alternate:
            ip = ipaddress.IPv4Address(alternate)
            if ip.is_multicast or ip.is_unspecified or str(ip)==HOST:
                raise ValueError('alternate must be a different local unicast address')
            with socket.socket(type=socket.SOCK_DGRAM) as test:
                test.bind((str(ip),0))
    except (ValueError,OSError) as exc:
        parser.error(str(exc))
    out = args.output_dir or Path('target/validation')/datetime.now().strftime('ets-%Y%m%d-%H%M%S-%f')
    out.mkdir(parents=True,exist_ok=True)
    if any(out.iterdir()):
        parser.error(f'reports directory is not empty: {out}')
    languages = list(dict.fromkeys(args.provider or ['rust','c99']))
    packaged = (ROOT/'bin/someipxd').is_file()
    binaries = ROOT/'bin' if packaged else Path(os.environ.get('CARGO_TARGET_DIR',ROOT/'target'))/'debug'
    paths = dict(daemon=binaries/'someipxd',ctl=binaries/'someipxctl',
                 rust=binaries/('tc8_ets' if packaged else 'examples/tc8_ets'))
    with tempfile.TemporaryDirectory(prefix='sx-ets-build-') as tmp:
        if 'c99' in languages and any(not unavailable(c, alternate) for c in selected):
            libs = ROOT/'lib' if packaged else binaries
            inc = ROOT/'include' if packaged else ROOT/'crates/sdk-c/include'
            paths['c99'] = Path(tmp)/'ets-c'
            subprocess.run([os.environ.get('CC','cc'),'-std=c99','-pedantic','-Wall','-Wextra','-Werror',
                            '-pthread','-I',inc,'-I',ROOT/'examples/idl/generated',HERE/'provider.c',
                            '-L',libs,f'-Wl,-rpath,{libs}','-lsomeipx_sdk_c','-o',paths['c99']],check=True)
        summary, failed = suite(selected, languages, paths, alternate, out, args.case)
    (out/'summary.json').write_text(json.dumps(summary,indent=2)+'\n')
    print(out,summary)
    return int(failed)


if __name__=='__main__':
    sys.exit(main())
