#!/usr/bin/env python3
"""Low-rate Linux IPC and physical request/reply tests for shared hosts."""
import contextlib
import ipaddress
import json
import os
from pathlib import Path
import re
import signal
import subprocess as sp
import sys
import tempfile
import time
import uuid

from paired_vsomeip_ipc import measure_vsomeip, stop, vs_config, vs_libraries, wait_ready
from performance import digest, measure, native_libraries
from resource_watch import sample
from rr_window import measure as wire_measure
from run_vm import configs

STACKS = ('before', 'after', 'vsomeip')
VS_REVISION = 'f1518b369f5ee9684fd01af0f9d147fb04523060'


def configured_local_ipv4(name):
    value = ipaddress.IPv4Address(os.environ[name])
    if value.is_global or value.is_unspecified or value.is_multicast:
        raise ValueError(f'{name} must specify a local unicast IPv4 address')
    return str(value)


def provider_interface():
    value = os.environ['SX_PACED_PROVIDER_INTERFACE']
    if not re.fullmatch(r'[A-Za-z0-9_.-]{1,15}', value):
        raise ValueError('SX_PACED_PROVIDER_INTERFACE must be a Linux interface name')
    return value


def safe_rate(size, requested):
    ceiling = {64: 45, 1400: 45, 65536: 12}[size]
    if not 1 <= requested <= ceiling:
        raise ValueError(f'{size} bytes: rate must be in 1..{ceiling}')
    return requested


def emit(data):
    print(json.dumps(data), flush=True)


def health(ping_host):
    info = dict(line.split(':', 1) for line in Path('/proc/meminfo').read_text().splitlines()
                if ':' in line)
    mem = int(info['MemAvailable'].split()[0])
    load = float(Path('/proc/loadavg').read_text().split()[0])
    rtt = None
    if ping_host:
        ping = sp.run(['ping', '-n', '-c', '1', '-W', '1', ping_host],
                      capture_output=True, text=True, timeout=2)
        match = re.search(r'time[=<]([0-9.]+) ms', ping.stdout)
        if ping.returncode or match is None:
            raise RuntimeError('Pi link failed health probe')
        rtt = float(match[1])
    if mem < 3 * 1024 * 1024 or load >= 4 or (rtt is not None and rtt >= 25):
        raise RuntimeError(f'health guard: {mem=}, {load=}, {rtt=}')
    return dict(mem_available_kib=mem, load1=load, ping_ms=rtt, at=time.time())


def provenance(base):
    vs = tuple(path.resolve() for path in
               (base/'routingmanagerd', base/'vs-server', base/'vs-client'))
    path = (base/'vs-lib').resolve()
    env = {k:v for k,v in os.environ.items()
           if k not in ('LD_PRELOAD','LD_LIBRARY_PATH','LD_AUDIT') and not k.startswith('VSOMEIP_')}
    env['LD_LIBRARY_PATH'] = str(path)
    return vs, env


def ipc(base, client_ip):
    vs, env = provenance(base)
    results = [('before', 'async'), ('after', 'async'), ('before', 'registered'),
               ('after', 'registered'), ('vsomeip', 'registered')]
    for round_id in range(4):
        for stack, completion in results[::1 if round_id % 2 == 0 else -1]:
            size, count, samples, rate = 64, 1, 15 if not round_id else 120, 45
            case = ('ipc', size, count, samples)
            rate = str(safe_rate(size, rate))
            before = health(client_ip)
            if stack == 'vsomeip':
                cfg = vs_config('sxl-' + uuid.uuid4().hex[:12], count)
                with tempfile.TemporaryDirectory(prefix='ipc-', dir=base) as tmp:
                    work = Path(tmp)
                    try:
                        row = measure_vsomeip(vs, dict(env, SX_IPC_MAX_RPS=rate), cfg, case, work)
                    except Exception:
                        for log in work.glob('*.log'):
                            print(log.name, log.read_text(), file=sys.stderr)
                        raise
            else:
                os.environ['SX_IPC_MAX_RPS'] = rate
                row = measure(base / stack, case, workers=None, completion=completion)
            after = health(client_ip)
            if row['errors'] != 0 or row['ipc_max_rps'] != int(rate):
                raise RuntimeError(f'error or rate limit missing from row: {row}')
            emit(dict(kind='result', phase='ipc', round=round_id, stack=stack,
                      completion=completion, health_start=before, health_end=after,
                      result=row))


def wire_config(udp, tcp, network, provider_ip, interface):
    sx, raw = configs(provider_ip, 'daemon')
    sx = re.sub(r'\[domains.discovery\]\n.*?(?=\[\[services\]\])', '', sx, flags=re.S)
    sx = (sx.replace('interface="enp0s1"', f'interface="{interface}"')
          .replace('udp_port=31671', f'udp_port={udp}')
          .replace('tcp_port=31672', f'tcp_port={tcp}'))
    vs = json.loads(raw)
    vs.update(network=network, logging=dict(level='error', console=True, dlt=False),
              tracing={'enable':'false', 'sd_enable':'false'})
    vs['service-discovery']['enable'] = False
    vs['npdu-default-timings'] = {'debounce-time-response':'0','max-retention-time-response':'0'}
    vs['services'][0]['unreliable'] = str(udp)
    vs['services'][0]['reliable']['port'] = str(tcp)
    return sx, vs


def wire_server(base, stack, round_id, udp, tcp, provider_ip, interface, client_ip):
    location = base / f'wire-{round_id}-{stack}'
    location.mkdir(exist_ok=False)
    vs, env = provenance(base)
    network = 'sxw-' + uuid.uuid4().hex[:12]
    sx_conf, vs_conf = wire_config(udp, tcp, network, provider_ip, interface)
    sx_path, vs_path, control, sock = [location / k for k in
                                       ('sx.toml','vs.json','control','sdk')]
    sx_path.write_text(sx_conf)
    vs_path.write_text(json.dumps(vs_conf, indent=2))
    if stack == 'vsomeip':
        env['VSOMEIP_CONFIGURATION'] = str(vs_path)
        router_command = [vs[0]]
        provider_command = [vs[1], control]
    else:
        env = dict(os.environ)
        router_command = [base/stack/'someipxd', '--socket', sock, '--log-console', '--log-level', 'error']
        provider_command = [base/stack/'performance-server', sock, sx_path, control]

    def launch(proc, log):
        with (location/log).open('w') as f:
            return sp.Popen(proc, env=env, cwd=location, stdin=sp.DEVNULL,
                            stdout=f, stderr=sp.STDOUT)

    with contextlib.ExitStack() as cleanup:
        health(client_ip)
        router = launch(router_command, 'router.log')
        cleanup.callback(stop, router, signal.SIGTERM if stack == 'vsomeip' else signal.SIGINT)
        provider = None
        wait_ready(router, (lambda: any(f'pid={router.pid},' in l and network in l
                        for l in sp.check_output(['ss','-Hxlpn'], text=True).splitlines()))
                   if stack == 'vsomeip' else sock.exists)
        provider = launch(provider_command, 'provider.log')
        def stop_provider():
            if provider.poll() is None:
                control.write_text('stop')
                try:
                    provider.wait(timeout=2)
                except sp.TimeoutExpired:
                    pass
            stop(provider)
        cleanup.callback(stop_provider)
        wait_ready(provider, control.with_suffix('.ready').exists)
        for proto, port in [('u', udp), ('t', tcp)]:
            def owned():
                sockets = sp.check_output(['ss','-Hl' + proto + 'np', f'sport = :{port}'], text=True)
                (location / f'{proto}-owner.txt').write_text(sockets)
                return f'{provider_ip}:{port}' in sockets and set(re.findall(r'pid=(\d+),',sockets)) == {str(router.pid)}
            wait_ready(router, owned)
        emit(dict(kind='ready', stack=stack, directory=str(location), health=health(client_ip)))
        pids = (router.pid, provider.pid)
        for request in sys.stdin:
            if request.strip() == 'stop':
                return
            if request.strip() != 'sample':
                raise ValueError(f'unexpected controller request {request!r}')
            snapshot = sample(pids)
            if snapshot.get('missing'):
                raise RuntimeError(f'process exited: {snapshot}')
            emit(dict(resources=snapshot, health=health(client_ip)))


def wire_client(proto, port, size, samples, rate, provider_ip):
    rate = safe_rate(size, rate)
    if not 1 <= samples <= 150:
        raise ValueError('run only short tests')
    before = health(None)
    start_cpu = time.process_time()
    result = wire_measure(provider_ip, port, proto=='tcp', size, 1, samples, timeout=3,
                          warmup=4, max_rps=rate, fragment_gap=.000025 if proto=='udp' and size==65536 else 0)
    result['client_cpu_seconds_with_warmup'] = time.process_time()-start_cpu
    emit(dict(result=result, health_start=before, health_end=health(None)))


def metadata(base):
    vs, env = provenance(base)
    emit(dict(kind='provenance', host=os.uname().nodename, glibc=os.confstr('CS_GNU_LIBC_VERSION'),
              someipx={phase: dict(build=json.loads((base/phase/'build.json').read_text()),
                           executables={s: dict(sha256=digest(base/phase/s), libraries=native_libraries(base/phase/s))
                                        for s in ('someipxd','someipxctl','performance','performance-server')})
                       for phase in STACKS if phase != 'vsomeip'},
              vsomeip=dict(revision=VS_REVISION,
                           executables={v.name: dict(sha256=digest(v), libraries=vs_libraries(v,env)) for v in vs})))


def main():
    argv = sys.argv[1:]
    role = argv.pop(0)
    if role == 'wire-client':
        proto = argv.pop(0)
        wire_client(proto, *map(int, argv), provider_ip=configured_local_ipv4('SX_PACED_PROVIDER_IP'))
        return
    base = Path(argv.pop(0)).resolve()
    if role == 'meta':
        metadata(base)
    elif role == 'ipc':
        ipc(base, configured_local_ipv4('SX_PACED_CLIENT_IP'))
    elif role == 'wire-server':
        stack = argv.pop(0)
        if stack not in STACKS:
            raise ValueError(stack)
        wire_server(base, stack, *map(int, argv),
                    provider_ip=configured_local_ipv4('SX_PACED_PROVIDER_IP'),
                    interface=provider_interface(),
                    client_ip=configured_local_ipv4('SX_PACED_CLIENT_IP'))
    else:
        raise ValueError(role)


if __name__ == '__main__':
    main()
