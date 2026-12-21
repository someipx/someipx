#!/usr/bin/env python3
"""Pair separately built someipx and vSomeIP 3.8.0 on one Linux host."""
import argparse
import contextlib
import json
import os
from pathlib import Path
import platform
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import uuid

from run_vm import configs
# The same public SDK driver and measurement conditions as performance.py.
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'scripts'))
from performance import digest, measure, native_libraries

VS_REVISION = 'f1518b369f5ee9684fd01af0f9d147fb04523060'
STACKS = ('someipx', 'vsomeip')


def vs_config(network, clients):
    _, raw = configs('127.0.0.1', 'daemon')
    config = json.loads(raw)
    config.pop('services', None)
    config.update(network=network, logging={'level': 'error', 'console': 'true',
                                            'file': {'enable': 'false'}, 'dlt': 'false'},
                  tracing={'enable': 'false', 'sd_enable': 'false'})
    config['service-discovery']['enable'] = False
    config['npdu-default-timings'] = {'debounce-time-response': '0',
                                     'max-retention-time-response': '0'}
    config['applications'] += [{'name': f'ipc-client-{i}', 'id': hex(0x6412 + i)}
                               for i in range(clients)]
    return config


def verify_checkout(source):
    def git(*args):
        return subprocess.check_output(['git', '-C', source, *args], text=True).strip()

    head = git('rev-parse', 'HEAD')
    if head != VS_REVISION or git('status', '--porcelain', '--untracked-files=normal'):
        raise ValueError(f'vSomeIP checkout must be clean at {VS_REVISION}, got {head}')
    return head


def vs_libraries(binary, env):
    output = subprocess.check_output(['ldd', binary], env=env, text=True)
    libraries = {}
    for line in output.splitlines():
        if '=> not found' in line:
            raise ValueError(f'{binary}: {line.strip()}')
        name = line.strip().split(' => ', 1)[-1].split(' (', 1)[0]
        if Path(name).is_file():
            libraries[name] = digest(Path(name))
    return libraries


def wait_ready(process, predicate):
    end = time.monotonic() + 10
    while True:
        if process.poll() is not None:
            raise RuntimeError(f'early exit: {process.args}')
        if predicate():
            return
        if time.monotonic() >= end:
            raise TimeoutError(f'not ready: {process.args}')
        time.sleep(.025)


def stop(process, sig=signal.SIGTERM):
    if process.poll() is None:
        process.send_signal(sig)
    try:
        process.wait(timeout=3)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()


def measure_vsomeip(binaries, env, config, case, work):
    _, size, clients, samples = case
    config_file = work / 'vsomeip.json'
    config_file.write_text(json.dumps(config, indent=2) + '\n')
    configured = dict(env, VSOMEIP_CONFIGURATION=str(config_file))
    control = work / 'provider.control'

    def launch(binary, *args):
        with (work / f'{binary.name}.log').open('w') as log:
            return subprocess.Popen([binary, *args], env=configured, stdin=subprocess.DEVNULL,
                                    stdout=log, stderr=subprocess.STDOUT)

    with contextlib.ExitStack() as cleanup:
        router = launch(binaries[0])
        cleanup.callback(stop, router)

        def listening():
            sockets = subprocess.check_output(['ss', '-Hxlpn'], text=True)
            return any(f'pid={router.pid},' in line and config['network'] in line
                       for line in sockets.splitlines())

        wait_ready(router, listening)
        provider = launch(binaries[1], control)

        def stop_provider():
            if provider.poll() is None:
                control.write_text('stop')
                try:
                    provider.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    pass
            stop(provider)

        cleanup.callback(stop_provider)
        wait_ready(provider, control.with_suffix('.ready').exists)
        with (work / 'client.log').open('w') as log:
            subprocess.run([binaries[2], *map(str, (size, clients, samples, router.pid, provider.pid))],
                           env=configured, stdout=log, stderr=subprocess.STDOUT, check=True, timeout=120)
        lines = [line[7:] for line in (work / 'client.log').read_text().splitlines()
                 if line.startswith('RESULT ')]
        if len(lines) != 1:
            raise RuntimeError('vSomeIP client did not report exactly one RESULT')
        return json.loads(lines[0])


def pairs(cases, rounds):
    for round_id in range(1, rounds + 1):
        for case in cases:
            yield round_id, case, STACKS if round_id % 2 else STACKS[::-1]


def validate(row, case):
    _, size, clients, samples = case
    actual = tuple(row[k] for k in ('payload_bytes', 'clients', 'samples_per_client',
                                    'warmup_per_client', 'ipc_completion', 'errors'))
    expected = (size, clients, samples, 50, 'registered', 0)
    if actual != expected:
        raise ValueError(f'inequivalent result: got {actual!r}, expected {expected!r}')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--someipx-build', required=True, type=Path)
    p.add_argument('--vsomeip-source', required=True, type=Path)
    for role in ('router', 'provider', 'client'):
        p.add_argument(f'--{role}', required=True, type=Path)
    p.add_argument('--library-path', type=Path, action='append', required=True)
    p.add_argument('--output', type=Path, required=True, help='new directory for JSONL and failure logs')
    p.add_argument('--rounds', type=int, default=2)
    p.add_argument('--samples', type=int, default=100)
    p.add_argument('--payload-bytes', type=int, nargs='+', default=[64, 1400])
    p.add_argument('--clients', type=int, nargs='+', default=[1, 4])
    p.add_argument('--workers', type=int)
    p.add_argument('--log-mode', choices=['console-error', 'default-file'], default='default-file',
                   help='daemon logging mode passed explicitly to scripts/performance.py measure()')
    args = p.parse_args()
    if platform.system() != 'Linux':
        p.error('this harness requires Linux (ss, ldd and /proc)')
    if not shutil.which('ss') or not shutil.which('ldd'):
        p.error('ss and ldd are required')
    if (args.rounds < 1 or args.samples < 1 or any(n < 0 for n in args.payload_bytes)
            or any(not 1 <= n <= 32 for n in args.clients)
            or (args.workers is not None and args.workers < 1)):
        p.error('positive rounds/samples/workers, nonnegative payloads and 1–32 clients required')
    sx = args.someipx_build.resolve()
    vx = tuple(getattr(args, role).resolve() for role in ('router', 'provider', 'client'))
    sx_bins = tuple(sx / name for name in ('someipxd', 'someipxctl', 'performance'))
    lib_paths = [path.resolve(strict=True) for path in args.library_path]
    if any(not path.is_dir() for path in lib_paths) or any(
            not path.is_file() or not os.access(path, os.X_OK) for path in (*sx_bins, *vx)):
        p.error('library paths must be directories and all benchmark executables must be executable')
    env = {key: val for key, val in os.environ.items() if not key.startswith('VSOMEIP_')
           and key not in ('LD_PRELOAD', 'LD_AUDIT', 'LD_LIBRARY_PATH')}
    env['LD_LIBRARY_PATH'] = os.pathsep.join(map(str, lib_paths))
    rev = verify_checkout(args.vsomeip_source.resolve())
    metadata = {
        'kind': 'metadata', 'host': platform.uname()._asdict(), 'workers': args.workers,
        'log_mode': args.log_mode,
        'ipc_backend': 'local Unix domain sockets; three processes per stack',
        'someipx_build': json.loads((sx / 'build.json').read_text()),
        'vsomeip_source_revision': rev, 'vsomeip_library_path': list(map(str, lib_paths)),
        'someipx_binaries': {str(b): {'sha256': digest(b), 'libraries': native_libraries(b)}
                             for b in sx_bins},
        'vsomeip_binaries': {str(b): {'sha256': digest(b), 'libraries': vs_libraries(b, env)}
                              for b in vx},
    }
    args.output.mkdir(parents=True, exist_ok=False)
    cases = [('ipc', size, clients, args.samples)
             for size in args.payload_bytes for clients in args.clients]
    with (args.output / 'rounds.jsonl').open('x', buffering=1) as output:
        print(json.dumps(metadata), file=output)
        for serial, (round_id, case, order) in enumerate(pairs(cases, args.rounds), 1):
            config = vs_config(f'sxipc-{uuid.uuid4().hex[:16]}', case[2])
            print(json.dumps({'kind': 'pair', 'round': round_id, 'case': case, 'order': order,
                              'vsomeip_config': config}), file=output)
            for stack in order:
                try:
                    if stack == 'someipx':
                        row = measure(sx, case, args.workers, completion='registered',
                                      log_mode=args.log_mode)
                        direct = row.get('snapshot', {}).get('direct', {})
                        row['route_check'] = {
                            'log_mode': args.log_mode,
                            'active_grants': direct.get('active_grants'),
                            'centralized_calls_forwarded': direct.get('centralized_calls_forwarded'),
                            'valid': True,
                        }
                        verified = row.get('direct_path', {}).get('verified')
                        if verified is None:
                            active = direct.get('active_grants')
                            forwarded = direct.get('centralized_calls_forwarded')
                            verified = (type(active) is int and active == case[2]
                                        and type(forwarded) is int and forwarded == 0)
                        row['route_check']['valid'] = bool(verified)
                        if not row['route_check']['valid']:
                            row['valid'] = False
                            print(json.dumps({'kind': 'invalid', 'round': round_id, 'case': case,
                                              'stack': stack, 'route_check': row['route_check'],
                                              'result': row}), file=output)
                            raise ValueError(f"direct path verification failed: {row['route_check']}")
                        row['valid'] = True
                    else:
                        with tempfile.TemporaryDirectory(prefix='sx-vipc-', dir='/tmp') as directory:
                            work = Path(directory)
                            try:
                                row = measure_vsomeip(vx, env, config, case, work)
                            except Exception:
                                shutil.copytree(work, args.output / f'failure-{serial}')
                                raise
                    validate(row, case)
                except Exception as error:
                    print(json.dumps({'kind': 'error', 'round': round_id, 'case': case,
                                      'stack': stack, 'error': str(error)}), file=output)
                    raise
                print(json.dumps({'kind': 'result', 'round': round_id, 'case': case,
                                  'stack': stack, 'result': row}), file=output)


if __name__ == '__main__':
    main()
