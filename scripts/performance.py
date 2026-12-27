#!/usr/bin/env python3
"""Benchmark the public SDK and daemon. Alternate saved builds each round."""
import argparse
import collections
import contextlib
import hashlib
import json
import os
import pathlib
import platform
import selectors
import shutil
import signal
import subprocess
import tempfile
import time

Path = pathlib.Path
ROOT = Path(__file__).resolve().parents[1]


REFERENCE_SAMPLES = {64: 30000, 1400: 30000, 65536: 3000}
REFERENCE_COMPLETIONS = ('async', 'registered')


def host_info():
    info = dict(system=platform.system(), machine=platform.machine(), cpu=platform.processor())
    if info['system'] == 'Darwin':
        info['cpu'] = subprocess.check_output(['sysctl', '-n', 'machdep.cpu.brand_string'],
                                              text=True).strip()
    elif info['system'] == 'Linux':
        # platform.processor() can be empty on Linux, particularly on ARM.
        fields = collections.defaultdict(set)
        for line in Path('/proc/cpuinfo').read_text().splitlines():
            key, _, value = line.partition(':')
            if key.strip() in ('model name', 'CPU implementer', 'CPU part'):
                fields[key.strip()].add(value.strip())
        info['cpu'] = {k: sorted(v) for k, v in fields.items()}
        info['governors'] = sorted({p.read_text().strip() for p in
            Path('/sys/devices/system/cpu').glob('cpu[0-9]*/cpufreq/scaling_governor')})
    return info


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def native_libraries(path):
    if platform.system() == 'Darwin':
        run = subprocess.check_output(['otool', '-L', path], text=True)
        names = [line.strip().split(' (', 1)[0] for line in run.splitlines()[1:]]
    else:
        run = subprocess.check_output(['ldd', path], text=True)
        names = [line.strip().split(' => ', 1)[-1].split(' (', 1)[0]
                 for line in run.splitlines()]
    return {name: digest(Path(name)) if Path(name).is_file() else None for name in names}


def build(destination):
    cargo = shutil.which('cargo') or Path.home() / '.cargo/bin/cargo'
    for args in (['-p', 'someipx-daemon'], ['-p', 'someipx-sdk', '--example', 'performance']):
        subprocess.run([cargo, 'build', '--release', '--locked', '--offline', *args],
                       cwd=ROOT, check=True)
    destination.mkdir(parents=True, exist_ok=True)
    for name in ('someipxd', 'someipxctl', 'examples/performance'):
        shutil.copy2(ROOT / 'target/release' / name, destination)
    metadata = {
        'revision': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(),
        'dirty_files': subprocess.check_output(['git', 'status', '--porcelain'], cwd=ROOT,
                                               text=True).splitlines(),
        'toolchain': subprocess.check_output([str(Path(cargo).with_name('rustc')), '-Vv'],
                                             cwd=ROOT, text=True).strip(),
        'profile': 'cargo build --release --locked --offline',
        'ipc_backend': 'local Unix domain sockets',
        'libraries': {name: native_libraries(destination / name)
                      for name in ('someipxd', 'performance')},
    }
    (destination / 'build.json').write_text(json.dumps(metadata, indent=2) + '\n')
    (destination / 'driver.sha256').write_text(digest(ROOT / 'tests/performance/driver.rs') + '\n')


def scenarios(mode, samples):
    cases = [(kind, size, 1, count) for kind in ('local', 'ipc')
             for size, count in [(0, 5000), (64, 5000), (1400, 5000),
                                 (65536, 1000), (524288, 300)]]
    cases += [('ipc', 64, 4, 2500), ('ipc', 1400, 4, 2500), ('ipc', 65536, 4, 500), ('hol', 262144, 1, 80),
              ('fanout', 65536, 8, 400),
              ('network', 64, 1, 5000), ('network', 1400, 1, 5000),
              ('network', 65536, 4, 2000), ('network', 1400, 8, 8000),
              ('multi-domain-rr', 64, 8, 20000), ('multi-domain-rr', 1400, 8, 20000),
              ('multi-domain-events', 64, 8, 10000), ('multi-domain-events', 1400, 8, 10000)]
    for kind, size, clients, count in cases:
        if mode is None or kind == mode:
            yield kind, size, clients, samples or count


@contextlib.contextmanager
def running(command, log, provider=False, *, env=None):
    process = subprocess.Popen(command, stdin=subprocess.PIPE if provider else subprocess.DEVNULL,
                               stdout=subprocess.PIPE if provider else log, stderr=log, text=True, env=env)
    try:
        yield process
    finally:
        if provider:
            process.stdin.close()
        elif process.poll() is None:
            process.send_signal(signal.SIGINT)
        try:
            code = process.wait(timeout=15)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
            raise
        finally:
            if provider:
                process.stdout.close()
        if code:
            raise RuntimeError(f'{command[0]} exited with {code}')


def verify_online_direct(row, clients):
    # A fresh daemon starts the counter at zero, so zero proves both warmup and
    # timing had no centralized forwarding; nonzero cannot be attributed to either phase.
    direct = row.get('snapshot', {}).get('direct', {})
    active = direct.get('active_grants')
    forwarded = direct.get('centralized_calls_forwarded')
    return dict(active_grants=active, centralized_calls_including_warmup=forwarded,
                verified=type(active) is int and active == clients and
                type(forwarded) is int and forwarded == 0)


def verify_zero_direct_grants(row):
    direct = row.get('snapshot', {}).get('direct', {})
    active = direct.get('active_grants')
    driver_check = row.get('direct_bypass_check') or {}
    before = driver_check.get('before_active_grants')
    after = driver_check.get('after_active_grants')
    verified = (
        type(active) is int and active == 0
        and type(before) is int and before == 0
        and type(after) is int and after == 0
        and driver_check.get('verified_zero_direct_grants') is True
    )
    return dict(
        before_active_grants=before,
        after_active_grants=after,
        snapshot_active_grants=active,
        verified=verified,
    )


def measure(directory, case, workers, completion, log_mode='console-error'):
    mode, size, clients, count = case
    with tempfile.TemporaryDirectory(prefix='sx-perf-', dir='/tmp') as tmp, \
            tempfile.TemporaryFile(mode='w+') as log:
        work = Path(tmp)
        sock = work / 'sdk'
        env = dict(os.environ)
        log_dir = work / 'logs'
        log_dir.mkdir()
        if log_mode == 'default-file':
            log_cfg = work / 'daemon-log.toml'
            log_cfg.write_text(
                f'schema_version = 1\n[logging]\nfile = "{log_dir / "someipxd.log"}"\n'
            )
            daemon = [directory / 'someipxd', '--socket', sock, '--allow-unconfigured',
                      '--config', log_cfg]
        else:
            env['SOMEIPX_LOG'] = 'error'
            daemon = [directory / 'someipxd', '--socket', sock,
                      '--allow-unconfigured']
        if workers is not None:
            daemon += ['--workers', str(workers)]
        driver = directory / 'performance'
        try:
            with running(daemon, log, env=env) as process, contextlib.ExitStack() as stack:
                deadline = time.monotonic() + 5
                while not sock.exists():
                    if process.poll() is not None or time.monotonic() > deadline:
                        raise RuntimeError('daemon failed to start')
                    time.sleep(.01)
                env.update(SX_DAEMON_PID=str(process.pid),
                           SOMEIPX_CTL=str(directory / 'someipxctl'))
                command = [driver, sock, mode, str(size), str(clients), str(count)]
                provider = None
                if mode == 'ipc':
                    provider = stack.enter_context(running([driver, sock, 'provider'], log, True, env=env))
                    with selectors.DefaultSelector() as ready:
                        ready.register(provider.stdout, selectors.EVENT_READ)
                        if not ready.select(15):
                            raise RuntimeError('provider failed to start')
                    command += [json.loads(provider.stdout.readline())['config'], completion]
                    env['SX_PROVIDER_PID'] = str(provider.pid)
                env.pop('SX_REQUIRE_DIRECT', None)
                if mode == 'ipc':
                    env['SX_REQUIRE_DIRECT'] = '1'
                began = time.perf_counter()
                row = json.loads(subprocess.check_output(command, env=env, text=True,
                                                         stderr=log, timeout=120))
                row['process_elapsed_seconds'] = time.perf_counter() - began
                row['log_mode'] = log_mode
                if mode == 'ipc':
                    row['direct_path'] = verify_online_direct(row, clients)
                elif mode == 'multi-domain-events':
                    row['direct_path'] = verify_zero_direct_grants(row)
                pid = str(process.pid)
                metrics = subprocess.check_output(['ps', '-o', 'rss=,%cpu=,time=', '-p', pid],
                                                  text=True).split()
                row.update(daemon_rss_kib=int(metrics[0]), daemon_cpu_lifetime_percent=float(metrics[1]),
                           daemon_cpu_time=metrics[2])
                if provider is not None and provider.poll() is None:
                    p_metrics = subprocess.check_output(['ps', '-o', 'rss=,time=', '-p', str(provider.pid)],
                                                        text=True).split()
                    row['provider_rss_kib'] = int(p_metrics[0])
                if platform.system() == 'Darwin':
                    threads = subprocess.check_output(['ps', '-M', '-p', pid], text=True)
                    row['daemon_threads'] = len(threads.strip().splitlines()) - 1
                else:
                    row['daemon_threads'] = len(list(Path(f'/proc/{pid}/task').iterdir()))
                if log_mode == 'default-file':
                    row['default_log_bytes'] = sum(p.stat().st_size for p in log_dir.glob('*.log'))
                return row
        except Exception:
            log.seek(0)
            print(log.read())
            raise


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--workers', type=int)
    parser.add_argument('--rounds', type=int)
    parser.add_argument('--output', type=Path, required=True,
                        help='JSON result, or directory for --build-only')
    parser.add_argument('--build-only', action='store_true')
    parser.add_argument('--build', type=Path, nargs='+', help='saved build directories, in first-round order')
    parser.add_argument('--scenario', choices=['local', 'ipc', 'ipc-reference', 'hol', 'fanout', 'network',
                                               'multi-domain-rr', 'multi-domain-events'])
    parser.add_argument('--ipc-completion', choices=['async', 'registered', 'once'],
                        nargs='+')
    parser.add_argument('--samples', type=int)
    parser.add_argument('--payload-bytes', type=int)
    parser.add_argument('--clients', type=int)
    parser.add_argument('--log-mode', choices=['console-error', 'default-file'], default='console-error',
                        help='daemon logging mode for measuring default diagnostics overhead')
    args = parser.parse_args()
    if args.scenario == 'ipc-reference':
        if (args.build_only or args.samples is not None or args.clients is not None
                or args.payload_bytes is not None or args.ipc_completion or args.workers is not None
                or args.log_mode != 'console-error' or 'SX_IPC_MAX_RPS' in os.environ):
            parser.error('ipc-reference requires unpaced defaults without case overrides')
        args.ipc_completion = REFERENCE_COMPLETIONS
        cases = [('ipc', size, 1, samples) for size, samples in REFERENCE_SAMPLES.items()]
        if args.rounds is None:
            args.rounds = 5
        if args.rounds < 5 or (args.build and len(args.build) > 2):
            parser.error('ipc-reference requires at least five rounds and one or two builds')
    else:
        args.ipc_completion = args.ipc_completion or ['once']
        cases = [case for case in scenarios(args.scenario, args.samples)
                 if args.payload_bytes in (None, case[1]) and args.clients in (None, case[2])]
        if args.rounds is None:
            args.rounds = 3
    if args.rounds <= 0 or (args.samples is not None and args.samples <= 0):
        parser.error('samples and rounds must be positive')
    if args.build_only and args.build:
        parser.error('choose either --build or --build-only')
    if not cases:
        parser.error('no matching benchmark cases')
    if not args.build:
        directory = args.output if args.build_only else ROOT / 'target/performance/current'
        build(directory)
        if args.build_only:
            return
        args.build = [directory]
    if len(set(p.resolve() for p in args.build)) != len(args.build):
        parser.error('build directories must be distinct')
    reports = {}
    host = host_info()
    for directory in args.build:
        metadata = directory / 'build.json'
        reports[directory] = dict(build=str(directory), workers=args.workers,
            log_mode=args.log_mode,
            metadata=json.loads(metadata.read_text()) if metadata.exists() else None,
            daemon_sha256=digest(directory / 'someipxd'), driver_sha256=digest(directory / 'performance'),
            driver_source_sha256=(directory / 'driver.sha256').read_text().strip(),
            os=platform.platform(), **host, logical_cpus=os.cpu_count(), rows=[],
            timestamp_utc=time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()))
    if len({r['driver_source_sha256'] for r in reports.values()}) != 1:
        parser.error('rebuild all variants with the same benchmark driver source')
    args.output.parent.mkdir(parents=True, exist_ok=True)
    unverified = 0
    for index in range(args.rounds):
        for case in cases:
            completions = args.ipc_completion if case[0] == 'ipc' else [None]
            for completion in completions[::1 if index % 2 == 0 else -1]:
                for directory in args.build[::1 if index % 2 == 0 else -1]:
                    row = measure(directory, case, args.workers, completion,
                                  log_mode=args.log_mode)
                    if row.get('direct_path', {}).get('verified') is False:
                        unverified += 1
                    row['round'] = index + 1
                    reports[directory]['rows'].append(row)
                    print(directory, case, completion, index + 1,
                          round(row['operations_per_second']), flush=True)
                    output = {'rounds': args.rounds, 'builds': list(reports.values())}
                    args.output.write_text(json.dumps(output, indent=2) + '\n')

    if unverified:
        raise SystemExit(f'{unverified} rows failed path verification; all results retained in {args.output}')


if __name__ == '__main__':
    main()
