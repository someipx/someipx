#!/usr/bin/env python3
"""Run the shipped installation and quick-start instructions after extraction."""
import json
import os
from pathlib import Path
import re
import shlex
import signal
import subprocess
import sys
import tempfile
import time


def code_block(path, heading, language):
    text = path.read_text()
    section = text[text.index(heading):]
    match = re.search(r'```' + language + r'\n(.*?)\n```', section, re.S)
    if not match:
        raise AssertionError(f'Missing {language} example under {heading} in {path}')
    return match[1]


def verify(package, cargo):
    with tempfile.TemporaryDirectory(prefix='sx-usage-', dir='/tmp') as temporary:
        work = Path(temporary)
        socket = work / 'sdk.sock'
        config = work / 'example.toml'
        env = dict(os.environ, CARGO_HOME=str(work / 'cargo'), XDG_CONFIG_HOME=str(work / 'config'))
        env.pop('CARGO_TARGET_DIR', None)
        logging = work / 'config/someipx/logging.toml'
        logging.parent.mkdir(parents=True)
        logging.write_text(f'[logging]\ndirectory="{work / "logs"}"\n')

        def run(command, cwd=package):
            subprocess.run(command, cwd=cwd, env=env, check=True, timeout=180)

        def shell(source):
            source = source.replace('/tmp/someipxd.sock', str(socket))
            source = source.replace('/tmp/someipx-example.toml', str(config))
            return source.replace('/tmp/my-app', str(work / 'my-app'))

        quickstart = package / 'doc/user/quickstart.md'
        manual = package / 'doc/user/README.md'
        api = package / 'doc/user/api.md'
        # Execute the actual command block, including its cd into rust/. This
        # would fail with an empty Cargo cache if only --manifest-path were used.
        run(['sh', '-eu', '-c', shell(code_block(quickstart, '## 1.', 'sh'))])

        project = work / 'application'
        (project / 'src').mkdir(parents=True)
        (project / '.cargo').mkdir()
        dependencies = code_block(manual, '### 在自己的 Rust 工程中接入', 'toml')
        dependencies = dependencies.replace('/absolute/path/to/sdk', str(package))
        (project / 'Cargo.toml').write_text('[package]\nname="package-usage-client"\nversion="0.1.0"\nedition="2024"\n' + dependencies)
        (project / 'src/main.rs').write_text(code_block(api, '### 完整消费端示例', 'rust'))
        sources = code_block(manual, '外部工程不会自动继承', 'toml')
        (project / '.cargo/config.toml').write_text(sources.replace('/absolute/path/to/sdk', str(package)))
        run([cargo, 'build', '--offline'], cwd=project)

        (package / 'my_app.c').write_text(code_block(api, '### C 完整示例', 'c'))
        run(['sh', '-eu', '-c', shell(code_block(manual, '### 在 C/C++ 工程中接入', 'sh'))])
        if sys.platform == 'darwin':
            linked = subprocess.check_output(['otool', '-L', work / 'my-app'], text=True)
            assert '@rpath/libsomeipx_sdk_c.dylib (' in linked, linked
        run(['sh', '-eu', '-c', code_block(api, '## 用同一份', 'sh')])
        run(['cc', '-std=c99', '-fsyntax-only', 'generated/vehicle.c'])

        processes = []
        streams = []

        def start(command, name):
            log = work / (name + '.log')
            stream = log.open('w')
            streams.append(stream)
            process = subprocess.Popen(command, cwd=package, env=env, stdin=subprocess.PIPE,
                                       stdout=stream, stderr=subprocess.STDOUT, text=True)
            processes.append(process)
            return process, log

        def wait_for(process, log, expected):
            deadline = time.monotonic() + 15
            while expected not in log.read_text():
                if process.poll() is not None or time.monotonic() >= deadline:
                    raise AssertionError(f'Missing {expected!r} in {log.name}:\n{log.read_text()}')
                time.sleep(.02)

        def stop_client(process):
            process.communicate('\n', timeout=10)
            if process.returncode != 0:
                raise AssertionError(f'Client exited with {process.returncode}')

        try:
            daemon_command = shell(code_block(quickstart, '## 2.', 'sh'))
            daemon, daemon_log = start(shlex.split(daemon_command), 'daemon')
            deadline = time.monotonic() + 10
            while not socket.exists():
                if daemon.poll() is not None or time.monotonic() >= deadline:
                    raise AssertionError(daemon_log.read_text())
                time.sleep(.02)
            consumer, consumer_log = start(shlex.split(shell(code_block(quickstart, '## 3.', 'sh'))), 'consumer')
            wait_for(consumer, consumer_log, 'offline; application stays running')
            provider, provider_log = start(shlex.split(shell(code_block(quickstart, '## 4.', 'sh'))), 'provider')
            wait_for(provider, provider_log, 'business provider ready')
            for expected in ('response', 'sent (FF)', 'field value:', 'subscription: State(Active)'):
                wait_for(consumer, consumer_log, expected)
            snapshot = subprocess.check_output(shlex.split(shell(code_block(quickstart, '## 5.', 'sh'))),
                                               cwd=package, env=env, text=True, timeout=10)
            assert json.loads(snapshot)['Ok']['Snapshot']['value']['core_ready']
            stop_client(consumer)

            rust, rust_log = start([str(project / 'target/debug/package-usage-client'), str(socket), str(config)], 'rust-client')
            wait_for(rust, rust_log, 'echo:')
            stop_client(rust)
            c, c_log = start([str(work / 'my-app'), str(socket), str(config)], 'c-client')
            wait_for(c, c_log, 'echo: hello from C')
            stop_client(c)
        finally:
            for process in reversed(processes):
                if process.poll() is None:
                    process.send_signal(signal.SIGINT)
                    try:
                        process.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()
                if process.stdin:
                    process.stdin.close()
            for stream in streams:
                stream.close()
    print('PASS: extracted README/user paths, offline Rust examples/external project, C linking, code generation and live quick start')


if __name__ == '__main__':
    verify(Path(sys.argv[1]).resolve(), sys.argv[2])
