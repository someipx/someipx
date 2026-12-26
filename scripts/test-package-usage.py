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
        env = dict(os.environ, CARGO_HOME=str(work / 'cargo'))
        env.pop('CARGO_TARGET_DIR', None)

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
        verify_build_descriptors(
            package,
            work,
            env,
            require_tools=env.get('SOMEIPX_REQUIRE_DESCRIPTOR_TOOLS') == '1',
        )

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


def verify_build_descriptors(package, work, env, require_tools=False):
    import shutil
    build_dir = work / 'descriptor-check'
    build_dir.mkdir(parents=True, exist_ok=True)
    c_src = build_dir / 'probe.c'
    c_src.write_text(
        '#include <someipx.h>\n'
        '#include <stdio.h>\n'
        'int main(void) {\n'
        '    if (sx_set_log_level(SX_LOG_WARN) != SX_OK) return 1;\n'
        '    printf("c-ok\\n");\n'
        '    return 0;\n'
        '}\n'
    )
    cpp_src = build_dir / 'probe.cpp'
    cpp_src.write_text(
        '#include <someipx.hpp>\n'
        '#include <cstdio>\n'
        'int main() {\n'
        '    if (someipx::hooks::set_log_level(SX_LOG_WARN) != SX_OK) return 1;\n'
        '    std::puts("cpp-ok");\n'
        '    return 0;\n'
        '}\n'
    )
    cc = env.get('CC', 'cc')
    cxx = env.get('CXX', 'c++')
    pc_dir = package / 'lib/pkgconfig'
    pc_env = dict(env, PKG_CONFIG_PATH=str(pc_dir))
    rpath = [f'-Wl,-rpath,{package / "lib"}']

    has_pkg_config = bool(shutil.which('pkg-config'))
    has_cmake = bool(shutil.which('cmake'))
    if require_tools and (not has_pkg_config or not has_cmake):
        missing = [tool for tool, present in (('pkg-config', has_pkg_config), ('cmake', has_cmake)) if not present]
        raise AssertionError(f'Required build descriptor tools missing from PATH: {", ".join(missing)}')

    if has_pkg_config:
        cflags = shlex.split(subprocess.check_output(
            ['pkg-config', '--cflags', 'someipx'], env=pc_env, text=True))
        libs_dyn = shlex.split(subprocess.check_output(
            ['pkg-config', '--libs', 'someipx'], env=pc_env, text=True))
        libs_static = shlex.split(subprocess.check_output(
            ['pkg-config', '--static', '--libs', 'someipx'], env=pc_env, text=True))
        dyn_bin = build_dir / 'pc-c-dyn'
        subprocess.run([cc, '-std=c99', str(c_src), *cflags, *libs_dyn, *rpath, '-o', str(dyn_bin)],
                       env=pc_env, check=True)
        assert subprocess.check_output([str(dyn_bin)], text=True).strip() == 'c-ok'
        cpp_bin = build_dir / 'pc-cpp-dyn'
        subprocess.run([cxx, '-std=c++17', '-fno-exceptions', '-fno-rtti', str(cpp_src),
                        *cflags, *libs_dyn, *rpath, '-o', str(cpp_bin)],
                       env=pc_env, check=True)
        assert subprocess.check_output([str(cpp_bin)], text=True).strip() == 'cpp-ok'
        static_bin = build_dir / 'pc-c-static'
        static_flags = [str(package / 'lib/libsomeipx_sdk_c.a') if tok == '-lsomeipx_sdk_c' else tok
                        for tok in libs_static]
        subprocess.run([cc, '-std=c99', str(c_src), *cflags, *static_flags, '-o', str(static_bin)],
                       env=pc_env, check=True)
        assert subprocess.check_output([str(static_bin)], text=True).strip() == 'c-ok'
    else:
        # Parse and expand ${pcfiledir} directly when pkg-config is absent on the host.
        pc_vars = {'pcfiledir': str(pc_dir)}
        pc_fields = {}
        for line in (pc_dir / 'someipx.pc').read_text().splitlines():
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            if '=' in line and (':' not in line or line.index('=') < line.index(':')):
                k, v = line.split('=', 1)
                for vk, vv in pc_vars.items():
                    v = v.replace('${' + vk + '}', vv)
                pc_vars[k.strip()] = v.strip()
            elif ':' in line:
                k, v = line.split(':', 1)
                for vk, vv in pc_vars.items():
                    v = v.replace('${' + vk + '}', vv)
                pc_fields[k.strip()] = v.strip()
        cflags = shlex.split(pc_fields['Cflags'])
        libs_dyn = shlex.split(pc_fields['Libs'])
        libs_priv = shlex.split(pc_fields['Libs.private'])
        dyn_bin = build_dir / 'pc-parsed-dyn'
        subprocess.run([cc, '-std=c99', str(c_src), *cflags, *libs_dyn, *rpath, '-o', str(dyn_bin)],
                       env=env, check=True)
        assert subprocess.check_output([str(dyn_bin)], text=True).strip() == 'c-ok'
        static_bin = build_dir / 'pc-parsed-static'
        subprocess.run([cc, '-std=c99', str(c_src), *cflags,
                        str(package / 'lib/libsomeipx_sdk_c.a'), *libs_priv, '-o', str(static_bin)],
                       env=env, check=True)
        assert subprocess.check_output([str(static_bin)], text=True).strip() == 'c-ok'
        cpp_bin = build_dir / 'pc-parsed-cpp'
        subprocess.run([cxx, '-std=c++17', '-fno-exceptions', '-fno-rtti', str(cpp_src),
                        *cflags, *libs_dyn, *rpath, '-o', str(cpp_bin)],
                       env=env, check=True)
        assert subprocess.check_output([str(cpp_bin)], text=True).strip() == 'cpp-ok'

    if has_cmake:
        cmake_src = build_dir / 'cmake-proj'
        cmake_build = build_dir / 'cmake-build'
        cmake_src.mkdir()
        (cmake_src / 'CMakeLists.txt').write_text(
            'cmake_minimum_required(VERSION 3.16)\n'
            'project(someipx_pkg_probe C CXX)\n'
            'find_package(someipx CONFIG REQUIRED)\n'
            'add_executable(c_dyn probe.c)\n'
            'target_link_libraries(c_dyn PRIVATE someipx::sdk_c)\n'
            'set_target_properties(c_dyn PROPERTIES C_STANDARD 99 BUILD_RPATH "${someipx_LIBRARY_DIRS}")\n'
            'add_executable(cpp_dyn probe.cpp)\n'
            'target_link_libraries(cpp_dyn PRIVATE someipx::sdk_c)\n'
            'set_target_properties(cpp_dyn PROPERTIES CXX_STANDARD 17 BUILD_RPATH "${someipx_LIBRARY_DIRS}")\n'
            'add_executable(c_static probe.c)\n'
            'target_link_libraries(c_static PRIVATE someipx::sdk_c_static)\n'
            'set_target_properties(c_static PROPERTIES C_STANDARD 99)\n'
        )
        (cmake_src / 'probe.c').write_text(c_src.read_text())
        (cmake_src / 'probe.cpp').write_text(cpp_src.read_text())
        subprocess.run(['cmake', '-S', str(cmake_src), '-B', str(cmake_build),
                        f'-DCMAKE_PREFIX_PATH={package}'], env=env, check=True, timeout=60)
        subprocess.run(['cmake', '--build', str(cmake_build)], env=env, check=True, timeout=60)
        assert subprocess.check_output([str(cmake_build / 'c_dyn')], text=True).strip() == 'c-ok'
        assert subprocess.check_output([str(cmake_build / 'cpp_dyn')], text=True).strip() == 'cpp-ok'
        assert subprocess.check_output([str(cmake_build / 'c_static')], text=True).strip() == 'c-ok'

    print(
        f'PASS: build descriptors verified (pkg-config={"cli" if has_pkg_config else "parsed"}, '
        f'cmake={"verified" if has_cmake else "skipped"})'
    )


def main(argv):
    descriptors_only = False
    require_tools = False
    positional = []
    for arg in argv:
        if arg == '--descriptors-only':
            descriptors_only = True
        elif arg == '--require-tools':
            require_tools = True
        else:
            positional.append(arg)
    if descriptors_only:
        if len(positional) != 1:
            raise SystemExit('Usage: test-package-usage.py --descriptors-only [--require-tools] <package>')
        package = Path(positional[0]).resolve()
        with tempfile.TemporaryDirectory(prefix='sx-desc-', dir='/tmp') as temporary:
            verify_build_descriptors(package, Path(temporary), dict(os.environ), require_tools=require_tools)
        return
    if len(positional) != 2:
        raise SystemExit('Usage: test-package-usage.py <package> <cargo>')
    verify(Path(positional[0]).resolve(), positional[1])


if __name__ == '__main__':
    main(sys.argv[1:])
