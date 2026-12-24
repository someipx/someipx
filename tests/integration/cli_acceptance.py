#!/usr/bin/env python3
"""CLI acceptance using a live configured daemon and independent IPC applications."""
from log_record import parse_record
import argparse
import json
import os
import pathlib
import signal
import socket
import subprocess
import tempfile
import time
from ipc import recv, send
from lifecycle_health import connect, ready
from network_smoke import ROOT, request, wire, udp_result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', type=pathlib.Path)
    args = parser.parse_args()
    ctl = str(ROOT / 'target/debug/someipxctl')
    cases = []

    def cli(arguments, success):
        result = subprocess.run([ctl] + arguments, capture_output=True, text=True, timeout=8)
        assert (result.returncode == 0) == success, (arguments, result.stdout, result.stderr)
        if not success:
            assert not result.stdout, result.stdout
            assert result.stderr
        cases.append(dict(arguments=arguments, exit_code=result.returncode, passed=True))
        return result

    cli(['--help'], True)
    for arguments in [['reload'], ['trace','1','1'], ['trace','1','1','0'], ['trace','1','0x8000','1'], ['trace','1','1','61'], ['--socket'], ['status', 'status'], ['--json'], ['--socket', 'a', '--socket', 'b']]:
        cli(arguments, False)
    for service in ('0xfffe','0xffff'):
        assert 'invalid service' in cli(['trace',service,'1','1'],False).stderr
    with tempfile.TemporaryDirectory(prefix='sx-cli-') as directory:
        path = str(pathlib.Path(directory) / ('s' * max(3, 101 - len(directory.encode()) - 1)))
        cli(['--socket', path], False)
        for executable in ['someipxd', 'someipxctl']:
            result = subprocess.run([os.fsencode(ROOT / 'target/debug' / executable),
                b'--socket', b'\xff'], capture_output=True, timeout=3)
            assert result.returncode != 0 and b'UTF-8' in result.stderr, result
            assert b'panicked' not in result.stderr and not pathlib.Path(path).exists(), result
        result = subprocess.run([str(ROOT / 'target/debug/someipxd'), '--socket', path] +
            ['--config', str(pathlib.Path(directory) / 'never-open.toml')] * 65,
            capture_output=True, text=True, timeout=3)
        assert result.returncode != 0 and '64 startup configuration files' in result.stderr, result
        assert 'No such file' not in result.stderr and not pathlib.Path(path).exists(), result
        # CLI uses the same raw-byte allowance as SDK text/file input. These
        # files must fail before any daemon socket or communication state exists.
        config_path = pathlib.Path(directory) / 'invalid.toml'
        with config_path.open('wb') as file:
            file.write(b'schema_version=1\n#')
            file.truncate(8 * 1024 * 1024)
        for content, marker in [(None, '1 MiB'), (b'\xff', 'UTF-8'),
                (b'schema_version=1\n[[security_profiles]]\nprivate_key_file="PRIVATE_CONFIGURATION_SECRET" trailing\n', 'byte '),
                (b"schema_version=1\n[[security_profiles]]\nname='s'\ntrust_file='ca.pem'\nhandshake_timeout_ms='PRIVATE_CONFIGURATION_SECRET'\n", 'expected'),
                (b"schema_version=1\n[[services]]\ndomain='d'\nservice_id=1\ninstance_id=1\nmajor=1\n[[services.methods]]\nid=1\ntransport='PRIVATE_CONFIGURATION_SECRET'\n", 'expected')]:
            if content is not None:
                config_path.write_bytes(content)
            result = subprocess.run([str(ROOT / 'target/debug/someipxd'), '--socket', path,
                '--config', str(config_path)], capture_output=True, text=True, timeout=8)
            assert result.returncode != 0 and not pathlib.Path(path).exists(), result
            assert marker in result.stderr and str(config_path) in result.stderr, result.stderr
            assert 'PRIVATE_CONFIGURATION_SECRET' not in result.stderr, result.stderr
            records=[parse_record(line) for line in result.stderr.splitlines() if ' - ' in line]
            assert any(r['target']=='runtime.config' and str(config_path) in r['text']
                       and marker in r['text'] for r in records), records
            cases.append(dict(arguments=['someipxd', '--config', str(config_path)],
                rejected=marker, exit_code=result.returncode, passed=True))
        lease = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        lease.bind(('127.0.0.1', 0))
        port = lease.getsockname()[1]
        interface = 'lo0' if __import__('os').uname().sysname == 'Darwin' else 'lo'
        config = f'''schema_version=1
[[domains]]
name="loopback"
interface="{interface}"
address="127.0.0.1"
[[services]]
domain="loopback"
service_id=4660
instance_id=1
major=1
udp_port={port}
groups=[1]
[[services.methods]]
id=1
transport="udp"
[[services.events]]
id=32769
transport="udp"
groups=[1]
'''
        with open(pathlib.Path(directory) / 'log', 'w+') as log:
            process = subprocess.Popen([str(ROOT / 'target/debug/someipxd'), '--socket', path, '--workers', '2'], stdout=log, stderr=log)
            apps = []
            try:
                provider = connect(path, process)
                apps.append(provider)
                lease.close()
                session = request(provider, None, 1, {'Attach': {'name': 'provider', 'config': config}})['Attached']['session']
                sequence = ready(provider, session, 2)
                key = dict(domain='loopback', service_id=4660, instance_id=1, major=1)
                request(provider, session, sequence, {'RegisterMethod': {'service': key, 'method': 1}})
                request(provider, session, sequence + 1, {'Provide': {'service': key}})
                consumer = connect(path, process)
                apps.append(consumer)
                consumer_session = request(consumer, None, 1, {'Attach': {'name': 'consumer', 'config': config}})['Attached']['session']
                request(consumer, consumer_session, 2, {'Use': {'service': key}})
                request(consumer, consumer_session, 3, {'Subscribe': {'service': key, 'events': [32769]}})
                send(consumer, {'id': 4, 'session': consumer_session, 'command': {'Call': {
                    'service': key, 'method': 1, 'payload': list(b'PRIVATE_CLI_SAMPLE'),
                    'timeout_ms': 60000, 'fire_and_forget': False}}})
                while 'Invocation' not in recv(provider).get('Event', {}):
                    pass
                result = cli(['--socket', path, 'status'], True)
                value = json.loads(result.stdout)['Ok']['Snapshot']['value']
                assert value['alive'] and value['core_ready'] and not value['stopping']
                def check_participants(snapshot):
                    names=[app['name'] for app in snapshot['objects']['applications']]
                    assert len(names)==snapshot['applications'], names
                    # The UDP gateway can start its own internal session during
                    # this scenario. It is not an application created by ctl.
                    assert sorted(n for n in names if not n.startswith('network-async-'))==['consumer','provider'], names
                check_participants(value)
                assert value['pending_calls'] == 1
                assert len(value['objects']['subscriptions']) == 1
                assert len(value['objects']['pending']) == 1
                assert value['objects']['services'][0]['discovered']
                assert len(value['health']['tasks']) == 14
                for field in ['boot','capacity','metrics','logging','scheduler','diagnostics','truncated','network_publication_queue']:
                    assert field in value, field
                assert value['diagnostics']['configuration_sources']
                assert value['diagnostics']['execution_workers'] == 2
                assert 'PRIVATE_CLI_SAMPLE' not in result.stdout
                # Query in-memory protocol flight recorder events without touching disk or payloads.
                events_res = cli(['--socket', path, 'events', '--limit', '32'], True)
                events_val = json.loads(events_res.stdout)['Ok']['Snapshot']['value']
                assert events_val['capacity'] == 1024 and events_val['total_recorded'] >= 2
                assert events_val['returned'] >= 2 and 'PRIVATE_CLI_SAMPLE' not in events_res.stdout
                sess_res = cli(['--socket', path, 'events', '--category', 'session', '--limit', '16'], True)
                sess_events = json.loads(sess_res.stdout)['Ok']['Snapshot']['value']['events']
                assert any(e['event'] == 'attached' and 'provider' in e.get('detail', '') for e in sess_events), sess_events
                cli(['--socket', path, 'events', '--category', 'bogus'], False)
                # Default status and explicit status expose the same shape.
                default = json.loads(cli(['--socket', path], True).stdout)['Ok']['Snapshot']['value']
                assert set(default) == set(value)
                check_participants(default)
                assert default['diagnostics']['configuration_revision'] == value['diagnostics']['configuration_revision']
                cli(['--socket', path, 'reload'], False)
                # Stdout is reserved for the completed window. Terminating the
                # observer releases its window without touching the business call.
                from itertools import count
                provider_ids=count(1000)
                def wait_for_window(observer):
                    deadline=time.monotonic()+4
                    while observer.poll() is None and time.monotonic()<deadline:
                        # The first marked invocation proves the window is active;
                        # deliberately omit its SDK times to check incomplete accounting.
                        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as probe:
                            probe.settimeout(2)
                            probe.sendto(wire(b'window-ready',session=99),('127.0.0.1',port))
                            while True:
                                event=recv(provider).get('Event',{}).get('Invocation')
                                if event: break
                            request(provider,session,next(provider_ids),{'Reply':dict(
                                token=event['token'],return_code=0,payload=event['payload'])})
                            assert udp_result(probe)==b'window-ready'
                            if event['sampled']: return
                    raise AssertionError('trace did not start')
                with subprocess.Popen([ctl, '--socket',path,'trace','0x1234','1','60'],
                                      stdout=subprocess.PIPE,stderr=subprocess.PIPE) as observer:
                    wait_for_window(observer)
                    conflict=cli(['--socket',path,'trace','4660','1','1'],False)
                    assert 'Conflict' in conflict.stderr
                    check_participants(json.loads(cli(['--socket',path],True).stdout)['Ok']['Snapshot']['value'])
                    observer.terminate()
                sample=json.loads(cli(['--socket',path,'trace','4660','1','1'],True).stdout)['Ok']['Snapshot']['value']
                assert (sample['complete'],sample['incomplete'],sample['dropped'])==(0,0,0)
                assert sample['slowest']==[] and sample['stages_us']['total']['p50'] is None
                send(consumer,dict(id=5,session=consumer_session,command={'TraceRequests':dict(service_id=4660,method=1,seconds=1)}))
                while True:
                    result=recv(consumer).get('Result',{})
                    if result.get('id')==5: break
                assert result['result']['Err']['code']=='NotOwner'
                # Read the marker and write the four same-host timestamps using
                # an independent provider, while the client validates the wire reply.
                def echo(sid, expected):
                    remote.sendto(wire(b'PRIVATE_CLI_SAMPLE',session=sid),('127.0.0.1',port))
                    while True:
                        invocation=recv(provider).get('Event',{}).get('Invocation')
                        if invocation: break
                    assert invocation['sampled']==expected
                    timing=({key:time.clock_gettime_ns(time.CLOCK_MONOTONIC) for key in
                             ('sdk_received','callback_started','reply_submitted','write_started')}
                            if expected else None)
                    request(provider,session,next(provider_ids),{'Reply':dict(token=invocation['token'],return_code=0,
                            payload=invocation['payload'],timing=timing)})
                    assert udp_result(remote)==b'PRIVATE_CLI_SAMPLE'
                    return invocation['token']
                with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as remote:
                    remote.settimeout(3)
                    with subprocess.Popen([ctl,'--socket',path,'trace','0x1234','1','2'],
                                          stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True) as observer:
                        wait_for_window(observer)
                        token=echo(1,True)
                        stdout,stderr=observer.communicate(timeout=5)
                        assert observer.returncode==0,stderr
                    assert 'PRIVATE_CLI_SAMPLE' not in stdout
                    sample=json.loads(stdout)['Ok']['Snapshot']['value']
                    assert (sample['complete'],sample['incomplete'],sample['dropped'])==(1,1,0), sample
                    assert sample['slowest'][0]['trace_id']==token
                    assert abs(sum(sample['slowest'][0]['stages_us'].values())-sample['stages_us']['total']['p50'])<0.001
                    echo(2,False)

                # The provider receives the call but does not reply. Once expired,
                # correlate the retained failure with that actual invocation.
                send(consumer,{'id':6,'session':consumer_session,'command':{'Call':{
                    'service':key,'method':1,'payload':list(b'PRIVATE_CLI_SAMPLE'),'timeout_ms':120,'fire_and_forget':False}}})
                while True:
                    invocation=recv(provider).get('Event',{}).get('Invocation')
                    if invocation: break
                while True:
                    terminal=recv(consumer).get('Result',{})
                    if terminal.get('id')==6: break
                assert terminal['result']['Err']['code']=='Timeout'
                after=cli(['--socket',path],True)
                fault=json.loads(after.stdout)['Ok']['Snapshot']['value']['recent_failures'][-1]['details']
                assert fault['stage']=='await_reply' and fault['call']['trace_id']==invocation['context']['trace_id']
                assert fault['call']['service']==key and fault['call']['method']==1 and fault['operation']==6
                assert 'PRIVATE_CLI_SAMPLE' not in after.stdout
                invalid=connect(path,process)
                try:
                    send(invalid,dict(id=1,session=None,command={'Attach':{'name':'bad-schema','config':'schema_version=2'}}))
                    assert recv(invalid)['Result']['result']['Err']['code']=='InvalidConfig'
                finally:
                    invalid.close()
                report = dict(cases=cases, snapshot=value,
                    scope='native daemon; configured UDP service; two independent IPC applications; one local pending RR and subscription; no platform certification')
                if args.output:
                    args.output.parent.mkdir(parents=True, exist_ok=True)
                    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + '\n')
            finally:
                for app in apps:
                    app.close()
                if process.poll() is None:
                    process.send_signal(signal.SIGINT)
                    process.wait(timeout=8)
                lease.close()
        records=[parse_record(line) for line in (pathlib.Path(directory)/'log').read_text().splitlines()]
        assert any(r['target']=='runtime.config' and 'bad-schema' in r['text'] and
                   'field=schema_version' in r['text'] and 'supported version is 1' in r['text'] for r in records)
        assert not pathlib.Path(path).exists()
        # Fill the actual business session limit on an otherwise idle daemon.
        # Keep every control/data pair alive and inspect from a separate process.
        with open(pathlib.Path(directory) / 'capacity.log','w') as output:
            process=subprocess.Popen([str(ROOT/'target/debug/someipxd'), '--socket',path,
                                      '--workers','1'],stdout=output,stderr=output)
            held=[]
            try:
                first=connect(path,process)
                held.append(first)
                request(first,None,1,{'Attach':{'name':'slot-0','config':''}})
                initial=json.loads(cli(['--socket',path],True).stdout)['Ok']['Snapshot']['value']
                # No network configuration here: every registered object belongs
                # to IPC. Network endpoints on the configured daemon above can
                # legitimately finish starting between consecutive snapshots.
                again=json.loads(cli(['--socket',path],True).stdout)['Ok']['Snapshot']['value']
                def observer_state(snapshot):
                    return (snapshot['applications'],snapshot['diagnostics']['configuration_revision'],
                            snapshot['connections']['metrics']['registered_objects'],
                            snapshot['connections']['metrics']['released_objects'])
                assert observer_state(again)==observer_state(initial), (observer_state(initial),observer_state(again))
                assert initial['applications']==1
                total=initial['capacity']['sessions_total_including_internal']
                for index in range(1,total):
                    stream=connect(path,process)
                    held.append(stream)
                    request(stream,None,1,{'Attach':{'name':f'slot-{index}','config':''}})
                full=json.loads(cli(['--socket',path],True).stdout)['Ok']['Snapshot']['value']
                assert full['applications']==total and full['core_ready'], full
                assert len(full['objects']['applications'])==total
                again=json.loads(cli(['--socket',path],True).stdout)['Ok']['Snapshot']['value']
                assert observer_state(again)==observer_state(full), (observer_state(full),observer_state(again))
            finally:
                for stream in held: stream.close()
                process.send_signal(signal.SIGINT)
                process.wait(timeout=10)
        # The old process no longer owns this pathname after it is replaced.
        replacement_path = str(pathlib.Path(directory) / 'replaced-ipc')
        with open(pathlib.Path(directory) / 'replacement.log', 'w+') as log:
            process = subprocess.Popen([str(ROOT / 'target/debug/someipxd'), '--socket',
                replacement_path, '--workers', '1'], stdout=log, stderr=log)
            replacement = None
            try:
                app = connect(replacement_path, process)
                app.close()
                cli(['--socket', replacement_path, 'status'], True)
                os.unlink(replacement_path)
                replacement = socket.socket(socket.AF_UNIX)
                replacement.bind(replacement_path)
                replacement.listen()
                process.send_signal(signal.SIGINT)
                assert process.wait(timeout=8) == 0
                assert pathlib.Path(replacement_path).exists(), 'shutdown deleted another listener'
                probe = socket.socket(socket.AF_UNIX)
                probe.settimeout(3)
                replacement.settimeout(3)
                probe.connect(replacement_path)
                accepted, _ = replacement.accept()
                accepted.close()
                probe.close()
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait()
                if replacement is not None:
                    replacement.close()
    print('PASS: CLI help/arguments/connection errors; explicit/default status; scoped UDP trace, cancellation and incomplete sampling; configured objects, health, budgets, metrics and payload redaction')


if __name__ == '__main__':
    main()
