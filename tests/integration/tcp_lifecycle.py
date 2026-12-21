#!/usr/bin/env python3
"""An independent TCP client retains its association across service stop/reoffer."""
import os
import pathlib
import signal
import socket
import subprocess
import tempfile
import time

from ipc import exact, recv
from lifecycle_health import connect
from network_smoke import ROOT, request, wire


with tempfile.TemporaryDirectory(prefix='someipx-tcp-lifecycle-') as temp:
    root = pathlib.Path(temp)
    reserved = socket.socket()
    reserved.bind(('127.0.0.1', 0))
    port = reserved.getsockname()[1]
    config = f'''schema_version=1
[[domains]]
name="tcp-lifecycle"
interface="{'lo0' if os.uname().sysname == 'Darwin' else 'lo'}"
address="127.0.0.1"
[[services]]
domain="tcp-lifecycle"
service_id=4660
instance_id=1
major=1
tcp_port={port}
[[services.methods]]
id=1
transport="tcp"
'''
    socket_path = root / 'ipc.sock'
    log = (root / 'daemon.log').open('w+')
    daemon = subprocess.Popen([str(ROOT/'target/debug/someipxd'), '--log-console', '--socket', str(socket_path)],
                              stdout=log, stderr=log)
    app = stream = None
    try:
        app = connect(str(socket_path), daemon)
        reserved.close()
        session = request(app, None, 1, {'Attach': {'name': 'provider', 'config': config}})['Attached']['session']
        service = dict(domain='tcp-lifecycle', service_id=4660, instance_id=1, major=1)
        request(app, session, 2, {'RegisterMethod': dict(service=service, method=1)})
        offered = request(app, session, 3, {'Provide': dict(service=service)})['Handle']['handle']
        deadline = time.monotonic()+5
        while True:
            try:
                stream = socket.create_connection(('127.0.0.1', port), timeout=2)
                break
            except ConnectionRefusedError:
                assert time.monotonic() < deadline
                time.sleep(.01)

        def invoke(number, expected_code):
            stream.sendall(wire(b'call', session=number))
            if expected_code == 0:
                while True:
                    event = recv(app).get('Event', {}).get('Invocation')
                    if event:
                        break
                assert event['context']['origin']['Network']['transport'] == 'Tcp'
                request(app, session, number*10,
                        {'Reply': dict(token=event['token'], return_code=0, payload=[number])})
            header = exact(stream, 16)
            length = int.from_bytes(header[4:8], 'big')
            payload = exact(stream, length-8)
            assert header[10:12] == number.to_bytes(2, 'big')
            assert header[15] == expected_code, header.hex()
            assert payload == (bytes([number]) if expected_code == 0 else b'')

        invoke(1, 0)
        request(app, session, 20, {'Release': dict(handle=offered)})
        # PRS_SOMEIP_00711: stopping the service is not permission for the
        # server to close a client-owned TCP connection. Reuse this exact fd.
        invoke(2, 4)
        request(app, session, 21, {'Provide': dict(service=service)})
        invoke(3, 0)
        print('PASS one TCP association survives service stop / NOT_READY / reoffer; client closes it')
    except Exception:
        log.flush()
        log.seek(0)
        print(log.read())
        raise
    finally:
        reserved.close()
        if stream:
            stream.close()
        if app:
            app.close()
        daemon.send_signal(signal.SIGINT)
        daemon.wait(timeout=8)
        log.close()
        assert daemon.returncode == 0
