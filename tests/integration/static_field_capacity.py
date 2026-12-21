"""Static Field cache exhaustion must be visible without interrupting live subscribers."""
import os
from pathlib import Path
import socket
import tempfile
import time
from contextlib import ExitStack, closing

from lifecycle_health import connect
from network_smoke import port, request
from ipc import recv
from secure_events import Native, KEY
from secure_protocol_peer import fragments
from sd_multicast import unicast_peer


def run(directory, source):
    fields = [0x8001, 0x8002, 0x8003]
    destination = ('127.0.0.1', port(socket.SOCK_DGRAM))
    config = f'''schema_version=1
[[domains]]
name="secure"
address="127.0.0.1"
interface="{'lo0' if os.uname().sysname == 'Darwin' else 'lo'}"
[[remote_services]]
address="127.0.0.1"
domain="secure"
service_id=4660
instance_id=1
major=1
udp_port={source.getsockname()[1]}
groups=[1]
static_subscription={{groups=[1], local_endpoint="127.0.0.1:{destination[1]}"}}
''' + ''.join(f'''[[remote_services.events]]
id={event}
transport="udp"
groups=[1]
[[remote_services.fields]]
name="field{event}"
notifier={event}
''' for event in fields)

    def notification(event, value, session):
        for segment in fragments(value, 'udp', method=event, session=session):
            source.sendto(segment, destination)
            # This test needs the whole valid sample, not packet loss under load.
            if len(value) > 1400:
                time.sleep(.0004)

    def expect_value(app, event, value):
        deadline = time.monotonic()+5
        while time.monotonic() < deadline:
            msg = recv(app)['Event']
            assert 'Gap' not in msg, msg.keys()
            if 'Notification' in msg:
                n = msg['Notification']
                assert n['event'] == event and bytes(n['payload']) == value, n['event']
                return
        raise AssertionError(('missing Field value', event))

    def expect_state(app, handle, expected, forbidden):
        deadline = time.monotonic()+5
        while time.monotonic() < deadline:
            msg = recv(app)['Event']
            assert 'Notification' not in msg, 'unexpected initial before state'
            sub = msg.get('Subscription', {})
            if sub.get('handle') == handle:
                assert sub['state'] not in forbidden, sub
                if sub['state'] == expected:
                    return
        raise AssertionError(('missing subscription state', expected))

    with ExitStack() as stack:
        node = stack.enter_context(closing(Native(directory, config)))
        node.command({'Use': dict(service=KEY)})
        active = node.command({'Subscribe': dict(service=KEY, events=fields)})['Handle']['handle']
        expect_state(node.app, active, 'Active', ['Rejected'])

        def subscribe(name):
            app = stack.enter_context(connect(str(node.path), node.process))
            app.settimeout(5)
            session = request(app, None, 1, {'Attach': dict(name=name, config=config)})['Attached']['session']
            handle = request(app, session, 2, {'Subscribe': dict(service=KEY, events=[fields[-1]])})['Handle']['handle']
            return app, handle

        # Warm the last Field with a value that must not survive a failed replacement.
        notification(fields[-1], b'old', 1)
        expect_value(node.app, fields[-1], b'old')
        for i, event in enumerate(fields):
            value = bytes([i+1]) * (768*1024)
            notification(event, value, i+2)
            expect_value(node.app, event, value)
        late, handle = subscribe('late')
        expect_state(late, handle, 'Rejected', ['Active'])
        # The original consumer remains active while the late consumer waits.
        notification(fields[0], b'other', 5)
        expect_value(node.app, fields[0], b'other')
        # A small fresh value now fits. Both the original consumer and the
        # rejected one receive it; the next new subscriber gets this same value.
        notification(fields[-1], b'fresh', 6)
        expect_value(node.app, fields[-1], b'fresh')
        # IPC control and data are independent; check both, not their read order.
        got_active = got_value = False
        deadline = time.monotonic()+5
        while not (got_active and got_value):
            assert time.monotonic() < deadline, ('missing recovery', got_active, got_value)
            msg = recv(late)['Event']
            if 'Subscription' in msg:
                sub = msg['Subscription']
                assert sub['handle'] == handle and sub['state'] == 'Active', sub
                got_active = True
            if 'Notification' in msg:
                assert not got_value and bytes(msg['Notification']['payload']) == b'fresh'
                got_value = True
        newest, _ = subscribe('after-recovery')
        expect_value(newest, fields[-1], b'fresh')


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as tmp, unicast_peer() as peer:
        run(Path(tmp), peer)
    print('PASS static Field cache: live delivery, explicit late rejection, fresh recovery and replay')
