"""同一 daemon 上占满全部双通道会话后，用真正的 ctl 检查接入和退出。"""
from contextlib import ExitStack
import json
from pathlib import Path
import signal
import subprocess
import tempfile
import time

from ipc import PEERS, recv, send
from lifecycle_health import connect
from network_smoke import ROOT, request


def main():
    with tempfile.TemporaryDirectory(prefix='sx-full-') as directory:
        path = str(Path(directory) / 'ipc')
        proc = subprocess.Popen([ROOT / 'target/debug/someipxd', '--socket', path])
        ctl = [ROOT / 'target/debug/someipxctl', '--socket', path]

        def snapshot():
            return json.loads(subprocess.check_output(ctl + ['status'], timeout=6))['Ok']['Snapshot']['value']

        try:
            with ExitStack() as clients:
                for i in range(128):
                    app = clients.enter_context(connect(path, proc))
                    request(app, None, 1, {'Attach': {'name': f'app-{i}', 'config': ''}})
                    clients.enter_context(PEERS[app]['data'])
                with connect(path, proc) as extra:
                    send(extra, dict(id=1, session=None, command={'Attach': {'name': 'diagnostics', 'config': ''}}))
                    assert recv(extra)['Result']['result']['Err']['code'] == 'ResourceExhausted'
                with subprocess.Popen(ctl + ['trace', '0x1234', '1', '1'], stdout=subprocess.PIPE) as trace:
                    value = snapshot()
                    assert value['applications'] == 128 and value['resources'] == 0, value
                    stdout, _ = trace.communicate(timeout=6)
                    assert trace.returncode == 0 and json.loads(stdout)['Ok']['Snapshot']['value'] is not None
            deadline = time.monotonic() + 6
            while True:
                value = snapshot()
                if value['applications'] == value['resources'] == value['pending_calls'] == 0:
                    break
                assert time.monotonic() < deadline, value
                time.sleep(.02)
        finally:
            proc.send_signal(signal.SIGINT)
            proc.wait(timeout=10)
        assert proc.returncode == 0
    print('PASS: 128 business sessions, 256 streams; extra Attach rejected, status and trace succeeded, zero live sessions/resources/calls')


if __name__ == '__main__':
    main()
