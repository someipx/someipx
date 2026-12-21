"""Sample exact Linux benchmark PIDs; CPU is cumulative user+system seconds."""
import argparse
import json
from pathlib import Path
import os
import time


def sample(pids):
    result = dict(unix_seconds=time.time(),monotonic=time.monotonic(), cpu_seconds=0, rss_bytes=0, processes=[])
    for pid in pids:
        try:
            text = Path(f'/proc/{pid}/stat').read_text()
            # comm can include spaces and parentheses; fields after final ')' start at 3.
            fields = text[text.rindex(')')+2:].split()
            cpu = (int(fields[11]) + int(fields[12])) / os.sysconf('SC_CLK_TCK')
            rss = int(fields[21]) * os.sysconf('SC_PAGE_SIZE')
            result['cpu_seconds'] += cpu
            result['rss_bytes'] += rss
            result['processes'].append(dict(pid=pid,cpu_seconds=cpu,rss_bytes=rss))
        except FileNotFoundError:
            result.setdefault('missing',[]).append(pid)
    return result


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('pids',nargs='+',type=int)
    p.add_argument('--interval',type=float,default=.1)
    p.add_argument('--stop',type=Path,required=True)
    a=p.parse_args()
    while not a.stop.exists():
        print(json.dumps(sample(a.pids)),flush=True)
        time.sleep(a.interval)
