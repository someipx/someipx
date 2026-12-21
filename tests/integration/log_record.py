"""Read the single-line device log format used by someipxd and the SDK."""
from datetime import datetime
import re

LINE = re.compile(
    r'(?P<time>\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{3}[+-]\d\d:\d\d) '
    r'(?P<level>TRACE|DEBUG|INFO|WARN|ERROR) pid=(?P<pid>\d+) tid=(?P<tid>\d+|-) '
    r'(?P<target>\S+) elapsed_ms=(?P<elapsed_ms>\d+)'
    r'(?: thread=(?P<thread>\S+))?(?: truncated=(?P<truncated>true))? - (?P<text>.*)'
)


def parse_record(line):
    if isinstance(line, bytes):
        line = line.decode('utf-8')
    match = LINE.fullmatch(line.rstrip('\r\n'))
    if match is None:
        raise ValueError(f'invalid device log header: {line[:90]!r}')
    record = {k: v for k, v in match.groupdict().items() if v is not None}
    record['time'] = datetime.fromisoformat(record['time'])
    for key in ('pid', 'elapsed_ms'):
        record[key] = int(record[key])
    record['tid'] = None if record['tid'] == '-' else int(record['tid'])
    return record
