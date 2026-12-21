#!/usr/bin/env python3
"""Prevent unexplained SOME/IP type values in production code.
Golden byte vectors and deliberate malformed-input tests keep independent raw bytes.
"""
import re
from pathlib import Path

root = Path(__file__).resolve().parents[1]
patterns = [
    r'\bmessage_type\s*:\s*(?:0x[0-9a-fA-F]+|\d+)\b',
    r'\.message_type\s*(?:==|!=|&=?|\|=)\s*!?\s*(?:0x[0-9a-fA-F]+|\d+)\b',
    r'Entry::(?:service|eventgroup)\(\s*\d+\b',
]
errors = []
for path in (root / 'crates').rglob('*.rs'):
    if 'internal_tests' in path.parts:
        continue
    text = path.read_text()
    text = re.split(r'#\[cfg\(test\)\]\s*(?:pub\s+)?mod\s', text)[0]
    for number, line in enumerate(text.splitlines(), 1):
        line = line.split('//', 1)[0]
        if any(re.search(pattern, line) for pattern in patterns):
            errors.append(f'{path.relative_to(root)}:{number}: use the shared protocol vocabulary')
if errors:
    raise SystemExit('\n'.join(errors))
print('PASS: production SOME/IP message/Entry types use named protocol values')
