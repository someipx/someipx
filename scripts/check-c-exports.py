#!/usr/bin/env python3
"""Check that the built C library exports exactly the public header's API."""
import platform
import re
import subprocess
from pathlib import Path

root = Path(__file__).resolve().parents[1]
import sys
subprocess.run([sys.executable, str(root / "scripts/generate-c-stubs.py"), "--check"], check=True)
header = (root / 'crates/sdk-c/include/someipx.h').read_text()
expected = set(re.findall(r'\bint32_t\s+(sx_\w+)\s*\(', header))
if platform.system() == 'Darwin':
    command = ['nm', '-gU', str(root / 'target/debug/libsomeipx_sdk_c.dylib')]
else:
    command = ['nm', '-D', '--defined-only', str(root / 'target/debug/libsomeipx_sdk_c.so')]
output = subprocess.run(command, check=True, capture_output=True, text=True).stdout
actual = set(re.findall(r'\b_?(sx_\w+)\s*$', output, re.M))
if actual != expected:
    raise SystemExit(f'C ABI mismatch: missing={sorted(expected-actual)}, unexpected={sorted(actual-expected)}')
print(f'PASS: all {len(expected)} C exports match the public header; no obsolete exports')
