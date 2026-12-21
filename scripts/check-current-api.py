#!/usr/bin/env python3
"""Reject reintroduction of retired SDK entry points or historical protocol forks."""
import re
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
retired = {
    'register_deferred_request_handler', 'register_deferred_field', 'register_field_legacy',
    'find_service', 'stop_find_service', 'wait_for_service', 'send_request', 'send_event',
    'submit_event', 'submit_field_update', 'update_field', 'subscribe_event', 'subscribe_blocking',
    'register_event_handler', 'unregister_event_handler', 'cancel_request',
}
errors = []
for source in (ROOT/'crates/sdk-rs/src').rglob('*.rs'):
    text = source.read_text()
    for symbol in re.findall(r'pub(?:\([^)]*\))?\s+(?:async\s+)?fn\s+(\w+)', text):
        if symbol in retired: errors.append(f'{source.relative_to(ROOT)}: retired API {symbol}')
    if '#[doc(hidden)]' in text: errors.append(f'{source.relative_to(ROOT)}: hidden SDK entry')
for source in (ROOT/'crates').rglob('*.rs'):
    text = source.read_text()
    for symbol in ['AttachV2','WireFrame::Legacy','connect_v1','register_field_legacy']:
        if symbol in text: errors.append(f'{source.relative_to(ROOT)}: historical fork {symbol}')
for name in ['application.rs', 'application_unsupported.rs']:
    source = ROOT/'crates/sdk-c/src'/name
    if re.search(r'#\[repr\(C\)\]|pub const SX_|pub type \w+\s*=\s*unsafe extern \"C\" fn', source.read_text()):
        errors.append(f'{source.relative_to(ROOT)}: C data layouts and callback types belong in abi.rs')
for base in ['crates', 'examples', 'tests']:
    for source in (ROOT/base).rglob('*'):
        if source.suffix not in {'.rs','.c','.h','.py'}: continue
        text=source.read_text()
        if re.search(r'MethodResponse::(?:ok|err)\s*\(|\bsx_response_(?:ok|err)\s*\(',text):
            errors.append(f'{source.relative_to(ROOT)}: ambiguous response constructor was not migrated')
for manifest in (ROOT/'crates').glob('*/Cargo.toml'):
    if re.search(r'name\s*=\s*"[^"]*[-_]v\d+"', manifest.read_text()):
        errors.append(f'{manifest.relative_to(ROOT)}: version-branded crate/binary')
for source in [*(ROOT/'scripts').glob('*'), *(ROOT/'examples').glob('*')]:
    if not source.is_file() or source.name in {Path(__file__).name, '.DS_Store'}: continue
    if re.search(r'(someipx[-_][a-z_-]+[-_]v\d+|performance-before|--variant)', source.read_text()):
        errors.append(f'{source.relative_to(ROOT)}: version-specific caller/branch')
if 'SX_ABI_VERSION' in (ROOT/'crates/sdk-c/include/someipx.h').read_text():
    errors.append('C header advertises a historical ABI version branch')
for path in ['examples/v1','tests/v1','scripts/test-v1.sh','scripts/package-v1.sh','doc/ipc-v2.md']:
    if (ROOT/path).exists(): errors.append(f'retired path {path}')
if errors: raise SystemExit('\n'.join(errors))
print('PASS: one current SDK API, one IPC protocol implementation, no historical version branches')
