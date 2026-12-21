"""已知字节来自接口定义；不调用生成器来计算期望值。"""
import codecs
import json
import os
from pathlib import Path
import subprocess
import sys
from struct import pack
from tempfile import TemporaryDirectory


def frame(body, width=4):
    return len(body).to_bytes(width, 'big') + body


def vectors():
    yield 'GearPosition', b'\x04', None

    yield 'DiagnosticMask', bytes([255]) * 8, bytes([255]) * 8
    yield 'DiagnosticMask', pack('>Q', 1), None

    # 数值位 0 是最低位，不随传输字节序变化。未用的位在发送时为零。
    flags = pack('<H', (0xa5 << 8) | (5 << 3) | 1)
    yield 'DriveFlags', flags, flags
    yield 'DriveFlags', b'\xff\xa5', b'\x39\xa5'

    # 对应 Rust/C 端到端方法实际收发的两个应用值。
    for speed, gear, dtcs, label in [(88.5, 3, [0x01020304, 0xaabbccdd], 'chassis-ok'),
                                     (100.5, 2, [0x01020304, 0xaabbccdd, 0xdeadbeef], 'ack-from-provider')]:
        prefix = pack('>fB', speed, gear) + b'1HGCM82633A004352' + frame(b''.join(pack('>I', d) for d in dtcs), 2)
        val = prefix + frame(codecs.BOM_UTF8 + label.encode() + b'\0')
        yield 'VehicleStatus', val, val
    for text in [b'no BOM\0', codecs.BOM_UTF8 + b'\xff\0', codecs.BOM_UTF8 + b'no terminator', codecs.BOM_UTF8 + b'a\0b']:
        yield 'VehicleStatus', prefix + frame(text), None

    required = bytes.fromhex('10015566')
    utf16 = codecs.BOM_UTF16_LE + 'A🚘'.encode('utf-16le') + b'\0\0'
    optional = bytes.fromhex('7002') + frame(utf16)
    for wt in range(8):
        width = (4, 1, 2, 4)[wt - 4] if wt >= 4 else 0
        unknown = pack('>H', wt << 12 | 99) + (frame(b'abc', width) if width else bytes(1 << wt))
        yield 'DiagnosticMeta', frame(unknown + required), frame(required)
    yield 'DiagnosticMeta', frame(required + optional), frame(required + optional)
    yield 'DiagnosticMeta', frame(required + bytes.fromhex('7002') + frame(utf16 + b'!')), frame(required + optional)
    yield 'DiagnosticMeta', frame(optional), None
    yield 'DiagnosticMeta', frame(required * 2), None
    for text in [utf16[:-1], b'\xfe\xff\x00\x00', bytes.fromhex('fffe00d80000'), utf16[:-2], utf16+b'\0\0']:
        yield 'DiagnosticMeta', frame(required + bytes.fromhex('6002') + frame(text, 2)), None

    fixed = codecs.BOM_UTF16_BE + 'A🚘'.encode('utf-16be') + b'\0\0'
    yield 'FixedText', fixed, fixed
    short = codecs.BOM_UTF16_BE + b'\x00A\x00\x00'
    yield 'FixedText', short, short.ljust(10, b'\0')
    yield 'FixedText', short + b'!', short.ljust(10, b'\0')
    yield 'FixedText', short[:-2], None
    yield 'FixedText', fixed + b'\0', None

    # 不带 Tag 的联合体长度不含 selector。带 Tag 时仅有一个长度，含 selector。
    sel = pack('>H', 2)
    data = frame(b'\x01\x02\xfe')
    union = len(data).to_bytes(4, 'big') + sel + data
    yield 'SensorPayload', union, union
    yield 'SensorPayload', union[:4] + b'\x00\xff' + data, None
    tagged = frame(bytes.fromhex('7003') + frame(sel + data) + bytes.fromhex('7004') + frame(required))
    yield 'TaggedReading', tagged, tagged
    for tag, width in [(4, 4), (5, 1), (6, 2)]:
        variant = frame(pack('>H', tag << 12 | 3) + frame(sel + data, width))
        yield 'TaggedReading', variant, frame(bytes.fromhex('7003') + frame(sel + data))

    pairs = frame(pack('<HHHH', 1, 0x2345, 0xabcd, 0), 1)
    # Outer 2-byte prefix, flags, byte-counted pairs; align next field to four bytes.
    padding = bytes(-(16 + 2 + len(flags) + len(pairs)) % 4)
    rows = frame(frame(b'\x01\x02') + frame(b'') + frame(b'\x03'))
    batch = frame(flags + pairs + padding + rows + union + frame(required), 2)
    yield 'SensorBatch', batch, batch
    for n in (0, 4):
        yield 'SensorBatch', frame(flags + frame(bytes(n * 4), 1) + bytes(3) + rows + union + frame(required), 2), None
    for cut in range(len(batch)):
        yield 'SensorBatch', frame(batch[2:cut], 2), None


def c_literal(blob):
    return '{' + (','.join(map(str, blob)) or '0') + '}'


def run(directory, schema, cases):
    source = ['#include <assert.h>', '#include <string.h>', f'#include "{schema}.h"', 'int main(void) {']
    for name, raw, expected in cases:
        snake = ''.join('_' + c.lower() if c.isupper() else c for c in name).lstrip('_')
        source.append(f'{{ {name} value; const uint8_t raw[] = {c_literal(raw)};')
        source.append(f'sx_codec_result rc = {snake}_decode(raw, {len(raw)}, &value);')
        if expected is None:
            source.append('assert(rc != SX_CODEC_OK);')
        else:
            source.append(f'assert(rc == SX_CODEC_OK); uint8_t encoded[{len(expected)}]; size_t len;')
            source.append(f'const uint8_t expected[] = {c_literal(expected)};')
            source.append(f'assert({snake}_encode(&value, encoded, sizeof(encoded), &len) == SX_CODEC_OK);')
            source.append('assert(len == sizeof(expected) && !memcmp(encoded, expected, len));')
            if name == 'DriveFlags' and raw == bytes.fromhex('29a5'):
                source.append('assert(value.enabled && value.mode == 5 && value.counter == 0xa5);')
        source.append(f'{snake}_free(&value); assert(live_allocations == 0); }}')
    source.append('return 0; }')
    with TemporaryDirectory() as temp:
        tmp = Path(temp)
        # Compile as one translation unit to count every owned C allocation, including
        # partial nested elements when a later field fails. No runtime hooks are shipped.
        wrappers = """#include <stdlib.h>
static size_t live_allocations;
static void *count_malloc(size_t n) { void *p = malloc(n); if (p) ++live_allocations; return p; }
static void *count_realloc(void *p, size_t n) { int fresh = !p; void *q = realloc(p, n); if (fresh && q) ++live_allocations; return q; }
static void count_free(void *p) { if (p) --live_allocations; free(p); }
#define malloc count_malloc
#define realloc count_realloc
#define free count_free
#include "SCHEMA.c"
""".replace("SCHEMA.c", schema+".c")
        (tmp / 'vectors.c').write_text(wrappers + '\n'.join(source) + '\n')
        subprocess.run([os.environ.get('CC', 'cc'), '-std=c99', '-pedantic', '-Wall', '-Wextra', '-Werror',
                        '-I', directory, tmp / 'vectors.c', '-o', tmp / 'vectors'], check=True)
        subprocess.run([tmp / 'vectors'], check=True)
    for name, raw, expected in cases:
        print(name, raw.hex() or '-', expected.hex() if expected is not None else '-')


if __name__ == '__main__':
    run(sys.argv[1], 'vehicle', list(vectors()))
    rows=json.loads(Path(__file__).with_name('codec_vectors.json').read_text())
    run(sys.argv[1], 'ets', [(r['type'], bytes.fromhex(r['input']),
                             None if r['expected'] is None else bytes.fromhex(r['expected'])) for r in rows])
