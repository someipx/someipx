"""SOME/IP and IPv4 SD byte encoding, independent of the SDK under test."""
from dataclasses import dataclass, field
import socket
import struct

SD_MESSAGE_ID = 0xffff8100


class DecodeError(ValueError):
    pass


def message(service, method, request=0, protocol=1, interface=1,
            message_type=0, return_code=0, payload=b''):
    return struct.pack('!HHIIBBBB', service, method, 8 + len(payload), request,
                       protocol, interface, message_type, return_code) + payload


def entry(kind, service, instance=0xffff, major=0xff, ttl=0xffffff,
          minor=0xffffffff, eventgroup=0, reserved=0, index1=0, count1=0,
          index2=0, count2=0):
    tail = struct.pack('!I', minor) if kind in (0, 1) else struct.pack('!HH', reserved, eventgroup)
    return (struct.pack('!BBBBHHB', kind, index1, index2, count1 << 4 | count2,
                        service, instance, major) + ttl.to_bytes(3, 'big') + tail)


def ipv4_option(address, port, protocol=17, kind=4):
    return struct.pack('!HBB4sBBH', 9, kind, 0, socket.inet_aton(address), 0, protocol, port)


def discovery(entries, options=(), session=1, flags=0xc0):
    entries = b''.join(entries)
    options = b''.join(options)
    payload = struct.pack('!B3xI', flags, len(entries)) + entries + struct.pack('!I', len(options)) + options
    return message(0xffff, 0x8100, session, message_type=2, payload=payload)


@dataclass
class Message:
    raw: bytes
    service: int
    method: int
    length: int
    request: int
    protocol: int
    interface: int
    message_type: int
    return_code: int
    payload: bytes
    entries: list = field(default_factory=list)
    options: list = field(default_factory=list)
    flags: int = 0
    reserved: int = 0
    entries_length: int = 0

    @property
    def is_sd(self):
        return ((self.service << 16) | self.method) == SD_MESSAGE_ID


def decode(raw):
    if len(raw) < 16:
        raise DecodeError('SOME/IP header shorter than 16 bytes')
    service, method, length, request, protocol, interface, typ, code = struct.unpack('!HHIIBBBB', raw[:16])
    if length < 8 or len(raw) != length + 8:
        raise DecodeError(f'SOME/IP Length {length} does not match {len(raw)} bytes')
    result = Message(raw, service, method, length, request, protocol, interface, typ, code, raw[16:])
    if not result.is_sd:
        return result
    data = result.payload
    if len(data) < 12:
        raise DecodeError('SD header truncated')
    result.flags = data[0]
    result.reserved = int.from_bytes(data[1:4], 'big')
    size = result.entries_length = int.from_bytes(data[4:8], 'big')
    end = 8 + size
    if size % 16 or end + 4 > len(data):
        raise DecodeError('SD Entries Length is not a complete array of 16-byte entries')
    for offset in range(8, end, 16):
        chunk = data[offset:offset + 16]
        kind, idx1, idx2, counts, sid, inst, major = struct.unpack('!BBBBHHB', chunk[:9])
        e = dict(type=kind, index1=idx1, index2=idx2, count1=counts >> 4,
                 count2=counts & 15, service=sid, instance=inst, major=major,
                 ttl=int.from_bytes(chunk[9:12], 'big'))
        if kind in (0, 1):
            e['minor'] = int.from_bytes(chunk[12:], 'big')
        elif kind in (6, 7):
            e.update(reserved=int.from_bytes(chunk[12:14], 'big'),
                     eventgroup=int.from_bytes(chunk[14:], 'big'))
        else:
            raise DecodeError(f'Unknown SD entry type {kind:#x}')
        result.entries.append(e)
    option_size = int.from_bytes(data[end:end + 4], 'big')
    if end + 4 + option_size != len(data):
        raise DecodeError('SD Options Length does not match payload')
    offset = end + 4
    while offset < len(data):
        if offset + 3 > len(data):
            raise DecodeError('SD option header truncated')
        size, kind = struct.unpack('!HB', data[offset:offset + 3])
        stop = offset + 3 + size
        if stop > len(data) or size < 1:
            raise DecodeError('SD option length outside Options Array')
        option = dict(type=kind, length=size)
        if kind in (4, 0x14):
            if size != 9:
                raise DecodeError('IPv4 option Length must be 9')
            option.update(reserved1=data[offset + 3],
                          address=socket.inet_ntoa(data[offset + 4:offset + 8]),
                          reserved2=data[offset + 8], protocol=data[offset + 9],
                          port=int.from_bytes(data[offset + 10:stop], 'big'))
        result.options.append(option)
        offset = stop
    for e in result.entries:
        for n in (1, 2):
            if e[f'count{n}'] and e[f'index{n}'] + e[f'count{n}'] > len(result.options):
                raise DecodeError('SD entry option run is outside Options Array')
    return result


def split_datagram(raw):
    """One UDP datagram can contain multiple complete SOME/IP messages."""
    messages = []
    while raw:
        if len(raw) < 16:
            raise DecodeError('Trailing incomplete SOME/IP message')
        length = int.from_bytes(raw[4:8], 'big')
        if length < 8 or length + 8 > len(raw):
            raise DecodeError('Invalid SOME/IP Length in datagram')
        messages.append(raw[:length + 8])
        raw = raw[length + 8:]
    if not messages:
        raise DecodeError('Empty SOME/IP datagram')
    return messages
