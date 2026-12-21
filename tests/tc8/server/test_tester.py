"""Independent raw-byte fixtures test automation; no someipx imports/processes."""
import copy
import io
import json
from pathlib import Path
import select
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stdout, redirect_stderr

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import tester
from engine import Controller, Failure, Observation, Runner
from parameters import Parameters, ROOT, payload, read_json
from scenarios import compile_case, conditions
from transport import Network, Packet
from wire import DecodeError, decode, discovery, entry, ipv4_option, message, split_datagram


def fixture_config():
    config = read_json(ROOT / 'parameters.json')
    # The transcript peer exercises every source path, including the old
    # Return Code rule and optional multicast replies. someipx uses R24-11.
    config['assessment'] = dict(protocol_baseline='R4.1.3', find_response_mode='half_cycle_multicast', find_without_unicast_flag='multicast_reply', someip_receive_return_code='low_6_bits')
    values = {
        'DIface-0': 'fixture-interface', 'CLIENT-1': 'client-1',
        'CLIENT1-IP-ADDR': '192.0.2.2', 'SERVER1-IP-ADDR': '192.0.2.1',
        'SOME_IP_MULTICAST_IP_ADDR': '239.1.1.1', 'CLIENT1-UDP-PORT': 30500,
        'CLIENT1-CURR-REQUEST-ID': 0x11110001,
        'SERVICE-ID-1': 0x1234, 'SERVICE-ID-2': 0x2345,
        'SERVICE-ID-1-INSTANCE-ID': 1, 'SERVICE-ID-2-INSTANCE-ID': 1,
        'SERVICE-ID-1-MAJ-VER': 1, 'SERVICE-ID-2-MAJ-VER': 1,
        'SERVICE-ID-1-INTF-VER-MAJ': 1, 'SERVICE-ID-2-INTF-VER-MAJ': 1,
        'SERVICE-ID-1-MINOR-VER': 0, 'SERVICE-ID-1-TTL': 3,
        'SERVICE-ID-1-UDP-PORT': 30500, 'SERVICE-ID-2-TRANSPORT-PORT': 30501,
        'SERVICE-ID-1-REP-BASE-INTV': .01, 'SERVICE-ID-1-CYCLE-INTV': .03,
        'SERVICE-ID-1-TOTAL-REP-INTV': .04, 'SERVICE-ID-1-INITIAL-WAIT-TIME': .001,
        'EVENT-GROUP-ID-1-SI-1': 10, 'EVENT-GROUP-ID-1-SI-2': 11,
        'EVENT-GROUP-ID-1-SI-1-MulticastAddr': '239.1.1.2',
        'EVENT-ID-1-EG-ID-1': 0x8001, 'EVENT-ID-1-EG-ID-2': 0x8002,
        'METHOD-ID-1-SI-1': 1, 'METHOD-ID-1-SI-2': 2,
        'METHOD-ID-GET-SI-1': 3, 'METHOD-ID-2-SI-1': 4, 'METHOD-ID-FIRE-FORGET-SI-1': 5,
        'METHOD-ID-GET-SI-1-RESP-PAYLOAD-SERIALIZED': 'aabb',
        'METHOD-ID-2-SI-1-RESP-SERIALIZED': 'ccdd',
        'METHOD-ID-1-SI-1-REQUEST-SERIALIZED': '0102',
        'METHOD-ID-1-SI-2-REQUEST-SERIALIZED': '0304',
        'METHOD-ID-2-SI-1-REQUEST-SERIALIZED': 'ccdd',
        'METHOD-ID-FIRE-FORGET-SI-1-REQUEST-SERIALIZED': '0506',
        'DUT Supports Multiple Service Instances Setting': True,
        'DUT Supports Error Messages Setting': True,
        'ListenTime': .1, 'ToleranceTime': .01, 'MillisecToleranceTime': 1,
    }
    for key, value in values.items():
        config['parameters'][key]['value'] = value
    config['control']['command'] = [sys.executable, '-c', 'import sys,json; json.load(sys.stdin)']
    return config


# These fixture constructors deliberately do NOT call production wire encoders.
# Their hexadecimal layout is the SD format in the supplied PDF (§5.1.5).
def raw_message(sid, method, request=1, typ=2, code=0, data=b'', proto=1, interface=1):
    return struct.pack('!HHIIBBBB', sid, method, len(data) + 8, request, proto, interface, typ, code) + data


def raw_entry(kind, sid, inst=1, ttl=3, tail=0, index=0, count=1, major=1):
    return bytes([kind, index, 0, count << 4]) + struct.pack('!HHB', sid, inst, major) + ttl.to_bytes(3, 'big') + tail.to_bytes(4, 'big')


def raw_option(port=30500, proto=17, kind=4, address='192.0.2.1'):
    return bytes.fromhex('0009') + bytes([kind, 0]) + socket.inet_aton(address) + bytes([0, proto]) + struct.pack('!H', port)


def raw_sd(entries, options, flags=0xc0):
    entries, options = b''.join(entries), b''.join(options)
    return raw_message(0xffff, 0x8100, data=bytes([flags, 0, 0, 0]) + struct.pack('!I', len(entries)) + entries + struct.pack('!I', len(options)) + options)


class FixtureNetwork:
    """A timestamped byte source with independently written scenario responses.

    It models a laboratory transcript, not an implementation of someipx. It has
    no access to runner assertions, expected values or verdicts.
    """
    def __init__(self, case_id, mutate=None):
        self.case = case_id.removeprefix('SOMEIPSRV_')
        self.clock = 10.
        self.history = []
        self.pending = []
        self.trace = []
        self.sent = []
        self.destinations = []
        self.connections = {}
        self.mutate = mutate
        self.starts = []

    def now(self): return self.clock
    def sleep(self, duration):
        self.clock += duration
        self.deliver()
    def close(self): pass
    def listen_udp(self, port, groups=()): pass
    def connect(self, address, port):
        self.connections.setdefault(port, 40000 + len(self.connections))
        return self.connections[port]

    def deliver(self):
        self.pending.sort(key=lambda p: p.timestamp)
        while self.pending and self.pending[0].timestamp <= self.clock:
            packet = self.pending.pop(0)
            packet.sequence = len(self.history) + 1
            self.history.append(packet)
            self.trace.append(dict(direction='rx', **packet.record()))

    def mark(self):
        self.deliver()
        return len(self.history)

    def next_packet(self, after, deadline):
        self.deliver()
        if len(self.history) <= after and self.pending and self.pending[0].timestamp <= deadline:
            self.clock = self.pending[0].timestamp
            self.deliver()
        if len(self.history) > after:
            return self.history[after]
        self.clock = max(self.clock, deadline)
        return None

    def queue(self, raw, delay=.001, transport='udp', port=30490, destination='192.0.2.2', connection=''):
        packet = Packet(raw, self.clock + delay, '192.0.2.1', port,
                        destination, 30490 if port == 30490 else 30500,
                        transport, connection)
        if self.mutate:
            packet = self.mutate(packet)
        self.pending.append(packet)

    def offers(self, requested=None, instances=1):
        sid = 0x2345 if self.case in ('OPTIONS_15', 'RPC_01', 'RPC_02') else 0x1234
        protocol = 6 if self.case in ('OPTIONS_15', 'RPC_01', 'RPC_02', 'RPC_17') else 17
        if self.case == 'RPC_13':
            return raw_sd([raw_entry(1, 0x1234), raw_entry(1, 0x2345)], [raw_option()])
        if requested and requested != 0xffff:
            return raw_sd([raw_entry(1, sid, requested)], [raw_option(proto=protocol)])
        return raw_sd([raw_entry(1, sid, i + 1, index=i) for i in range(instances)],
                      [raw_option(30500 + 2 * i, protocol) for i in range(instances)])

    def execute(self, request):
        if request['command'] == 'start':
            self.starts.append(request['service_id'])
            if self.case == 'RPC_13':
                self.queue(raw_sd([raw_entry(1, request['service_id'])], [raw_option()]))
            if self.case.startswith('FORMAT_') and int(self.case[7:]) <= 11:
                self.queue(self.offers())
            if self.case.startswith('SD_BEHAVIOR_'):
                self.queue(self.offers())
                if self.case == 'SD_BEHAVIOR_01':
                    self.queue(self.offers(), .002)
                    self.queue(self.offers(), .022)
                elif self.case in ('SD_BEHAVIOR_02', 'SD_BEHAVIOR_03'):
                    self.queue(self.offers(), .046)
                    self.queue(self.offers(), .076)
                    self.queue(self.offers(), .106)
        return 'fixture control completed'

    def send(self, raw, address, port, transport='udp', sd=False):
        self.sent.append(raw)
        self.destinations.append((address, port, sd))
        self.trace.append(dict(direction='tx', raw=raw.hex()))
        sid, method, _length, request, proto, interface, typ, code = struct.unpack('!HHIIBBBB', raw[:16])
        if sd:
            kind = raw[24]
            service, inst = struct.unpack('!HH', raw[28:32])
            if kind == 0:
                multiple = self.case in ('SD_MESSAGE_01', 'SD_MESSAGE_02', 'RPC_14', 'RPC_17')
                self.queue(self.offers(inst, 2 if multiple else 1), destination='239.1.1.1' if self.case in ('SD_BEHAVIOR_03', 'SD_BEHAVIOR_04') else '192.0.2.2')
                if self.case == 'SD_MESSAGE_07':
                    for delay in (1., 2., 3., 4.):
                        self.queue(self.offers(inst), delay)
            else:
                eventgroup = int.from_bytes(raw[38:40], 'big')
                major = raw[32]
                ttl = 0 if self.case in tuple(f'SD_MESSAGE_{i:02}' for i in range(14, 20)) else int.from_bytes(raw[33:36], 'big')
                ack = raw_sd([raw_entry(7, service, inst, ttl, eventgroup, major=major)],
                             [raw_option(kind=20, address='239.1.1.2')])
                self.queue(ack)
                if self.case in ('SD_MESSAGE_09', 'SD_MESSAGE_11', 'BASIC_03', 'RPC_02'):
                    event = 0x8002 if service == 0x2345 else 0x8001
                    tcp = self.case == 'RPC_02'
                    connection = 'tcp:30500' if tcp else ''
                    self.queue(raw_message(service, event), .0011,
                               'tcp' if tcp else 'udp', 30500, connection=connection)
            return
        if self.case in ('RPC_04', 'RPC_05', 'RPC_08', 'RPC_10'):
            return
        error = 7 if proto != 1 else 8 if interface != 1 else 2 if sid == 255 else 3 if method == 15 else 0
        response_payload = bytes.fromhex('aabb') if method == 3 else bytes.fromhex('ccdd') if method == 4 else b''
        connection = f'tcp:{port}' if transport == 'tcp' else ''
        self.queue(raw_message(sid, method, request, 129 if error else 128, error, response_payload, interface=interface),
                   transport=transport, port=port, connection=connection)


class CorpusTests(unittest.TestCase):
    def setUp(self):
        self.suite = tester.load_cases()
        self.config = fixture_config()
        self.params = Parameters(self.config)

    def test_exact_case_and_step_order_including_source_gaps(self):
        groups = [('FORMAT', [*range(1, 22), *range(23, 29)]), ('OPTIONS', range(1, 16)),
                  ('SD_MESSAGE', [*range(1, 10), 11, *range(13, 20)]), ('SD_BEHAVIOR', range(1, 5)),
                  ('BASIC', range(1, 4)), ('ONWIRE', [*range(1, 8), 10, 11, 12]),
                  ('RPC', [*range(1, 12), 13, 14, 17, 18, 19, 20])]
        ids = [f'SOMEIPSRV_{group}_{i:02}' for group, numbers in groups for i in numbers]
        self.assertEqual([c['id'] for c in self.suite['cases']], ids)
        for case in self.suite['cases']:
            compiled = compile_case(case)
            self.assertEqual([a['number'] for a in compiled['actions']], [s['number'] for s in case['steps']])
            self.assertEqual([a['actor'] for a in compiled['actions']], [s['actor'] for s in case['steps']])
        self.assertEqual(sum(len(c['steps']) for c in self.suite['cases']), 780)
        self.assertEqual({p for c in self.suite['cases'] for p in c['pages']}, set(range(431, 564)))

    def test_all_93_automatic_cases_against_independent_byte_transcripts(self):
        for source in self.suite['cases']:
            with self.subTest(case=source['id']):
                channel = FixtureNetwork(source['id'])
                result = Runner(self.params, channel, channel).run(compile_case(source))
                self.assertEqual(result['status'], 'PASS', json.dumps(result['steps'], indent=2))
                self.assertEqual(len(result['steps']), len(source['steps']))
                self.assertTrue(all(s['status'] == 'PASS' for s in result['steps']))
                self.assertTrue(any(s['op'] == 'receive' for s in result['steps']))

    def test_every_case_rejects_a_wrong_dut_message_type(self):
        def mutation(packet):
            data = bytearray(packet.raw)
            data[14] ^= 0x80
            packet.raw = bytes(data)
            return packet
        for source in self.suite['cases']:
            with self.subTest(case=source['id']):
                channel = FixtureNetwork(source['id'], mutation)
                result = Runner(self.params, channel, channel).run(compile_case(source))
                self.assertEqual(result['status'], 'FAIL')
                self.assertEqual(result['steps'][-1]['status'], 'PASS')  # Stop still executes.

    def test_executable_plan_and_missing_parameters(self):
        plan = tester.plan_cases(self.suite, self.suite['cases'], self.params)
        self.assertEqual(len(plan['cases']), 93)
        self.assertTrue(all(not c['unconfigured_parameters'] for c in plan['cases']))
        self.assertTrue(all(c['status'] == 'NOT_RUN' for c in plan['cases']))
        self.assertTrue(all(a['op'] != 'manual' for c in plan['cases'] for a in c['actions']))
        with self.assertRaises(ValueError):
            conditions('Verify: - Unimplemented field is set to 1')
        changed = copy.deepcopy(self.suite['cases'][0])
        changed['steps'][1]['text'] = 'Do an undefined operation'
        with self.assertRaises(ValueError):
            compile_case(changed)

    def test_filter_does_not_reorder_and_unknown_id_rejected(self):
        cases = self.suite['cases']
        self.assertEqual(tester.select_cases(cases, [cases[-1]['id'], cases[0]['id']]), [cases[0], cases[-1]])
        with self.assertRaises(ValueError): tester.select_cases(cases, ['SOMEIPSRV_FORMAT_22'])

    def test_source_text_is_preserved_and_corrections_are_explicit(self):
        cases = {c['id']: compile_case(c) for c in self.suite['cases']}
        negative = cases['SOMEIPSRV_SD_MESSAGE_07']['actions'][8]
        self.assertFalse(negative['absent'])
        self.assertTrue(negative['source_text'].startswith('Does not send'))
        self.assertEqual(cases['SOMEIPSRV_SD_MESSAGE_07']['corrections'][0]['steps'], [6, 9])
        self.assertEqual(negative['message_type'], 128)
        timing = cases['SOMEIPSRV_SD_BEHAVIOR_01']['actions'][5]
        self.assertEqual(timing['scale'], 1)
        self.assertIn('micro second', timing['source_text'])
        self.assertEqual(timing['bound']['expr'], 'SERVICE-ID-1-REP-BASE-INTV*2-ParamToleranceTimeMillisec/1000')
        self.assertEqual(cases['SOMEIPSRV_RPC_14']['actions'][13]['fields'][1]['value'], {'expr': 'SERVICE-ID-2-INTF-VER-MAJ'})

    def test_applicability_matrix_and_invalid_declarations(self):
        from scenarios import applicability
        cases = {c['id']: compile_case(c) for c in self.suite['cases']}
        for baseline in ('R4.1.3', 'R24-11'):
            for mode in ('unicast', 'half_cycle_multicast'):
                config = fixture_config()
                config['assessment'] = dict(protocol_baseline=baseline, find_response_mode=mode, find_without_unicast_flag='multicast_reply' if baseline == 'R4.1.3' else 'ignore', someip_receive_return_code='low_6_bits' if baseline == 'R4.1.3' else 'full_byte')
                for suffix, applies in (('RPC_07', baseline == 'R4.1.3'),
                                         ('SD_BEHAVIOR_03', mode == 'half_cycle_multicast'),
                                         ('SD_BEHAVIOR_04', baseline == 'R4.1.3' and mode == 'half_cycle_multicast')):
                    case = cases['SOMEIPSRV_' + suffix]
                    scope = applicability(case, config)
                    self.assertEqual(scope['status'], 'APPLICABLE' if applies else 'NOT_APPLICABLE')
                    if not applies:
                        channel = FixtureNetwork(case['id'])
                        result = Runner(Parameters(config), channel, channel).run(case)
                        self.assertEqual(result['status'], 'NOT_APPLICABLE')
                        self.assertTrue(result['reason'])
                        self.assertEqual(channel.starts, [])
                        self.assertEqual(channel.sent, [])
        for key, invalid in (('protocol_baseline', 'unknown'), ('find_response_mode', 'anything')):
            config = fixture_config()
            config['assessment'][key] = invalid
            with self.assertRaises(ValueError): Parameters(config)

    def test_inapplicable_cases_need_no_dut_and_are_never_counted_as_pass(self):
        config = read_json(ROOT / 'parameters.json')  # Unconfigured DUT, strict receive policy.
        config['assessment'].update(find_response_mode='unicast', find_without_unicast_flag='ignore', someip_receive_return_code='full_byte')
        cases = [c for c in self.suite['cases'] if c['id'] in
                 ('SOMEIPSRV_RPC_07', 'SOMEIPSRV_SD_BEHAVIOR_03', 'SOMEIPSRV_SD_BEHAVIOR_04')]
        def forbidden(*args): self.fail('Inapplicable case touched the DUT')
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'report.json'
            code = tester.run_suite(self.suite, cases, Parameters(config), path, forbidden, forbidden)
            result = read_json(path)
        self.assertEqual(code, 1)  # No applicable test ran.
        self.assertEqual(result['summary'], dict(counts={'NOT_APPLICABLE': 3}, total=3,
                                                 applicable=0, passed=0, not_applicable=3))
        plan = tester.plan_cases(self.suite, cases, Parameters(config))
        self.assertTrue(all(c['status'] == 'NOT_APPLICABLE' for c in plan['cases']))

    def test_mixed_report_preserves_scope_corrections_and_source_text(self):
        config = fixture_config()
        config['assessment'] = dict(protocol_baseline='R24-11', find_response_mode='unicast', find_without_unicast_flag='ignore', someip_receive_return_code='full_byte')
        cases = [c for c in self.suite['cases'] if c['id'] in
                 ('SOMEIPSRV_SD_MESSAGE_07', 'SOMEIPSRV_RPC_07',
                  'SOMEIPSRV_SD_BEHAVIOR_03', 'SOMEIPSRV_SD_BEHAVIOR_04')]
        channels = []
        def factory(*args):
            channel = FixtureNetwork('SOMEIPSRV_SD_MESSAGE_07')
            channels.append(channel)
            return channel
        class Control:
            def __init__(self, config): pass
            def execute(self, request): return channels[-1].execute(request)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'report.json'
            code = tester.run_suite(self.suite, cases, Parameters(config), path, factory, Control)
            result = read_json(path)
        self.assertEqual(code, 0)
        self.assertEqual(len(channels), 1)
        self.assertEqual(result['summary']['counts'], {'PASS': 1, 'NOT_APPLICABLE': 3})
        first = result['cases'][0]
        self.assertTrue(first['corrections'])
        self.assertIn('To Timeout', first['steps'][5]['source_text'])
        self.assertEqual(first['steps'][5]['op'], 'monitor_offer_renewal')
        self.assertFalse(first['applicability']['reason'])

    def test_report_lifecycle_and_capability_blocks(self):
        channels = []
        def factory(*args):
            source = self.suite['cases'][len(channels)]
            channel = FixtureNetwork(source['id'])
            channels.append(channel)
            return channel
        class Control:
            def __init__(self, config): pass
            def execute(self, request): return channels[-1].execute(request)
        with tempfile.TemporaryDirectory() as folder:
            output = Path(folder) / 'report.json'
            status = tester.run_suite(self.suite, self.suite['cases'][:3], self.params, output, factory, Control)
            report = read_json(output)
        self.assertEqual(status, 0)
        self.assertEqual([c['id'] for c in report['cases']], [c['id'] for c in self.suite['cases'][:3]])
        self.config['parameters']['DUT Supports Multiple Service Instances Setting']['value'] = False
        case = next(c for c in self.suite['cases'] if c['id'] == 'SOMEIPSRV_RPC_17')
        self.assertIsNotNone(tester.capability_block(compile_case(case), Parameters(self.config)))


class WireTests(unittest.TestCase):
    def test_known_independent_byte_vectors_and_roundtrip(self):
        golden = bytes.fromhex('ffff8100000000300000000101010200c000000000000010'
                               '010000101234000101000003000000000000000c'
                               '00090400c000020100117724')
        self.assertEqual(raw_sd([raw_entry(1, 0x1234)], [raw_option()]), golden)
        self.assertEqual(discovery([entry(1, 0x1234, instance=1, major=1, ttl=3, minor=0, count1=1)],
                                   [ipv4_option('192.0.2.1', 30500)]), golden)
        decoded = decode(golden)
        self.assertEqual(decoded.entries[0]['service'], 0x1234)
        self.assertEqual(decoded.entries[0]['ttl'], 3)
        self.assertEqual(decoded.options[0]['address'], '192.0.2.1')
        self.assertEqual(decoded.options[0]['port'], 30500)
        self.assertEqual(message(0x1234, 1, 0x11110001, payload=b'\x01\x02'),
                         bytes.fromhex('123400010000000a11110001010100000102'))

    def test_reserved_fields_and_option_runs_are_observed_not_replaced(self):
        raw = bytearray(raw_sd([raw_entry(7, 0x1234, ttl=0, tail=0xabcd000a)],
                               [raw_option(kind=20, address='239.1.1.2')]))
        raw[17:20] = bytes.fromhex('010203')
        raw[47] = 5  # First reserved byte of the option.
        observed = decode(bytes(raw))
        self.assertEqual(observed.reserved, 0x010203)
        self.assertEqual(observed.entries[0]['reserved'], 0xabcd)
        self.assertEqual(observed.options[0]['reserved1'], 5)
        raw[25] = 2
        with self.assertRaises(DecodeError): decode(bytes(raw))

    def test_malformed_lengths_truncation_and_multi_message_udp(self):
        raw = raw_sd([raw_entry(1, 0x1234)], [raw_option()])
        for size in range(len(raw)):
            with self.subTest(size=size), self.assertRaises(DecodeError): decode(raw[:size])
        for offset in (4, 20, 40, 44):
            damaged = bytearray(raw)
            damaged[offset] ^= 0x80
            with self.assertRaises(DecodeError): decode(bytes(damaged))
        self.assertEqual(split_datagram(raw + raw), [raw, raw])
        with self.assertRaises(DecodeError): split_datagram(raw + b'\x00')
        with self.assertRaises(DecodeError): split_datagram(b'')

    def test_expression_arithmetic_aliases_and_no_arbitrary_execution(self):
        params = Parameters(fixture_config())
        self.assertEqual(params.expression('SERVICE-ID-1-REP-BASE-INTV*3+ParamToleranceTime')[0], .04)
        self.assertEqual(params.expression('(SERVICE-ID-1-CYCLE-INTV)/2')[0], .015)
        self.assertEqual(params.expression('extractedInstID1+1', {'extractedInstID1': 10})[0], 11)
        self.assertEqual(params.value('UNKNOWN-METHOD-ID-SI-1'), 15)
        self.assertEqual(payload('hex:aa bb'), b'\xaa\xbb')
        for text in ['__import__("os")', 'ListenTime**2', 'ListenTime//2']:
            with self.assertRaises(ValueError): params.expression(text)
        config = fixture_config()
        config['aliases'].update(a='b', b='a')
        with self.assertRaises(ValueError): Parameters(config)


class VerdictTests(unittest.TestCase):
    def source(self, suffix):
        return next(c for c in tester.load_cases()['cases'] if c['id'] == 'SOMEIPSRV_' + suffix)

    def run_case(self, suffix, mutation=None, config=None):
        network = FixtureNetwork('SOMEIPSRV_' + suffix, mutation)
        result = Runner(Parameters(config or fixture_config()), network, network).run(compile_case(self.source(suffix)))
        return result, network

    def test_subscribe_is_unicast_while_find_uses_configured_multicast(self):
        result, network = self.run_case('FORMAT_19')
        self.assertEqual(result['status'], 'PASS')
        self.assertEqual(network.destinations, [('239.1.1.1', 30490, True),
                                                ('192.0.2.1', 30490, True)])

    def test_old_return_code_rule_still_requires_a_successful_response(self):
        source = compile_case(self.source('RPC_07'))
        for variant in ('success', 'silence', 'error'):
            with self.subTest(variant=variant):
                channel = FixtureNetwork(source['id'])
                original = channel.send
                def send(*args, **kwargs):
                    original(*args, **kwargs)
                    if not kwargs.get('sd'):
                        if variant == 'silence':
                            channel.pending = []
                        elif variant == 'error':
                            channel.pending[-1].raw = raw_message(0x1234, 1, 0x11110001, 128, 1)
                channel.send = send
                result = Runner(Parameters(fixture_config()), channel, channel).run(source)
                self.assertEqual(channel.sent[1][15], 0xc0)
                self.assertEqual(result['status'], 'PASS' if variant == 'success' else 'FAIL')
                self.assertEqual(result['services_requiring_cleanup'], [])

    def test_ttl_renewal_requires_continuous_validity_and_successful_response(self):
        source = compile_case(self.source('SD_MESSAGE_07'))
        for variant in ('valid', 'missing', 'late', 'stop', 'ttl', 'instance', 'source', 'silence', 'error'):
            with self.subTest(variant=variant):
                network = FixtureNetwork(source['id'])
                original = network.send
                def send(*args, **kwargs):
                    original(*args, **kwargs)
                    if kwargs.get('sd'):
                        if variant in ('missing', 'late'):
                            network.pending = network.pending[:1]
                            if variant == 'late': network.queue(network.offers(), 3.002)
                        elif variant in ('stop', 'ttl', 'instance', 'source'):
                            for packet in network.pending[1:]:
                                if variant == 'source':
                                    packet.source_ip = '192.0.2.9'
                                else:
                                    packet.raw = raw_sd([raw_entry(1, 0x1234,
                                        inst=2 if variant == 'instance' else 1,
                                        ttl=0 if variant == 'stop' else 4 if variant == 'ttl' else 3)], [raw_option()])
                    elif variant == 'silence':
                        network.pending = []
                    elif variant == 'error':
                        network.pending[-1].raw = raw_message(0x1234, 1, 0x11110001, 128, 1)
                network.send = send
                result = Runner(Parameters(fixture_config()), network, network).run(source)
                self.assertEqual(result['status'], 'PASS' if variant == 'valid' else 'FAIL', result['steps'])
                if variant == 'valid':
                    wait = result['steps'][5]
                    self.assertGreater(wait['monitored_until'], result['steps'][3]['received'][0]['timestamp'] + 3)
                    self.assertGreater(wait['valid_until'], wait['monitored_until'])
                    self.assertTrue(wait['renewals'])
                elif variant not in ('silence', 'error'):
                    self.assertEqual(len(network.sent), 1)  # Find only; no call with an expired Offer.
                self.assertEqual(result['services_requiring_cleanup'], [])

    def test_notifications_use_actual_subscribe_port_not_offer_port(self):
        for suffix in ('SD_MESSAGE_11', 'BASIC_03'):
            for destination in (49500, 30501, 49501):
                with self.subTest(case=suffix, destination=destination):
                    config = fixture_config()
                    config['parameters']['CLIENT1-UDP-PORT']['value'] = 49500
                    def mutation(packet):
                        msg = decode(packet.raw)
                        if msg.is_sd and msg.entries[0]['type'] == 1:
                            packet.raw = packet.raw[:-2] + struct.pack('!H', 30501)
                        elif not msg.is_sd:
                            packet.source_port = 30501
                            packet.destination_port = destination
                        return packet
                    result, channel = self.run_case(suffix, mutation, config)
                    self.assertEqual(result['status'], 'PASS' if destination == 49500 else 'FAIL')
                    subscribe = decode(channel.sent[1])
                    self.assertEqual(subscribe.options[0]['port'], 49500)
                    self.assertEqual(result['captures']['extractedSubscriptionPort'], 49500)
                    self.assertEqual(result['captures']['extractedport'], 30501)
                    if destination == 49500 and suffix == 'BASIC_03':
                        self.assertEqual(result['steps'][12]['status'], 'PASS')

    def test_repetition_interval_uses_seconds_and_strict_bounds(self):
        source = compile_case(self.source('SD_BEHAVIOR_01'))
        config = fixture_config()
        config['parameters']['SERVICE-ID-1-REP-BASE-INTV']['value'] = .2
        config['parameters']['MillisecToleranceTime']['value'] = 100
        for interval in (.0001, .29, .4, .51):
            with self.subTest(interval=interval):
                network = FixtureNetwork(source['id'])
                original = network.execute
                def control(request):
                    result = original(request)
                    if request['command'] == 'start':
                        network.pending[2].timestamp = network.pending[1].timestamp + interval
                    return result
                network.execute = control
                result = Runner(Parameters(config), network, network).run(source)
                self.assertEqual(result['status'], 'PASS' if interval == .4 else 'FAIL')
        for action in source['actions'][5:7]:
            network = FixtureNetwork(source['id'])
            runner = Runner(Parameters(config), network, network)
            bound = runner.resolve(action['bound'])
            runner.received = [Packet(b'', 0, '', 0, '', 0), Packet(b'', bound, '', 0, '', 0)]
            with self.assertRaises(Failure): runner.execute(source, action)

    def test_half_cycle_wait_reanchors_without_general_tolerance(self):
        source = compile_case(self.source('SD_BEHAVIOR_03'))
        network = FixtureNetwork(source['id'])
        original = network.execute
        def control(request):
            result = original(request)
            if request['command'] == 'start':
                network.pending = [p for p in network.pending if p.timestamp < 10.1]
                network.queue(network.offers(), .085)
            return result
        network.execute = control
        result = Runner(Parameters(fixture_config()), network, network).run(source)
        self.assertEqual(result['status'], 'PASS', result['steps'])
        timing = result['steps'][7]
        self.assertAlmostEqual(timing['latest_offer_timestamp'], 10.085)
        self.assertGreaterEqual(timing['offer_age_seconds'], .015 - 1e-12)
        self.assertLess(timing['offer_age_seconds'], .03)
        # A unicast reply is still a failure when the optimization is declared.
        def unicast(packet):
            packet.destination_ip = '192.0.2.2'
            return packet
        self.assertEqual(self.run_case('SD_BEHAVIOR_03', unicast)[0]['status'], 'FAIL')

    def test_find_is_not_sent_if_a_new_offer_invalidates_half_cycle_age(self):
        source = compile_case(self.source('SD_BEHAVIOR_03'))
        network = FixtureNetwork(source['id'])
        runner = Runner(Parameters(fixture_config()), network, network)
        runner.find_offer_anchor = ((0x1234, 1, 1), 10., .03)
        network.clock = 10.02
        network.queue(network.offers(), delay=0)
        with self.assertRaisesRegex(Failure, 'precondition lost'):
            runner.execute(source, source['actions'][7])
        self.assertEqual(network.sent, [])

    def test_continuous_early_offers_cannot_make_half_cycle_wait_unbounded(self):
        source = compile_case(self.source('SD_BEHAVIOR_03'))
        network = FixtureNetwork(source['id'])
        original = network.execute
        def control(request):
            result = original(request)
            if request['command'] == 'start':
                for offset in range(8, 30):
                    network.queue(network.offers(), offset / 100)
            return result
        network.execute = control
        result = Runner(Parameters(fixture_config()), network, network).run(source)
        self.assertEqual(result['status'], 'FAIL')
        self.assertIn('precondition', result['steps'][6]['error'])
        self.assertEqual(network.sent, [])
        self.assertEqual(result['services_requiring_cleanup'], [])

    def test_continuous_renewal_has_explicit_cyclic_offer_prerequisite(self):
        source = compile_case(self.source('SD_MESSAGE_07'))
        for cycle in (0, 3, 4):
            config = fixture_config()
            config['parameters']['SERVICE-ID-1-CYCLE-INTV']['value'] = cycle
            self.assertIn('Continuous renewal', tester.capability_block(source, Parameters(config)))

    def test_negative_listen_checks_full_window_and_any_error_code(self):
        source = compile_case(self.source('RPC_05'))
        network = FixtureNetwork(source['id'])
        original = network.send
        def with_error(*args, **kwargs):
            original(*args, **kwargs)
            if not kwargs.get('sd'):
                # Return code differs from the listen clause but is still a
                # forbidden ERROR. Arrive near the end of the entire window.
                network.queue(raw_message(0x1234, 15, 0x11110001, 129, 42), delay=.099)
        network.send = with_error
        result = Runner(Parameters(fixture_config()), network, network).run(source)
        self.assertEqual(result['status'], 'FAIL')
        result, network = self.run_case('RPC_05')
        self.assertEqual(result['status'], 'PASS')
        self.assertGreaterEqual(network.now(), 10.1)

    def test_wrong_field_payload_address_and_malformed_data_fail(self):
        def change_header(packet):
            raw = bytearray(packet.raw)
            raw[10:12] = b'\x00\x02'
            packet.raw = bytes(raw)
            return packet
        self.assertEqual(self.run_case('FORMAT_02', change_header)[0]['status'], 'FAIL')
        def bad_payload(packet):
            if packet.raw[14] == 128:
                packet.raw = packet.raw[:-1] + b'\x00'
            return packet
        self.assertEqual(self.run_case('RPC_03', bad_payload)[0]['status'], 'FAIL')
        def wrong_address(packet):
            if packet.raw[14] == 128: packet.destination_ip = '192.0.2.9'
            return packet
        self.assertEqual(self.run_case('ONWIRE_01', wrong_address)[0]['status'], 'FAIL')
        self.assertEqual(self.run_case('FORMAT_11', lambda p: Packet(b'\0', p.timestamp, p.source_ip, p.source_port,
                                                                  p.destination_ip, p.destination_port))[0]['status'], 'FAIL')

    def test_tcp_connection_and_instance_port_assertions(self):
        def same_connection(packet):
            if packet.transport == 'tcp': packet.connection = 'same-connection'
            return packet
        self.assertEqual(self.run_case('RPC_17', same_connection)[0]['status'], 'FAIL')
        def wrong_transport(packet):
            if packet.transport == 'tcp': packet.transport = 'udp'
            return packet
        self.assertEqual(self.run_case('RPC_01', wrong_transport)[0]['status'], 'FAIL')
        def same_port(packet):
            if packet.raw[:4] == bytes.fromhex('ffff8100'):
                raw = bytearray(packet.raw)
                if raw[20:24] == bytes.fromhex('00000020'):
                    raw[-2:] = raw[-14:-12]
                packet.raw = bytes(raw)
            return packet
        self.assertEqual(self.run_case('RPC_14', same_port)[0]['status'], 'FAIL')

    def test_ack_and_initial_event_can_arrive_in_one_receive_burst(self):
        def simultaneous(packet):
            if packet.raw[:2] == bytes.fromhex('2345'):
                packet.timestamp -= .0001
            return packet
        result, _ = self.run_case('RPC_02', simultaneous)
        self.assertEqual(result['status'], 'PASS')

    def test_multi_service_listen_skips_partial_startup_offers(self):
        source = compile_case(self.source('RPC_13'))
        for complete, extra_option in ((True, False), (False, False), (True, True)):
            with self.subTest(complete=complete, extra_option=extra_option):
                network = FixtureNetwork(source['id'])
                original_send = network.send

                def send(raw, address, port, transport='udp', sd=False):
                    if not sd:
                        return original_send(raw, address, port, transport, sd)
                    # Independent startup Offers can precede the Find response.
                    # They must neither fail nor satisfy a two-service listen.
                    for sid in (0x1234, 0x2345):
                        network.queue(raw_sd([raw_entry(1, sid)], [raw_option()]))
                    if complete:
                        options = [raw_option()]
                        if extra_option:
                            options.append(raw_option(port=30501))
                        network.queue(raw_sd([raw_entry(1, 0x1234), raw_entry(1, 0x2345)],
                                             options), delay=.002)

                network.send = send
                result = Runner(Parameters(fixture_config()), network, network).run(source)
                self.assertEqual(result['status'], 'PASS' if complete and not extra_option else 'FAIL')
                if not complete:
                    self.assertIn('No matching DUT message', result['steps'][4]['error'])
                elif extra_option:
                    self.assertIn('endpoint.count', result['steps'][4]['error'])
                else:
                    self.assertEqual(len(result['steps'][4]['received']), 1)
                self.assertEqual(result['services_requiring_cleanup'], [])

    def test_rpc13_find_waits_for_both_startup_offers_in_either_order(self):
        source = compile_case(self.source('RPC_13'))
        for delays in ((.001, .04), (.08, .001)):
            with self.subTest(delays=delays):
                network = FixtureNetwork(source['id'])
                original_send = network.send
                find_times = []

                def control(request):
                    if request['command'] == 'start':
                        sid = request['service_id']
                        if sid == 0x2345:
                            # In the first ordering, service 1's Offer arrives
                            # before the second Start returns to the runner.
                            network.sleep(.01)
                        network.queue(raw_sd([raw_entry(1, sid)], [raw_option()]),
                                      delay=delays[1] if sid == 0x2345 else delays[0])
                    return 'started/stopped'

                def send(*args, **kwargs):
                    if kwargs.get('sd'):
                        observed = {decode(p.raw).entries[0]['service'] for p in network.history}
                        self.assertEqual(observed, {0x1234, 0x2345})
                        find_times.append(network.now())
                    original_send(*args, **kwargs)

                network.send = send
                network.execute = control
                result = Runner(Parameters(fixture_config()), network, network).run(source)
                self.assertEqual(result['status'], 'PASS', result['steps'])
                startup = result['steps'][2]['startup_offers']
                self.assertEqual(len(startup), 2)
                self.assertGreaterEqual(find_times[0], max(p['timestamp'] for p in startup))
                # Startup Offers establish readiness only. The ordinary reply
                # must still be one newly received, complete two-service frame.
                reply = result['steps'][4]['received']
                self.assertEqual(len(reply), 1)
                self.assertGreater(reply[0]['timestamp'], find_times[0])

    def test_rpc13_invalid_or_missing_startup_offer_prevents_find_and_cleans_up(self):
        source = compile_case(self.source('RPC_13'))
        variants = ('missing', 'stop', 'instance', 'major', 'source', 'port', 'type', 'stale')
        for variant in variants:
            with self.subTest(variant=variant):
                network = FixtureNetwork(source['id'])
                stopped = []
                # A prior case's Offer must not establish current readiness.
                network.queue(raw_sd([raw_entry(1, 0x2345)], [raw_option()]), delay=0)

                def control(request):
                    sid = request['service_id']
                    if request['command'] == 'stop':
                        stopped.append(sid)
                    elif sid == 0x1234:
                        network.queue(raw_sd([raw_entry(1, sid)], [raw_option()]))
                    elif variant != 'missing':
                        raw = raw_sd([raw_entry(1, sid, inst=2 if variant == 'instance' else 1,
                                                major=2 if variant == 'major' else 1,
                                                ttl=0 if variant == 'stop' else 3)], [raw_option()])
                        if variant == 'type':
                            raw = raw[:14] + b'\x80' + raw[15:]
                        network.queue(raw)
                        packet = network.pending[-1]
                        if variant == 'source': packet.source_ip = '192.0.2.9'
                        if variant == 'port': packet.source_port = 30491
                        if variant == 'stale': packet.timestamp = 9.
                    return 'started/stopped'

                network.execute = control
                result = Runner(Parameters(fixture_config()), network, network).run(source)
                self.assertEqual(result['status'], 'FAIL')
                self.assertIn('startup Offer timeout', result['steps'][2]['error'])
                self.assertEqual(network.sent, [])
                self.assertEqual(stopped, [0x1234, 0x2345])
                self.assertEqual(result['services_requiring_cleanup'], [])

    def test_rpc13_stop_offer_revokes_startup_readiness(self):
        source = compile_case(self.source('RPC_13'))
        network = FixtureNetwork(source['id'])

        def control(request):
            if request['command'] == 'start' and request['service_id'] == 0x2345:
                for sid, ttl, delay in ((0x1234, 3, .001), (0x1234, 0, .002),
                                        (0x2345, 3, .003), (0x1234, 3, .04)):
                    network.queue(raw_sd([raw_entry(1, sid, ttl=ttl)], [raw_option()]), delay=delay)
            return 'started/stopped'

        network.execute = control
        result = Runner(Parameters(fixture_config()), network, network).run(source)
        self.assertEqual(result['status'], 'PASS', result['steps'])
        self.assertAlmostEqual(result['steps'][2]['startup_offers'][-1]['timestamp'], 10.04)

    def test_rpc13_startup_wait_interrupt_still_stops_both_services(self):
        source = compile_case(self.source('RPC_13'))
        network = FixtureNetwork(source['id'])
        def interrupted(after, deadline): raise KeyboardInterrupt
        network.next_packet = interrupted
        result = Runner(Parameters(fixture_config()), network, network).run(source)
        self.assertEqual(result['status'], 'ABORTED')
        self.assertEqual(network.sent, [])
        self.assertEqual(result['services_requiring_cleanup'], [])

    def test_timeout_and_control_failure_are_not_passes(self):
        source = compile_case(self.source('FORMAT_01'))
        network = FixtureNetwork(source['id'])
        network.execute = lambda request: None
        result = Runner(Parameters(fixture_config()), network, network).run(source)
        self.assertEqual(result['status'], 'FAIL')
        self.assertEqual(result['steps'][-1]['status'], 'PASS')
        def broken_control(request): raise OSError('control unavailable')
        network.execute = broken_control
        result = Runner(Parameters(fixture_config()), network, network).run(source)
        self.assertEqual(result['status'], 'ERROR')
        self.assertEqual(result['services_requiring_cleanup'], [0x1234])

    def test_stale_packets_and_responses_from_wrong_ports_do_not_pass(self):
        def stale(packet):
            packet.timestamp = 9.0  # Before the start/send action at time 10.
            return packet
        self.assertEqual(self.run_case('FORMAT_01', stale)[0]['status'], 'FAIL')
        def wrong_port(packet):
            if packet.raw[14] == 128: packet.source_port += 1
            return packet
        self.assertEqual(self.run_case('RPC_03', wrong_port)[0]['status'], 'FAIL')

    def test_interrupt_retains_steps_and_executes_source_stop(self):
        source = compile_case(self.source('FORMAT_01'))
        network = FixtureNetwork(source['id'])
        def interrupted(after, deadline): raise KeyboardInterrupt
        network.next_packet = interrupted
        report = {}
        result = Runner(Parameters(fixture_config()), network, network).run(source, result=report)
        self.assertEqual(result['status'], 'ABORTED')
        self.assertEqual(result['steps'][2]['status'], 'ABORTED')
        self.assertEqual(result['steps'][3]['status'], 'NOT_RUN')
        self.assertEqual(result['steps'][4]['status'], 'PASS')
        self.assertEqual(result['services_requiring_cleanup'], [])

    def test_general_tolerance_is_added_once_not_twice(self):
        simple = compile_case(self.source('FORMAT_01'))['actions'][1]
        explicit = compile_case(self.source('SD_BEHAVIOR_01'))['actions'][3]
        self.assertEqual(simple['duration'], {'expr': 'ParamListenTime'})
        self.assertEqual(simple['tolerance'], {'expr': 'ParamToleranceTime'})
        self.assertEqual(explicit['tolerance'], 0)

    def test_source_field_assertions_detect_independent_changes(self):
        raw = raw_sd([raw_entry(1, 0x1234)], [raw_option()])
        packet = Packet(raw, 1., '192.0.2.1', 30490, '192.0.2.2', 30490)
        observation = Observation(packet, [{'field': 'entry.type', 'value': 1}])
        params = Parameters(fixture_config())
        values = {'header.client': 0, 'header.session': 1, 'header.protocol': 1,
                  'header.interface': 1, 'sd.reboot': 1, 'sd.unicast': 1,
                  'sd.unused_flags': 0, 'sd.reserved': 0, 'entry.instance': 1,
                  'entry.major': 1, 'entry.minor': 0, 'entry.ttl': 3,
                  'entry.index1': 0, 'entry.count1': 1, 'offer.count': 1,
                  'endpoint.length': 9, 'endpoint.reserved1': 0, 'endpoint.reserved2': 0,
                  'endpoint.port': 30500, 'endpoint.protocol': 17}
        for field, expected in values.items():
            with self.subTest(field=field):
                observation.check(dict(field=field, op='eq', value=expected), params, {})
                with self.assertRaises(Failure):
                    observation.check(dict(field=field, op='eq', value=expected + 1), params, {})

    def test_command_controller_and_cli_fail_closed(self):
        config = fixture_config()
        controller = Controller(config['control'])
        controller.execute({'command': 'start', 'service_id': 4660})
        config['control']['command'] = [sys.executable, '-c', 'raise SystemExit(4)']
        with self.assertRaises(OSError): Controller(config['control']).execute({})
        with tempfile.TemporaryDirectory() as folder, redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            output = Path(folder) / 'plan.json'
            self.assertEqual(tester.main(['plan', '--output', str(output)]), 0)
            self.assertEqual(len(read_json(output)['cases']), 93)
            self.assertEqual(tester.main(['plan', '--output', str(output)]), 2)
            self.assertEqual(tester.main(['check', '--strict']), 2)
            self.assertEqual(tester.main(['run', '--output', str(Path(folder) / 'result.json')]), 2)
            self.assertFalse((Path(folder) / 'result.json').exists())


class SomeipxFixtureTests(unittest.TestCase):
    def test_someipx_profile_is_complete_without_shortening_normative_waits(self):
        from run_someipx import configuration
        config = configuration()
        original = read_json(ROOT / 'parameters.json')
        suite = tester.load_cases()
        plan = tester.plan_cases(suite, suite['cases'], Parameters(config))
        self.assertTrue(all(not case['unconfigured_parameters'] for case in plan['cases']))
        self.assertEqual(config['assessment'], dict(protocol_baseline='R24-11', find_response_mode='half_cycle_multicast', find_without_unicast_flag='multicast_reply', someip_receive_return_code='low_6_bits'))
        self.assertEqual(sum(case['status'] == 'NOT_APPLICABLE' for case in plan['cases']), 0)
        for key in ('ListenTime', 'ToleranceTime', 'MillisecToleranceTime', 'ProcessTime'):
            self.assertEqual(config['parameters'][key]['value'], original['parameters'][key]['value'])
        self.assertNotEqual(config['parameters']['CLIENT1-IP-ADDR']['value'],
                            config['parameters']['SERVER1-IP-ADDR']['value'])
        tester.validate_network(config, Parameters(config))

    def test_default_dut_configuration_omits_protocol_overrides(self):
        from run_someipx import configuration, service_config
        self.assertNotIn('[domains.protocol]', service_config('SOMEIPSRV_RPC_07'))
        text = service_config('SOMEIPSRV_RPC_07', find_without_unicast_flag='ignore')
        self.assertIn('find_without_unicast_flag="ignore"', text)
        self.assertNotIn('someip_receive_return_code=', text)
        self.assertEqual(configuration(find_without_unicast_flag='ignore')['assessment']['someip_receive_return_code'], 'low_6_bits')
        text = service_config('SOMEIPSRV_RPC_07', someip_receive_return_code='full_byte')
        self.assertNotIn('find_without_unicast_flag=', text)
        self.assertIn('someip_receive_return_code="full_byte"', text)

    def test_someipx_receive_options_match_dut_config_and_tester_scope(self):
        from run_someipx import configuration, service_config
        for flag in ('ignore', 'multicast_reply'):
            for code in ('full_byte', 'low_6_bits'):
                config = configuration(find_without_unicast_flag=flag, someip_receive_return_code=code)
                Parameters(config)
                suite = tester.load_cases()
                plan = tester.plan_cases(suite, suite['cases'], Parameters(config))
                statuses = {c['id']: c['status'] for c in plan['cases']}
                self.assertEqual(statuses['SOMEIPSRV_SD_BEHAVIOR_03'], 'NOT_RUN')
                self.assertEqual(statuses['SOMEIPSRV_SD_BEHAVIOR_04'], 'NOT_RUN' if flag=='multicast_reply' else 'NOT_APPLICABLE')
                self.assertEqual(statuses['SOMEIPSRV_RPC_07'], 'NOT_RUN' if code=='low_6_bits' else 'NOT_APPLICABLE')
                text = service_config('SOMEIPSRV_RPC_07', find_without_unicast_flag=flag, someip_receive_return_code=code)
                self.assertIn('find_without_unicast_flag="'+flag+'"',text)
                self.assertIn('someip_receive_return_code="'+code+'"',text)
                self.assertEqual(config['assessment']['protocol_baseline'],'R24-11')

    def test_vm_profile_uses_the_selected_dut_interface_and_addresses(self):
        from run_someipx import configuration, service_config
        config = configuration('192.168.64.1', '192.168.64.2', 'bridge100')
        self.assertEqual(config['parameters']['SERVER1-IP-ADDR']['value'], '192.168.64.1')
        self.assertEqual(config['parameters']['CLIENT1-IP-ADDR']['value'], '192.168.64.2')
        self.assertEqual(config['parameters']['DIface-0']['value'], 'bridge100')
        text = service_config('SOMEIPSRV_RPC_17', '192.168.64.1', 'bridge100')
        self.assertIn('address="192.168.64.1"', text)
        self.assertIn('interface="bridge100"', text)
        self.assertIn('tcp_port=30501', text)
        self.assertIn('tcp_port=30511', text)
        self.assertNotIn('udp_port=', text)

    def test_shared_port_case_configures_both_services_as_udp(self):
        from run_someipx import service_config
        text = service_config('SOMEIPSRV_RPC_13', '192.168.64.1', 'bridge100')
        self.assertEqual(text.count('udp_port=30501\n'), 2)
        self.assertEqual(text.count('udp_port=30511\n'), 2)
        self.assertNotIn('tcp_port=', text)
        self.assertNotIn('transport="tcp"', text)


class NetworkTests(unittest.TestCase):
    def setUp(self):
        self.resources = []
        self.errors = []

    def tearDown(self):
        for resource in reversed(self.resources):
            resource.close()
        self.assertFalse(self.errors, self.errors)

    def udp_socket(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(('127.0.0.1', 0))
        sock.settimeout(2)
        self.resources.append(sock)
        return sock

    def network(self):
        config = fixture_config()['network']
        # Reserve/discover isolated local ports without using a DUT's ports.
        first, second = self.udp_socket(), self.udp_socket()
        config['sd_port'] = first.getsockname()[1]
        client_port = second.getsockname()[1]
        first.close()
        second.close()
        channel = Network(config, '127.0.0.1', '127.0.0.1', '239.255.6.8', client_port)
        self.resources.append(channel)
        return channel

    def thread(self, target):
        def guarded():
            try: target()
            except BaseException as error: self.errors.append(repr(error))
        thread = threading.Thread(target=guarded)
        thread.start()
        return thread

    def test_control_command_uses_newline_frames_without_half_closing(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / 'control')
            listener = socket.socket(socket.AF_UNIX)
            self.resources.append(listener)
            listener.bind(path)
            listener.listen()
            listener.settimeout(2)
            def server():
                client, _ = listener.accept()
                with client, client.makefile('rb') as stream:
                    client.settimeout(2)
                    self.assertEqual(json.loads(stream.readline()), {'command': 'stop'})
                    # Reply before EOF: an SSH forward need not deliver a
                    # half-close for the control request to complete.
                    client.sendall(b'{"ok":"stopped"}\n')
            thread = self.thread(server)
            completed = subprocess.run([sys.executable, str(ROOT / 'run_someipx.py'),
                                        '--control', path], input='{"command":"stop"}',
                                       capture_output=True, text=True, timeout=3)
            thread.join(3)
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertEqual(completed.stdout.strip(), 'stopped')

    def test_udp_actual_source_destination_kernel_time_and_datagram_batch(self):
        channel = self.network()
        peer = self.udp_socket()
        outgoing = raw_message(0x1234, 1, typ=0)
        response = raw_message(0x1234, 1, typ=128)
        before = channel.now()
        channel.send(outgoing, '127.0.0.1', peer.getsockname()[1])
        raw, address = peer.recvfrom(65535)
        self.assertEqual(raw, outgoing)
        self.assertEqual(address, ('127.0.0.1', channel.client_port))
        peer.sendto(response + response, address)
        first = channel.next_packet(0, channel.now() + 2)
        second = channel.next_packet(1, channel.now() + 2)
        self.assertEqual(first.raw, response)
        self.assertEqual(second.raw, response)
        self.assertEqual(first.destination_ip, '127.0.0.1')
        self.assertEqual(first.destination_port, channel.client_port)
        self.assertEqual(first.source_port, peer.getsockname()[1])
        self.assertGreaterEqual(first.timestamp, before - .001)
        self.assertLessEqual(first.timestamp, channel.now())

    def test_multicast_listener_does_not_occupy_other_unicast_addresses(self):
        channel = self.network()
        # A second local address need not be assigned to test port ownership:
        # the multicast socket must bind the group, not INADDR_ANY.
        bound = {sock.getsockname()[0] for sock in channel.udp_ports.values()}
        self.assertEqual(bound, {'127.0.0.1', '239.255.6.8'})
        self.assertEqual(channel.sd_socket.getsockname(), ('127.0.0.1', channel.sd_port))

    def test_loopback_multicast_uses_actual_multicast_destination(self):
        channel = self.network()
        raw = raw_sd([raw_entry(1, 0x1234)], [raw_option()])
        channel.send(raw, '239.255.6.8', channel.sd_port, sd=True)
        packet = channel.next_packet(0, channel.now() + 2)
        self.assertIsNotNone(packet)
        self.assertEqual(packet.destination_ip, '239.255.6.8')
        self.assertEqual(packet.raw, raw)

    def test_tcp_persistent_connection_fragmentation_and_multiple_messages(self):
        channel = self.network()
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(('127.0.0.1', 0))
        listener.listen(2)
        listener.settimeout(2)
        self.resources.append(listener)
        accepted = []
        reply = raw_message(0x1234, 1, request=0x11110001, typ=128, data=b'xyz')
        def peer():
            conn, address = listener.accept()
            accepted.append(address)
            with conn:
                conn.settimeout(2)
                for _ in range(2):
                    raw = b''
                    while len(raw) < 16: raw += conn.recv(16 - len(raw))
                    self.assertEqual(raw, raw_message(0x1234, 1, request=0x11110001, typ=0))
                    conn.sendall(reply[:5])
                    conn.sendall(reply[5:] + reply)
        thread = self.thread(peer)
        cursor = 0
        for _ in range(2):
            channel.send(raw_message(0x1234, 1, request=0x11110001, typ=0), '127.0.0.1', listener.getsockname()[1], 'tcp')
            for _message in range(2):
                packet = channel.next_packet(cursor, channel.now() + 2)
                self.assertIsNotNone(packet)
                self.assertEqual(packet.raw, reply)
                self.assertEqual(packet.transport, 'tcp')
                self.assertTrue(packet.connection)
                cursor = packet.sequence
        thread.join(3)
        self.assertFalse(thread.is_alive())
        self.assertEqual(len(accepted), 1)
        self.assertEqual(len(channel.connections), 1)

    def test_silence_waits_until_monotonic_deadline(self):
        channel = self.network()
        started = channel.now()
        self.assertIsNone(channel.next_packet(0, started + .03))
        self.assertGreaterEqual(channel.now() - started, .03)

    def test_corrected_ttl_renewal_with_native_multicast_and_udp(self):
        channel = self.network()
        peer_data = self.udp_socket()
        peer_sd = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.resources.append(peer_sd)
        peer_sd.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, 'SO_REUSEPORT'):
            peer_sd.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        peer_sd.bind((channel.sd_group, channel.sd_port))
        peer_sd.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton('127.0.0.1'))
        peer_sd.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                           socket.inet_aton(channel.sd_group) + socket.inet_aton('127.0.0.1'))
        config = fixture_config()
        config['network']['sd_port'] = channel.sd_port
        for name in ('CLIENT1-IP-ADDR', 'SERVER1-IP-ADDR'):
            config['parameters'][name]['value'] = '127.0.0.1'
        config['parameters']['SOME_IP_MULTICAST_IP_ADDR']['value'] = channel.sd_group
        config['parameters']['CLIENT1-UDP-PORT']['value'] = channel.client_port
        for name, value in (('SERVICE-ID-1-TTL', 1), ('SERVICE-ID-1-CYCLE-INTV', .1),
                            ('ListenTime', 1), ('ToleranceTime', .02)):
            config['parameters'][name]['value'] = value
        finished = threading.Event()
        offer = raw_sd([raw_entry(1, 0x1234, ttl=1)],
                       [raw_option(peer_data.getsockname()[1], address='127.0.0.1')])
        def peer():
            next_offer = None
            while not finished.is_set():
                for sock in select.select([peer_sd, peer_data], [], [], .01)[0]:
                    raw, address = sock.recvfrom(65535)
                    msg = decode(raw)
                    if sock is peer_sd:
                        if msg.entries[0]['type'] == 0:
                            next_offer = time.monotonic()
                    else:
                        self.assertEqual(msg.method, 1)
                        peer_data.sendto(raw_message(msg.service, msg.method, msg.request,
                                                     typ=128, data=msg.payload), address)
                if next_offer is not None and time.monotonic() >= next_offer:
                    # The loopback transcript peer uses the existing concrete
                    # SD sender; its group-bound socket is receive-only.
                    channel.send(offer, channel.sd_group, channel.sd_port, sd=True)
                    next_offer = time.monotonic() + .1
        thread = self.thread(peer)
        class Control:
            def execute(self, request): return 'controlled peer'
        source = next(c for c in tester.load_cases()['cases'] if c['id'] == 'SOMEIPSRV_SD_MESSAGE_07')
        try:
            result = Runner(Parameters(config), channel, Control()).run(compile_case(source))
            self.assertEqual(result['status'], 'PASS', result['steps'])
            self.assertGreater(len(result['steps'][5]['renewals']), 1)
            self.assertEqual(result['steps'][8]['status'], 'PASS')
        finally:
            finished.set()
            thread.join(3)
            self.assertFalse(thread.is_alive())

    def test_cli_getter_with_native_multicast_discovery_and_udp_response(self):
        import select
        config = fixture_config()
        group = '239.255.6.9'
        peer_data = self.udp_socket()
        port_reservation = self.udp_socket()
        sd_port = port_reservation.getsockname()[1]
        port_reservation.close()
        peer_sd = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        peer_sd.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, 'SO_REUSEPORT'):
            peer_sd.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        peer_sd.bind((group, sd_port))
        peer_sd.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                           socket.inet_aton(group) + socket.inet_aton('127.0.0.1'))
        peer_sd.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton('127.0.0.1'))
        self.resources.append(peer_sd)
        config['network']['sd_port'] = sd_port
        config['parameters']['SOME_IP_MULTICAST_IP_ADDR']['value'] = group
        for name in ('CLIENT1-IP-ADDR', 'SERVER1-IP-ADDR'):
            config['parameters'][name]['value'] = '127.0.0.1'
        reservation = self.udp_socket()
        config['parameters']['CLIENT1-UDP-PORT']['value'] = reservation.getsockname()[1]
        reservation.close()
        finished = threading.Event()
        def peer():
            while not finished.is_set():
                for sock in select.select([peer_sd, peer_data], [], [], .02)[0]:
                    raw, address = sock.recvfrom(65535)
                    if sock is peer_sd:
                        if len(raw) > 24 and raw[24] == 0:
                            offer = raw_sd([raw_entry(1, 0x1234)],
                                           [raw_option(peer_data.getsockname()[1], address='127.0.0.1')])
                            peer_data.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton('127.0.0.1'))
                            peer_data.sendto(offer, (group, sd_port))
                    else:
                        self.assertEqual(raw[2:4], b'\x00\x03')
                        request = int.from_bytes(raw[8:12], 'big')
                        peer_data.sendto(raw_message(0x1234, 3, request, 128, data=b'\xaa\xbb'), address)
        thread = self.thread(peer)
        try:
            with tempfile.TemporaryDirectory() as folder:
                config_path = Path(folder) / 'config.json'
                output = Path(folder) / 'result.json'
                controls = Path(folder) / 'controls.jsonl'
                config['control']['command'] = [sys.executable, '-c',
                    'import sys,json; r=json.load(sys.stdin); '
                    'open(sys.argv[1],"a").write(json.dumps(r)+"\\n")', str(controls)]
                config_path.write_text(json.dumps(config))
                completed = subprocess.run([sys.executable, str(ROOT / 'tester.py'), 'run',
                                            '--config', str(config_path), '--case', 'SOMEIPSRV_RPC_03',
                                            '--output', str(output)], capture_output=True, text=True, timeout=5)
                self.assertEqual(completed.returncode, 0, completed.stderr + output.read_text())
                result = read_json(output)['cases'][0]
                self.assertEqual(result['status'], 'PASS', result)
                self.assertEqual([json.loads(line)['command'] for line in controls.read_text().splitlines()],
                                 ['start', 'stop'])
                self.assertEqual(result['steps'][8]['assertions'][0]['actual'], 'aabb')
                self.assertTrue(any(p['direction'] == 'tx' for p in result['trace']))
                self.assertTrue(any(p['direction'] == 'rx' for p in result['trace']))
        finally:
            finished.set()
            thread.join(3)
            self.assertFalse(thread.is_alive())


if __name__ == '__main__':
    unittest.main()
