"""Automatic source-ordered execution and packet-derived verdicts."""
import copy
import math
import operator
import subprocess
import struct

from parameters import payload
from scenarios import applicability
from wire import DecodeError, decode, discovery, entry, ipv4_option, message


class Failure(AssertionError):
    pass


class Observation:
    def __init__(self, packet, checks):
        self.packet = packet
        self.message = decode(packet.raw)
        kinds = [c['value'] for c in checks if c['field'] == 'entry.type']
        self.entries = [e for e in self.message.entries if not kinds or e['type'] in kinds]

    def read(self, field):
        msg = self.message
        prefix, _, name = field.partition('.')
        if prefix == 'header':
            special = {'client': msg.request >> 16, 'session': msg.request & 0xffff,
                       'method_msb': msg.method >> 15, 'return_code_msb': msg.return_code >> 6}
            return special[name] if name in special else getattr(msg, name)
        if prefix == 'packet':
            return getattr(self.packet, name)
        if prefix == 'sd':
            return {'reboot': msg.flags >> 7, 'unicast': (msg.flags >> 6) & 1,
                    'unused_flags': msg.flags & 63, 'reserved': msg.reserved,
                    'entries_length': msg.entries_length}[name]
        if prefix == 'entry':
            if name == 'bytes':
                return len(msg.entries) * 16
            return [e[name] for e in self.entries if name in e]
        if prefix == 'offer':
            items = [e for e in self.entries if e['type'] == 1]
        elif prefix in ('endpoint', 'multicast'):
            items = [o for o in msg.options if o['type'] == (4 if prefix == 'endpoint' else 20)]
        elif prefix == 'option':
            return [o[name] for o in msg.options]
        else:
            raise ValueError('Unknown observation field: ' + field)
        if name == 'count':
            return len(items)
        if '.' in name:
            index, name = name.split('.', 1)
            if int(index) >= len(items):
                raise Failure(f'{field}: no such observed entry/option')
            return items[int(index)][name]
        return [item[name] for item in items if name in item]

    def check(self, check, parameters, captures):
        actual = self.read(check['field'])
        expected = parameters.resolve(check['value'], captures, self)
        if check['field'] == 'header.payload':
            expected = payload(expected)
        comparison = check['op']
        if comparison == 'contains' or check['field'] == 'entry.service':
            passed = expected in actual
        else:
            compare = {'eq': operator.eq, 'ne': operator.ne, 'gt': operator.gt,
                       'ge': operator.ge, 'lt': operator.lt}[comparison]
            passed = bool(actual) and all(compare(v, expected) for v in actual) if isinstance(actual, list) else compare(actual, expected)
        if not passed:
            raise Failure(f"{check['field']}: observed {actual!r}, expected {comparison} {expected!r}")
        return dict(field=check['field'], actual=actual.hex() if isinstance(actual, bytes) else actual,
                    op=comparison, expected=expected.hex() if isinstance(expected, bytes) else expected)


class Controller:
    def __init__(self, config):
        self.config = config
        if not isinstance(config['command'], list) or not config['command'] or not all(isinstance(x, str) for x in config['command']):
            raise ValueError('control.command must be a nonempty executable argument array')
        if type(config['timeout']) not in (int, float) or not math.isfinite(config['timeout']) or config['timeout'] <= 0:
            raise ValueError('control.timeout must be finite and positive')

    def execute(self, request):
        import json
        completed = subprocess.run(self.config['command'], input=json.dumps(request),
                                   capture_output=True, text=True, timeout=self.config['timeout'], check=False)
        if completed.returncode:
            raise OSError(f'DUT control failed ({completed.returncode}): {completed.stderr.strip()}')
        return completed.stdout.strip()


class Runner:
    def __init__(self, parameters, network, controller):
        self.p = parameters
        self.io = network
        self.controller = controller
        self.captures = {}
        self.routes = {}
        self.cursor = network.mark()
        self.window_start = network.now()
        self.startup_cursor = self.cursor
        self.startup_start = self.window_start
        self.causal_start = self.window_start
        self.request_target = None
        self.listen = None
        self.observation = None
        self.received = []
        self.destination_port = None
        self.sd_session = 1
        self.business_connections = []
        self.started = []
        self.profile = copy.deepcopy(parameters.config['network'])
        self.offer_valid_until = None
        self.find_offer_anchor = None

    def resolve(self, value):
        return self.p.resolve(value, self.captures, self.observation)

    def duration(self, value):
        value = self.resolve(value)
        if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
            raise ValueError('Duration must be a finite nonnegative number')
        return value

    def service_profile(self, service):
        for profile in self.profile['services']:
            sid, _missing = self.p.expression(profile['service']['expr'])
            if sid == service:
                return profile
        # Unknown-Service-ID stimuli are sent to Service 1's known endpoint,
        # as required to test an unknown ID rather than an unknown IP/port.
        for profile in self.profile['services']:
            if self.p.expression(profile['service']['expr'])[0] == self.p.value('SERVICE-ID-1'):
                return profile
        raise ValueError('Configure the Service 1 network profile')

    def trigger(self):
        self.cursor = self.io.mark()
        self.window_start = self.io.now()
        self.causal_start = self.window_start

    def wait_startup_offers(self):
        # RPC_13 needs both services outside Initial Wait before its one Find.
        # Scan from before the first Start: service 1 may already have announced
        # itself while service 2's control command was still running.
        required = set()
        for name in ('SERVICE-ID-1', 'SERVICE-ID-2'):
            service = self.p.value(name)
            profile = self.service_profile(service)
            required.add((service, self.resolve(profile['instance']), self.resolve(profile['major'])))
        ready = set()
        records = []
        cursor = self.startup_cursor
        deadline = (self.io.now() + self.duration({'expr': 'ListenTime'})
                    + self.duration({'expr': 'ToleranceTime'}))
        while ready != required:
            try:
                packet = self.io.next_packet(cursor, deadline)
                if packet is None or packet.timestamp > deadline:
                    missing = ', '.join(f'{s:#06x}/{i}/{m}' for s, i, m in sorted(required - ready))
                    raise Failure('RPC_13 startup Offer timeout; missing service/instance/major: ' + missing)
                cursor = packet.sequence
                if (packet.timestamp < self.startup_start
                        or packet.source_ip != self.p.value('SERVER1-IP-ADDR')
                        or packet.source_port != self.profile['sd_port']
                        or packet.transport != 'udp'):
                    continue
                msg = decode(packet.raw)
            except DecodeError as error:
                raise Failure(str(error)) from error
            if not (msg.is_sd and msg.protocol == 1 and msg.interface == 1
                    and msg.message_type == 2 and msg.return_code == 0):
                continue
            observed = False
            for item in msg.entries:
                identity = (item['service'], item['instance'], item['major'])
                if item['type'] == 1 and identity in required:
                    if item['ttl']:
                        observed |= identity not in ready
                        ready.add(identity)
                    else:
                        ready.discard(identity)
            if observed:
                records.append(packet.record())
        return records

    def checks(self, checks):
        if self.observation is None:
            raise Failure('No packet available for assertion')
        return [self.observation.check(c, self.p, self.captures) for c in checks]

    def observed_offer(self):
        if self.observation is None:
            raise Failure('Offer timing requires a received Offer')
        item = next((e for e in self.observation.message.entries
                     if e['type'] == 1 and e['service'] == self.p.value('SERVICE-ID-1')), None)
        if item is None or not item['ttl']:
            raise Failure('Offer timing requires a positive Service 1 Offer')
        return (item['service'], item['instance'], item['major']), item

    def matching_offer(self, packet, identity):
        if (packet.source_ip != self.p.value('SERVER1-IP-ADDR')
                or packet.source_port != self.profile['sd_port'] or packet.transport != 'udp'):
            return None
        try:
            msg = decode(packet.raw)
        except DecodeError as error:
            raise Failure(str(error)) from error
        if not (msg.is_sd and msg.protocol == 1 and msg.interface == 1
                and msg.message_type == 2 and msg.return_code == 0):
            return None
        return next((e for e in msg.entries if e['type'] == 1
                     and (e['service'], e['instance'], e['major']) == identity), None)

    def monitor_offer_renewal(self, action):
        identity, initial = self.observed_offer()
        expires = self.observation.packet.timestamp + initial['ttl']
        end = self.io.now() + self.duration(action['duration']) + self.duration(action['tolerance'])
        renewals = []
        while True:
            deadline = min(end, expires)
            packet = self.io.next_packet(self.cursor, deadline)
            if packet is None or packet.timestamp >= deadline:
                if expires <= end:
                    raise Failure('Offer expired before renewal')
                break
            self.cursor = packet.sequence
            item = self.matching_offer(packet, identity)
            if item is None:
                continue
            if item['ttl'] != initial['ttl']:
                raise Failure(f"Renewed Offer TTL {item['ttl']} differs from {initial['ttl']}")
            expires = packet.timestamp + item['ttl']
            renewals.append(packet.record())
        if not renewals:
            raise Failure('No renewed Offer observed beyond the first TTL')
        self.offer_valid_until = expires
        return dict(renewals=renewals, monitored_until=end, valid_until=expires)

    def wait_offer_age(self):
        identity, _ = self.observed_offer()
        anchor = self.observation.packet.timestamp
        cycle = self.duration({'expr': 'SERVICE-ID-1-CYCLE-INTV'})
        limit = self.io.now() + self.duration({'expr': 'ListenTime'}) + self.duration({'expr': 'ToleranceTime'})
        while True:
            target = anchor + cycle / 2
            if target > limit or self.io.now() > limit:
                raise Failure('Cannot establish half-cycle Find precondition before deadline')
            packet = self.io.next_packet(self.cursor, target)
            if packet is None:
                self.find_offer_anchor = (identity, anchor, cycle)
                return dict(latest_offer_timestamp=anchor, offer_age_seconds=self.io.now() - anchor)
            self.cursor = packet.sequence
            item = self.matching_offer(packet, identity)
            if item is not None:
                if not item['ttl']:
                    raise Failure('StopOffer received before Find')
                anchor = max(anchor, packet.timestamp)

    def check_find_offer_age(self):
        identity, anchor, cycle = self.find_offer_anchor
        # Drain Offers that arrived after the wait completed, before sending.
        while True:
            packet = self.io.next_packet(self.cursor, self.io.now())
            if packet is None:
                break
            self.cursor = packet.sequence
            item = self.matching_offer(packet, identity)
            if item is not None:
                if not item['ttl']:
                    raise Failure('StopOffer received before Find')
                anchor = max(anchor, packet.timestamp)
        age = self.io.now() - anchor
        if not cycle / 2 <= age < cycle:
            raise Failure(f'Find precondition lost: latest Offer age {age}s, cycle {cycle}s')
        return dict(latest_offer_timestamp=anchor, offer_age_seconds=age)

    def route(self, service, transport):
        profile = self.service_profile(service)
        sid = self.resolve(profile['service'])
        endpoints = [v for (s, _i, t), v in self.routes.items() if s == sid and t == transport]
        if not endpoints:
            raise Failure(f'Offer has no {transport} endpoint for service {sid:#x}')
        if self.destination_port is not None:
            endpoints = [v for v in endpoints if v[1] == self.destination_port] or [
                (self.p.value('SERVER1-IP-ADDR'), self.destination_port)]
        return endpoints[0]

    def send_sd(self, action):
        fields = {}
        for check in action['fields']:
            fields.setdefault(check['field'], []).append(self.resolve(check['value']))
        kinds = fields['entry.type']
        services = fields['entry.service']
        options, entries = [], []
        for index, service in enumerate(services):
            kind = kinds[min(index, len(kinds) - 1)]
            profile = self.service_profile(service)
            values = dict(instance=0xffff, major=0xff, ttl=0xffffff, minor=0xffffffff)
            if kind == 6:
                transport = profile['transport']
                address, port = self.route(service, transport)
                local_port = (self.io.connect(address, port) if transport == 'tcp' else self.p.value('CLIENT1-UDP-PORT'))
                known_instances = [i for s, i, _t in self.routes if s == self.resolve(profile['service'])]
                default_instance = known_instances[0] if known_instances else self.resolve(profile['instance'])
                values.update(instance=default_instance, major=self.resolve(profile['major']),
                              ttl=self.resolve(self.profile['subscribe_ttl']), eventgroup=0,
                              index1=len(options), count1=1)
                options.append(ipv4_option(self.p.value('CLIENT1-IP-ADDR'), local_port,
                                           6 if transport == 'tcp' else 17))
            for field, items in fields.items():
                if field.startswith('entry.') and field not in ('entry.type', 'entry.service'):
                    values[field[6:]] = items[min(index, len(items) - 1)]
            entries.append(entry(kind, service, **values))
        flags = 0x80 | (fields.get('sd.unicast', [1])[0] << 6)
        raw = discovery(entries, options, self.sd_session, flags)
        self.sd_session = 1 if self.sd_session == 65535 else self.sd_session + 1
        # SD V1.2.0 R4.1 Rev 3, pp60/62: SubscribeEventgroup is sent
        # unicast even when FindService uses the multicast SD destination.
        # The old specification's multicast receive compatibility requirement
        # does not permit a tester to originate multicast subscriptions.
        address = self.p.value('SERVER1-IP-ADDR')
        if all(kind == 0 for kind in kinds) and self.profile['sd_destination'] == 'multicast':
            address = self.p.value('SOME_IP_MULTICAST_IP_ADDR')
        timing = self.check_find_offer_age() if self.find_offer_anchor else {}
        self.trigger()
        self.io.send(raw, address, self.profile['sd_port'], sd=True)
        if any(kind == 6 for kind in kinds):
            # Capture the port actually encoded in Subscribe, not Offer's
            # provider port. This is also the real local TCP port when used.
            self.captures['extractedSubscriptionPort'] = decode(raw).options[0]['port']
        return dict(sent=raw.hex(), **timing)

    def send_method(self, action):
        if self.offer_valid_until is not None and self.io.now() >= self.offer_valid_until:
            raise Failure('Offer expired before method request')
        header = dict(request=self.p.value('CLIENT1-CURR-REQUEST-ID'), protocol=1,
                      interface=self.p.value('SERVICE-ID-1-INTF-VER-MAJ'),
                      message_type=action['message_type'], return_code=0)
        for check in action['fields']:
            header[check['field'].partition('.')[2]] = self.resolve(check['value'])
        service, method = header.pop('service'), header.pop('method')
        profile = self.service_profile(service)
        transport = profile['transport']
        address, port = self.route(service, transport)
        method_profile = next((m for m in profile['methods']
                               if self.p.expression(m['method']['expr'])[0] == method), None)
        if method_profile is None:
            # Unknown method stimuli have empty payload by definition of this
            # tester's packet template, not an inferred application response.
            if method != self.p.value('UNKNOWN-METHOD-ID-SI-1'):
                raise ValueError(f'Configure request payload for method {method:#x}')
            data = b''
        else:
            data = payload(self.resolve(method_profile['payload']))
        raw = message(service, method, payload=data, **header)
        self.trigger()
        self.io.send(raw, address, port, transport)
        self.request_target = (address, port, transport)
        return {'sent': raw.hex(), 'target': [address, port], 'transport': transport}

    def learn_routes(self):
        msg = self.observation.message
        if any(e['type'] == 7 and e['ttl'] for e in msg.entries):
            for option in msg.options:
                if option['type'] == 20:
                    self.io.listen_udp(option['port'], [(option['address'], self.p.value('CLIENT1-IP-ADDR'))])
        for e in msg.entries:
            if e['type'] != 1 or not e['ttl']:
                continue
            for n in (1, 2):
                for option in msg.options[e[f'index{n}']:e[f'index{n}'] + e[f'count{n}']]:
                    if option['type'] == 4 and option['protocol'] in (6, 17):
                        transport = 'tcp' if option['protocol'] == 6 else 'udp'
                        self.routes[(e['service'], e['instance'], transport)] = (option['address'], option['port'])

    def relevant(self, observation):
        msg = observation.message
        checks = self.listen['checks']
        entry_types = [c['value'] for c in checks if c['field'] == 'entry.type']
        if entry_types:
            if not msg.is_sd or not observation.entries:
                return False
            services = [self.resolve(c['value']) for c in checks if c['field'] == 'entry.service']
            # A multi-service listen selects one message containing every
            # requested service, not whichever startup Offer arrives first.
            # Other fields (including option count) remain assertions below.
            return all(any(e['service'] == service for e in observation.entries)
                       for service in services)
        # First format tests listen for the SD Message ID, not any business event.
        if not any(c['field'].startswith('header.') for c in checks):
            return msg.is_sd
        if msg.is_sd:
            return False
        for field in ('header.request', 'header.service', 'header.method'):
            expected = [self.resolve(c['value']) for c in checks if c['field'] == field]
            if expected and observation.read(field) not in expected:
                return False
        return True

    def receive(self, action):
        if self.listen is None:
            raise ValueError('DUT receive action without preceding listen')
        deadline = self.window_start + self.duration(self.listen['duration']) + self.duration(self.listen['tolerance'])
        received, assertions = [], []
        while len(received) < action['count']:
            try:
                packet = self.io.next_packet(self.cursor, deadline)
            except DecodeError as error:
                raise Failure(str(error)) from error
            if packet is None:
                if action['absent']:
                    self.received = []
                    return {'silence_until': deadline}
                raise Failure('No matching DUT message before the listen deadline')
            self.cursor = packet.sequence
            if packet.timestamp < self.causal_start:
                continue
            if packet.timestamp > deadline:
                if action['absent']:
                    return {'silence_until': deadline}
                raise Failure('DUT message arrived after the listen deadline')
            try:
                candidate = Observation(packet, self.listen['checks'])
            except DecodeError as error:
                raise Failure(str(error)) from error
            if not self.relevant(candidate):
                continue
            if action['absent']:
                # Return code and other expected values are deliberately NOT a
                # negative filter: an unexpected error code is still a reply.
                if candidate.message.message_type == action['message_type']:
                    raise Failure(f'Forbidden reply received: {packet.raw.hex()}')
                continue
            self.observation = candidate
            assertions += self.checks(self.listen['checks'])
            assertions += self.checks([{'field': 'header.message_type', 'op': 'eq', 'value': action['message_type']}])
            if action['message_type'] in (128, 129) and self.request_target:
                address, port, transport = self.request_target
                assertions += self.checks([
                    {'field': 'packet.source_ip', 'op': 'eq', 'value': address},
                    {'field': 'packet.source_port', 'op': 'eq', 'value': port},
                    {'field': 'packet.transport', 'op': 'eq', 'value': transport}])
            self.learn_routes()
            received.append(packet)
            if packet.transport == 'tcp' and not candidate.message.is_sd:
                self.business_connections.append(packet.connection)
        self.received = received
        # Keep the cursor for ACK+initial-event bursts queued before the next
        # Listen. A subsequent send/wait establishes a new causal boundary.
        return {'received': [p.record() for p in received], 'assertions': assertions}

    def execute(self, case, action):
        op = action['op']
        if op == 'control':
            request = dict(command=action['command'], service_id=self.resolve(action['service']),
                           instances=action['instances'], interface=self.p.value('DIface-0'),
                           case_id=case['id'], step=action['number'],
                           transport=self.service_profile(self.resolve(action['service']))['transport'])
            request['interface_xml'] = self.p.value('Server Interface Specification XMLSetting')
            if case['id'] == 'SOMEIPSRV_RPC_13' and request['service_id'] == self.p.value('SERVICE-ID-2'):
                request['shared_port_with_service_id'] = self.p.value('SERVICE-ID-1')
            if action['command'] == 'start':
                self.trigger()
                self.started.append(request['service_id'])
            response = self.controller.execute(request)
            if action['command'] == 'stop' and request['service_id'] in self.started:
                self.started.remove(request['service_id'])
            return {'control': request, 'response': response}
        if op == 'send_sd':
            startup = self.wait_startup_offers() if case['id'] == 'SOMEIPSRV_RPC_13' else None
            result = self.send_sd(action)
            if startup is not None:
                result['startup_offers'] = startup
            return result
        if op == 'send_method': return self.send_method(action)
        if op == 'listen':
            self.window_start = self.io.now()
            self.listen = action
            return {'duration': self.duration(action['duration']),
                    'tolerance': self.duration(action['tolerance'])}
        if op == 'receive': return self.receive(action)
        if op == 'assert': return {'assertions': self.checks(action['checks'])}
        if op == 'extract':
            if self.observation is None:
                raise Failure('Extraction requires a received packet')
            self.captures[action['capture']] = self.observation.read(action['field'])
            if case['id'] in ('SOMEIPSRV_RPC_14', 'SOMEIPSRV_RPC_17') and action['capture'] == 'extractedTransPort2':
                if self.captures['extractedTransPort1'] == self.captures['extractedTransPort2']:
                    raise Failure('Different service instances advertised the same transport port')
            return {'captures': dict(self.captures)}
        if op == 'destination':
            self.destination_port = self.resolve(action['port'])
            return {'destination_port': self.destination_port}
        if op == 'wait':
            self.io.sleep(self.duration(action['duration']) + self.duration(action['tolerance']))
            self.trigger()  # Do not reuse offers from the interval being waited out.
            return {}
        if op == 'monitor_offer_renewal': return self.monitor_offer_renewal(action)
        if op == 'wait_offer_age': return self.wait_offer_age()
        if op == 'assert_interval':
            if len(self.received) != 2:
                raise Failure('Timing assertion requires two newly received messages')
            interval = self.received[1].timestamp - self.received[0].timestamp
            bound = self.resolve(action['bound']) * action['scale']
            compare = operator.gt if action['op_compare'] == 'gt' else operator.lt
            if not compare(interval, bound):
                raise Failure(f"Interval {interval}s must be {action['op_compare']} {bound}s")
            return {'interval_seconds': interval, 'bound_seconds': bound}
        raise ValueError('Unknown automatic action: ' + op)

    def run(self, case, result=None, checkpoint=lambda: None):
        overrides = self.profile['case_transports'].get(case['id'], {})
        for profile in self.profile['services']:
            profile['transport'] = overrides.get(profile['service']['expr'], profile['transport'])
        if result is None:
            result = dict(id=case['id'])
        scope = applicability(case, self.p.config)
        result.update(status='PASS', steps=[], applicability=scope,
                      corrections=case['corrections'], reference=case['reference'])
        if scope['status'] == 'NOT_APPLICABLE':
            result.update(status='NOT_APPLICABLE', reason=scope['reason'])
            return result
        failed = False
        for action in case['actions']:
            stop = action['op'] == 'control' and action['command'] == 'stop'
            record = dict(number=action['number'], actor=action['actor'], op=action['op'],
                          source_text=action['source_text'], status='NOT_RUN')
            result['steps'].append(record)
            if failed and not stop:
                continue
            try:
                record.update(self.execute(case, action), status='PASS')
                # Source RPC01/02 has only one method/event exchange. Enforce
                # the stated TCP property on the observed connection, without
                # adding exchanges that are absent from the procedure.
                if action['op'] == 'receive' and self.observation and not self.observation.message.is_sd:
                    if case['id'] in ('SOMEIPSRV_RPC_01', 'SOMEIPSRV_RPC_02', 'SOMEIPSRV_RPC_17'):
                        if self.observation.packet.transport != 'tcp':
                            raise Failure('RPC case requires TCP, not UDP')
                        expected = 2 if case['id'] == 'SOMEIPSRV_RPC_17' and action['number'] == 16 else 1
                        if len(set(self.business_connections)) != expected:
                            raise Failure(f'Expected {expected} distinct observed TCP connections')
            except Failure as error:
                record.update(status='FAIL', error=str(error))
                result['status'] = 'FAIL'
                failed = True
            except KeyboardInterrupt:
                record.update(status='ABORTED', error='Operator interrupted execution')
                result['status'] = 'ABORTED'
                failed = True
            except (OSError, ValueError, KeyError, TypeError, OverflowError, struct.error, subprocess.SubprocessError) as error:
                record.update(status='ERROR', error=str(error))
                result['status'] = 'ERROR'
                failed = True
            result['captures'] = dict(self.captures)
            result['trace'] = copy.deepcopy(self.io.trace)
            result['services_requiring_cleanup'] = list(self.started)
            checkpoint()
        result['captures'] = dict(self.captures)
        result['trace'] = copy.deepcopy(self.io.trace)
        result['services_requiring_cleanup'] = list(self.started)
        return result
