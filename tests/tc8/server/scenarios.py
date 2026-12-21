"""Compile the finite procedure vocabulary in TC8 §5.1.5 to executable actions.

Every clause must have an explicit mapping; unknown text is an error, never a
successful no-op. Source text and ordering are retained beside explicit corrections.
"""
import re

CONSTANTS = {
    'SOMEIP_ENTRY_FIND_SERVICE': 0, 'SOMEIP_ENTRY_OFFER_SERVICE': 1,
    'SOMEIP_ENTRY_SUBSCRIBE': 6, 'SOMEIP_ENTRY_SUBSCRIBE_ACK': 7,
    'SOMEIP_OPTION_IPV4_ENDPOINT': 4, 'SOMEIP_OPTION_IPV4_MULTICAST': 20,
    'SOMEIP_RET_CODE_E_OK': 0, 'SOMEIP_RET_CODE_E_NOT_OK': 1,
    'SOMEIP_RET_CODE_E_UNKNOWN_SERVICE': 2, 'SOMEIP_RET_CODE_E_UNKNOWN_METHOD': 3,
    'SOMEIP_RET_CODE_E_WRONG_PROTOCOL_VERSION': 7,
    'SOMEIP_RET_CODE_E_WRONG_INTERFACE_VERSION': 8,
}

# Packet/entry field paths used both by exact source checks and send overrides.
FIELDS = {
    'Client ID': 'header.client', 'Session ID': 'header.session',
    'Protocol Version': 'header.protocol', 'Interface Version': 'header.interface',
    'Return Code': 'header.return_code', 'Reboot Flag bit': 'sd.reboot',
    'Unicast Flag bit': 'sd.unicast',
    'Six Flag bits other than Reboot and Unicast bits': 'sd.unused_flags',
    'Reserved': 'sd.reserved', 'Entry Type': 'entry.type',
    'Entry Length': 'sd.entries_length', 'Index 1st Option in Entry Array': 'entry.index1',
    'Num of Opt 1 in Entry Array': 'entry.count1',
    'Instance ID in Entry Array': 'entry.instance',
    'Major Version in Entry Array': 'entry.major', 'TTL in Entry Array': 'entry.ttl',
    'Minor Version in Entry Array': 'entry.minor', 'Reserved in Entry Array': 'entry.reserved',
    'Service ID in Entry Array': 'entry.service',
    "Expected Offer Services' Service ID": 'entry.service',
    'Number Of Expected Offer Service Entries': 'offer.count',
    'Number of expected Offer Service Entry': 'offer.count',
    'SOMEIP Expected Type of Option': 'option.type', 'Type of Option Array': 'option.type',
    'SOMEIP Expected Number Of IPv4 Endpoint Option': 'endpoint.count',
    'SOME/IP Packet Send Header Request ID': 'header.request',
    'SOME/IP Packet Expected Header Request ID': 'header.request',
    'SOME/IP Packet Send Header Protocol Version': 'header.protocol',
    'SOME/IP Packet Send Header Interface Version': 'header.interface',
    'SOME/IP Packet Header Return Code': 'header.return_code',
    'SOME/IP Packet Header Length': 'header.length',
    'SOME/IP Expected Service ID': 'header.service',
    'SOME/IP Expected Method ID': 'header.method',
    'SOME/IP Send Request Message Service ID': 'header.service',
    'SOME/IP Send Request Message Method ID': 'header.method',
    'SOME/IP Expected Return Code': 'header.return_code',
    'SOME/IP Expected Event ID in SOME/IP Header': 'header.method',
    'SOME/IP Expected Response Message Payload': 'header.payload',
    'Most Significant 2 bits in Return Code': 'header.return_code_msb',
    '0-Bit field of Method/EventID in SOME/IP Packet Header': 'header.method_msb',
    'SOME/IP Message Expected IP Src Address': 'packet.source_ip',
    'SOME/IP Message Expected IP Dst Address': 'packet.destination_ip',
    'SOME/IP Message Expected UDP Src Port': 'packet.source_port',
    'SOME/IP Message Expected UDP Dest Port': 'packet.destination_port',
    'Unicast Flag in Notification Message': 'sd.unicast',
    'SOME/IP Find Service Entry Service Instance ID': 'entry.instance',
    'SOME/IP Find Service Entry Service Major Version': 'entry.major',
    'SOME/IP Find Service Entry Service Minor Version': 'entry.minor',
    'SOME/IP Find Service Entry TTL': 'entry.ttl',
    'SOME/IP Subscribe Eventgroup Entry TTL': 'entry.ttl',
    'Service ID in Subscribe Eventgroup Entry': 'entry.service',
    'EventGroup ID in Subscribe Eventgroup Entry': 'entry.eventgroup',
    'Service Instance ID in Subscribe Eventgroup Entry': 'entry.instance',
    'Major Version in Subscribe EventGroup Entry': 'entry.major',
    'Service Instance ID of Offer Service Entry 1': 'offer.0.instance',
}
for prefix, name in [('Length', 'length'), ('First Reserved Field', 'reserved1'),
                     ('Second Reserved Field', 'reserved2'), ('IP Address', 'address'),
                     ('Transport Protocol', 'protocol'), ('Port Number', 'port')]:
    for spelling, kind in [('IPv4 EndPoint', 'endpoint'), ('IPv4 Multicast', 'multicast')]:
        key = f'{prefix} {"of" if prefix == "Length" else "in"} {spelling} Option'
        FIELDS[key] = f'{kind}.{name}'
for prefix, name in [('SOME/IP Expected Service ID', 'service'),
                     ('SOME/IP Expected Service Instance ID', 'instance'),
                     ('SOME/IP Expected EventGroup ID', 'eventgroup'),
                     ('TTL', 'ttl'), ('Reserved Field', 'reserved'), ('Major Version', 'major')]:
    FIELDS[prefix + ' in Subscribe EventGroup Ack Entry'] = 'entry.' + name


def normalized(text):
    return ' '.join(text.split())


def value(text):
    text = text.strip()
    if text in CONSTANTS:
        return CONSTANTS[text]
    if re.fullmatch(r'0x[0-9a-fA-F]+|\d+', text):
        return int(text, 16 if text.startswith('0x') else 10)
    if text == '(NumberOfEntries*16)':
        return {'field': 'entry.bytes'}
    # Parameter names have already been checked against the configuration by
    # Parameters; capture names are read only after their extraction action.
    return {'expr': text.replace('<', '').replace('>', '')}


def clauses(text):
    return re.split(r' - ', normalized(text))[1:]


def conditions(text):
    result = []
    for clause in clauses(text):
        match = re.fullmatch(r'(.+?) (?:is )?(not set to|set to|greater than or equal to|greater than) (.+)', clause)
        if not match or match[1] not in FIELDS:
            raise ValueError('Unmapped TC8 clause: ' + clause)
        field = FIELDS[match[1]]
        op = {'set to': 'eq', 'not set to': 'ne', 'greater than or equal to': 'ge', 'greater than': 'gt'}[match[2]]
        if field == 'option.type':
            op = 'contains'
        result.append({'field': field, 'op': op, 'value': value(match[3])})
    if not result and 'Verify' in text:
        raise ValueError('Verify action has no assertions: ' + text)
    return result


def compile_step(case, step):
    text = normalized(step['text'])
    if step['actor'] == 'DUT CONFIGURE':
        service = re.search(r'Service ID : <([^>]+)>', text)[1]
        count = re.search(r'Number Of Instances : (\d+)', text)
        return {'op': 'control', 'command': 'start' if text.startswith('Start') else 'stop',
                'service': value('<' + service + '>'), 'instances': int(count[1]) if count else 0}
    if step['actor'] == 'DUT':
        negative = text.startswith('Does not send')
        if not (negative or text.startswith('Sends')):
            raise ValueError('Unmapped DUT action: ' + text)
        typ = 129 if 'ERROR' in text else 128 if 'Response' in text else 2
        return {'op': 'receive', 'message_type': typ, 'absent': negative,
                'count': 2 if 'Sends 2 ' in text else 1}
    if 'Sends ' in text:
        return {'op': 'send_sd' if 'Entry Type' in text else 'send_method',
                'message_type': 1 if 'REQUEST_NO_RETURN' in text else 0,
                'fields': conditions(text)}
    if 'Listens ' in text:
        duration = text.split('(upto ', 1)[1].split(' on ', 1)[0]
        duration = duration.replace(' second', '').replace('(', '').replace(')', '')
        return {'op': 'listen', 'duration': value(duration),
                'tolerance': 0 if 'ParamToleranceTime' in duration else {'expr': 'ParamToleranceTime'},
                'checks': conditions(text)}
    if text.startswith('Verify that the time interval'):
        lower = 'is greater than' in text
        expression = text.split('is greater than' if lower else 'is less than', 1)[1].strip()
        unit = 1e-6 if expression.endswith('micro second') else 1
        expression = expression.removesuffix('micro second').removesuffix('second').strip().strip('()')
        return {'op': 'assert_interval', 'op_compare': 'gt' if lower else 'lt',
                'bound': value(expression), 'scale': unit}
    if text.startswith('Verify '):
        return {'op': 'assert', 'checks': conditions(text)}
    if text.startswith('Extracts '):
        capture = re.search(r'<(extracted\w+)>', text)[1]
        if 'Service Instance ID' in text:
            index = int(re.search(r'Entry (\d+)', text)[1]) - 1
            field = f'offer.{index}.instance'
        elif 'Packet Length' in text:
            field = 'header.length'
        else:
            number = re.search(r'Option Number (\d+)', text)
            field = f'endpoint.{int(number[1]) - 1 if number else 0}.port'
        return {'op': 'extract', 'field': field, 'capture': capture}
    if text.startswith('Set Destination Port Of client1 to '):
        return {'op': 'destination', 'port': value(text.rsplit(' ', 1)[1])}
    if text.startswith('Wait till '):
        expression = text.removeprefix('Wait till ').split(' For ', 1)[0].split(' To ', 1)[0]
        return {'op': 'wait', 'duration': value(expression.strip('()')),
                'tolerance': 0 if 'ParamToleranceTime' in expression else {'expr': 'ParamToleranceTime'}}
    raise ValueError(f"Unmapped step {case['id']}:{step['number']}: {text}")


def compile_case(case):
    actions = [dict(number=step['number'], actor=step['actor'], source_text=step['text'],
                    **compile_step(case, step))
               for step in case['steps']]
    by_number = {a['number']: a for a in actions}
    corrections = []
    def explain(steps, reason, reference):
        corrections.append(dict(steps=steps, reason=reason, reference=reference))

    if case['id'] == 'SOMEIPSRV_SD_MESSAGE_07':
        by_number[6]['op'] = 'monitor_offer_renewal'
        by_number[9]['absent'] = False
        explain([6, 9], 'Offer TTL is refreshed by later Offers; monitor continuous validity '
                'past the first TTL, then require a successful method response. This checks '
                'renewal, not provider shutdown or client expiry without renewal.',
                'TC8 pp486–487; SD PRS_SOMEIPSD_00412/00413')
    if case['id'] in ('SOMEIPSRV_SD_MESSAGE_11', 'SOMEIPSRV_BASIC_03'):
        for check in by_number[11]['checks']:
            if check['field'] == 'packet.destination_port':
                check['value'] = {'expr': 'extractedSubscriptionPort'}
        explain([11], 'The destination port is the actual Subscribe Endpoint Option port, '
                'not the provider port extracted from its Offer.', 'SD PRS_SOMEIPSD_00846')
    if case['id'] == 'SOMEIPSRV_SD_BEHAVIOR_01':
        for number, sign in ((6, '-'), (7, '+')):
            by_number[number].update(bound={'expr': 'SERVICE-ID-1-REP-BASE-INTV*2'
                                           + sign + 'ParamToleranceTimeMillisec/1000'}, scale=1)
        explain([6, 7], 'Repetition base is in seconds; convert the millisecond tolerance '
                'to seconds. Keep both strict comparison directions.',
                'TC8 pp408–411,507–508; SD PRS_SOMEIPSD_00406')
    if case['id'] == 'SOMEIPSRV_SD_BEHAVIOR_03':
        by_number[7].update(op='wait_offer_age', tolerance=0)
        explain([7, 8], 'Wait from the latest observed Offer for half a cycle, '
                'without adding general tolerance. Re-anchor on intervening Offers; '
                'check the age again immediately before sending Find.', 'SD PRS_SOMEIPSD_00423')
    return {'id': case['id'], 'pages': case['pages'], 'reference': case['reference'],
            'corrections': corrections, 'actions': actions}


def applicability(case, config):
    assessment = config['assessment']
    baseline = assessment['protocol_baseline']
    reason = None
    if case['id'] == 'SOMEIPSRV_RPC_07' and assessment['someip_receive_return_code'] != 'low_6_bits':
        reason = 'Requires explicitly configured low_6_bits receive interpretation; DUT uses full_byte.'
    elif case['id'] == 'SOMEIPSRV_SD_BEHAVIOR_04' and assessment['find_without_unicast_flag'] != 'multicast_reply':
        reason = 'Requires explicitly configured multicast_reply for Find with Unicast Flag=0; DUT ignores it.'
    elif case['id'] in ('SOMEIPSRV_SD_BEHAVIOR_03', 'SOMEIPSRV_SD_BEHAVIOR_04'):
        if assessment['find_response_mode'] != 'half_cycle_multicast':
            reason = 'Requires the optional half-cycle multicast Find response capability.'
    return dict(status='NOT_APPLICABLE' if reason else 'APPLICABLE',
                protocol_baseline=baseline, find_response_mode=assessment['find_response_mode'],
                find_without_unicast_flag=assessment['find_without_unicast_flag'],
                someip_receive_return_code=assessment['someip_receive_return_code'],
                reason=reason)
