#!/usr/bin/env python3
"""Independent TC8-derived Server checks with explicit corrections and applicability."""
import argparse
import copy
import ipaddress
import math
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from engine import Controller, Runner
from parameters import Parameters, ROOT, read_json, write_json
from scenarios import applicability, compile_case
from transport import Network


def load_cases(path=ROOT / 'server_cases.json'):
    suite = read_json(path)
    ids = [case['id'] for case in suite['cases']]
    if len(set(ids)) != len(ids):
        raise ValueError('Duplicate case ID')
    return suite


def select_cases(cases, requested):
    unknown = set(requested) - {c['id'] for c in cases}
    if unknown:
        raise ValueError('Unknown cases: ' + ', '.join(sorted(unknown)))
    return [c for c in cases if not requested or c['id'] in requested]


def required_runtime(case, config):
    """Implicit packet-template inputs are requirements, not guessed defaults."""
    names = {'CLIENT1-IP-ADDR', 'SERVER1-IP-ADDR', 'SOME_IP_MULTICAST_IP_ADDR',
             'CLIENT1-UDP-PORT', 'DIface-0'}
    actions = case['actions']
    if case['id'] == 'SOMEIPSRV_SD_MESSAGE_07':
        names.add('SERVICE-ID-1-CYCLE-INTV')
    if any(a['op'] == 'send_method' for a in actions):
        names.update(('CLIENT1-CURR-REQUEST-ID', 'SERVICE-ID-1-INTF-VER-MAJ'))
    for action in actions:
        if action['op'] not in ('send_method', 'send_sd'):
            continue
        services = [c['value'].get('expr') for c in action['fields']
                    if c['field'] in ('entry.service', 'header.service') and isinstance(c['value'], dict)]
        for service in services:
            service = 'SERVICE-ID-1' if service == 'UNKNOWN-SERVICE-ID' else service
            for profile in config['network']['services']:
                if profile['service'] != {'expr': service}:
                    continue
                if action['op'] == 'send_sd' and any(c['field'] == 'entry.type' and c['value'] == 6 for c in action['fields']):
                    names.update((profile['major']['expr'], profile['instance']['expr']))
                    if isinstance(config['network']['subscribe_ttl'], dict):
                        names.add(config['network']['subscribe_ttl']['expr'])
                if action['op'] == 'send_method':
                    method = next(c['value'] for c in action['fields'] if c['field'] == 'header.method')
                    for item in profile['methods']:
                        if item['method'] == method and isinstance(item['payload'], dict):
                            names.add(item['payload']['expr'])
    return names


def plan_cases(suite, cases, parameters):
    result = []
    for source in cases:
        compiled = compile_case(source)
        scope = applicability(compiled, parameters.config)
        missing = set()
        expanded = parameters.expanded(compiled, missing)
        for name in required_runtime(compiled, parameters.config):
            if parameters.value(name) is None:
                missing.add(name)
        result.append(dict(**expanded, title=source['title'], applicability=scope,
                           status='NOT_APPLICABLE' if scope['status'] == 'NOT_APPLICABLE' else 'NOT_RUN',
                           unconfigured_parameters=sorted(missing)))
    return dict(source=suite['source'], execution_basis='TC8-derived corrected checks',
                assessment=parameters.config['assessment'], mode='plan', cases=result)


def validate_network(config, parameters):
    for key in ('CLIENT1-IP-ADDR', 'SERVER1-IP-ADDR', 'SOME_IP_MULTICAST_IP_ADDR'):
        address = ipaddress.IPv4Address(parameters.value(key))
        if key == 'SOME_IP_MULTICAST_IP_ADDR' and not address.is_multicast:
            raise ValueError('SOME_IP_MULTICAST_IP_ADDR must be multicast')
    network = copy.deepcopy(config['network'])
    for key in ('sd_port', 'max_packets', 'max_message_bytes'):
        if type(network[key]) is not int or network[key] <= 0:
            raise ValueError('network.' + key + ' must be a positive integer')
    if type(network['tcp_client_port']) is not int or not 0 <= network['tcp_client_port'] <= 65535:
        raise ValueError('tcp_client_port outside 0..65535')
    if network['sd_port'] > 65535:
        raise ValueError('SD port outside 1..65535')
    if network['sd_destination'] == 'unicast' and not parameters.value('DUT Supports SD Reception via Unicast Setting'):
        raise ValueError('Unicast SD reception is disabled for this DUT')
    if network['sd_destination'] not in ('multicast', 'unicast'):
        raise ValueError('sd_destination must be multicast or unicast')
    for key in ('connect_timeout',):
        if not isinstance(network[key], (int, float)) or not math.isfinite(network[key]) or network[key] <= 0:
            raise ValueError(key + ' must be finite and positive')
    for overrides in network['case_transports'].values():
        if any(value not in ('udp', 'tcp') for value in overrides.values()):
            raise ValueError('Case service transport must be udp or tcp')
    for profile in network['services']:
        if profile['transport'] not in ('udp', 'tcp'):
            raise ValueError('Service transport must be udp or tcp')
    groups = []
    for group in network['multicast_groups']:
        address = parameters.resolve(group['address'])
        port = parameters.resolve(group['port'])
        if not ipaddress.IPv4Address(address).is_multicast or not 1 <= port <= 65535:
            raise ValueError('Invalid multicast event group')
        groups.append(dict(address=address, port=port))
    network['multicast_groups'] = groups
    client_port = parameters.value('CLIENT1-UDP-PORT')
    if type(client_port) is not int or not 1 <= client_port <= 65535:
        raise ValueError('CLIENT1-UDP-PORT outside 1..65535')
    return network


def capability_block(case, parameters):
    if case['id'] == 'SOMEIPSRV_SD_MESSAGE_07':
        cycle = parameters.value('SERVICE-ID-1-CYCLE-INTV')
        ttl = parameters.value('SERVICE-ID-1-TTL')
        if not 0 < cycle < ttl:
            return 'Continuous renewal check requires 0 < SERVICE-ID-1-CYCLE-INTV < SERVICE-ID-1-TTL'
    if any(a['op'] == 'control' and a['instances'] > 1 for a in case['actions']):
        if not parameters.value('DUT Supports Multiple Service Instances Setting'):
            return 'DUT multiple-instance support is disabled in configuration'
    if any(a['op'] == 'receive' and a['message_type'] == 129 and not a['absent'] for a in case['actions']):
        if not parameters.value('DUT Supports Error Messages Setting'):
            return 'DUT error-message support is disabled in configuration'
    if case['id'] in ('SOMEIPSRV_SD_BEHAVIOR_02', 'SOMEIPSRV_SD_BEHAVIOR_03'):
        if parameters.value('SERVICE-ID-1-CYCLE-INTV') <= 0:
            return 'Source prerequisite requires SERVICE-ID-1-CYCLE-INTV > 0'
    return None


def run_suite(suite, cases, parameters, output, network_factory=Network, controller_factory=Controller):
    # Validate before invoking a control hook or opening a network socket.
    plan = plan_cases(suite, cases, parameters)
    missing = sorted({n for c in plan['cases'] if c['status'] != 'NOT_APPLICABLE'
                      for n in c['unconfigured_parameters']})
    if missing:
        raise ValueError('Unconfigured parameters: ' + ', '.join(missing))
    applicable = any(c['status'] != 'NOT_APPLICABLE' for c in plan['cases'])
    controller = controller_factory(parameters.config['control']) if applicable else None
    network_config = validate_network(parameters.config, parameters) if applicable else None
    result = dict(source=suite['source'], execution_basis='TC8-derived corrected checks',
                  mode='run', config=parameters.config,
                  cases=[dict(id=c['id'], status=c['status'], applicability=c['applicability'],
                              reason=c['applicability']['reason'], corrections=c['corrections'],
                              reference=c['reference']) for c in plan['cases']])
    def checkpoint():
        counts = dict(Counter(c['status'] for c in result['cases']))
        result['summary'] = dict(counts=counts, total=len(cases),
                                 applicable=len(cases) - counts.get('NOT_APPLICABLE', 0), passed=counts.get('PASS', 0),
                                 not_applicable=counts.get('NOT_APPLICABLE', 0))
        write_json(output, result)
    checkpoint()
    for index, source in enumerate(cases):
        compiled = compile_case(source)
        scope = applicability(compiled, parameters.config)
        metadata = dict(id=source['id'], applicability=scope, corrections=compiled['corrections'],
                        reference=compiled['reference'])
        if scope['status'] == 'NOT_APPLICABLE':
            result['cases'][index] = dict(**metadata, status='NOT_APPLICABLE', reason=scope['reason'])
            checkpoint()
            continue
        blocked = capability_block(compiled, parameters)
        if blocked:
            result['cases'][index] = dict(**metadata, status='BLOCKED', reason=blocked)
            checkpoint()
            continue
        channel = None
        runner = None
        try:
            channel = network_factory(network_config, parameters.value('CLIENT1-IP-ADDR'),
                                      parameters.value('SERVER1-IP-ADDR'),
                                      parameters.value('SOME_IP_MULTICAST_IP_ADDR'),
                                      parameters.value('CLIENT1-UDP-PORT'))
            runner = Runner(parameters, channel, controller)
            result['cases'][index] = dict(**metadata, status='NOT_RUN')
            runner.run(compiled, result=result['cases'][index],
                       checkpoint=checkpoint)
        except KeyboardInterrupt:
            result['cases'][index] = dict(**metadata, status='ABORTED',
                                         services_requiring_cleanup=runner.started if runner else [])
            checkpoint()
            return 2
        except (OSError, ValueError) as error:
            result['cases'][index] = dict(**metadata, status='ERROR', reason=str(error))
        finally:
            if channel:
                channel.close()
        checkpoint()
        # A failed Stop Service leaves an unknown DUT state. Do not test the next
        # case against a possibly still-running service and mislabel the result.
        if result['cases'][index].get('status') == 'ABORTED' or result['cases'][index].get('services_requiring_cleanup'):
            return 2
    return 0 if (any(c['status'] == 'PASS' for c in result['cases'])
                 and all(c['status'] in ('PASS', 'NOT_APPLICABLE') for c in result['cases'])) else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=('list', 'check', 'plan', 'run'))
    parser.add_argument('--config', type=str, default=str(ROOT / 'parameters.json'))
    parser.add_argument('--case', action='append', default=[])
    parser.add_argument('--output', type=str)
    parser.add_argument('--strict', action='store_true')
    args = parser.parse_args(argv)
    try:
        suite = load_cases()
        cases = select_cases(suite['cases'], args.case)
        if args.mode == 'list':
            for case in cases:
                print(f"{case['id']}  p{case['pages'][0]}  {case['title']}")
            return 0
        parameters = Parameters(read_json(args.config))
        plan = plan_cases(suite, cases, parameters)
        missing = sorted({n for c in plan['cases'] if c['status'] != 'NOT_APPLICABLE'
                          for n in c['unconfigured_parameters']})
        if args.mode == 'check':
            if args.strict and not missing and any(c['status'] != 'NOT_APPLICABLE' for c in plan['cases']):
                Controller(parameters.config['control'])
                validate_network(parameters.config, parameters)
            print(f'{len(cases)} cases; {sum(c["status"] != "NOT_APPLICABLE" for c in plan["cases"])} applicable; '
                  f'{sum(len(c["actions"]) for c in plan["cases"])} actions')
            print('Unconfigured: ' + ', '.join(missing))
            if args.strict and missing:
                return 2
            return 0
        if args.strict and missing:
            raise ValueError('Unconfigured: ' + ', '.join(missing))
        if args.output:
            from pathlib import Path
            destination = Path(args.output).resolve()
            if destination == Path(args.config).resolve() or destination.parent == ROOT:
                raise ValueError('Reports must not overwrite tester source/configuration files')
            if destination.exists():
                raise ValueError('Choose a new output file; existing results are not overwritten')
        if args.mode == 'plan':
            if args.output:
                write_json(args.output, plan)
            else:
                import json
                print(json.dumps(plan, ensure_ascii=False, indent=2))
            return 0
        if not args.output:
            raise ValueError('run requires --output')
        code = run_suite(suite, cases, parameters, args.output)
        report = read_json(args.output)
        print('Results: ' + ', '.join(f'{key}={count}' for key, count in report['summary']['counts'].items()))
        return code
    except (OSError, ValueError, KeyError, TypeError, SyntaxError) as error:
        print(f'error: {error}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
