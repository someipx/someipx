"""Measure paced large UDP delivery and isolate short overloads on two Linux hosts."""

import json
import re
import sys
from pathlib import Path

from rr_window import WorkloadError, measure
from run_vm import SD, TCP, UDP, configs, receive_events, subscribe, unsubscribe

SIZE = 65536
SUBSCRIBERS = 16
FANOUT_RATES = (10, 25, 50)
FRAGMENT_GAP_US = 50
# Hardware/bridge flow-offload switches often fast-path a fresh UDP 5-tuple after
# ~30-45 packets; serially priming 96 datagrams completes table learning before
# pipelining distinct sessions on the same socket.
FLOW_WARMUP_PACKETS = 96
TP_METRIC_KEYS = ('tp_timeouts', 'tp_session_superseded', 'tp_resource_rejections', 'tp_invalid_segments')


def udp_socket(lines, port):
    address_suffix = f':{port:04X}'
    rows = [line.split() for line in lines.splitlines()]
    matches = [fields for fields in rows if len(fields) >= 13 and fields[0].endswith(':')
               and fields[1].endswith(address_suffix)]
    if len(matches) != 1:
        raise RuntimeError(f'expected one Linux UDP socket on :{port}, got {len(matches)}')
    fields = matches[0]
    return dict(service_inode=int(fields[9]), service_drops=int(fields[-1]))


def udp_counters(node, port=None):
    paths = ['/proc/net/snmp'] + (['/proc/net/udp'] if port is not None else [])
    lines = node.host.run(['cat', *paths], capture_output=True, text=True).stdout
    header, values = (line.split()[1:] for line in lines.splitlines() if line.startswith('Udp:'))
    if len(header) != len(values):
        raise RuntimeError(f'{node.label}: mismatched Linux UDP counters')
    fields = dict(zip(header, map(int, values)))
    result = {k: fields[k] for k in ('InErrors', 'RcvbufErrors', 'SndbufErrors')}
    if port is not None:
        result.update(udp_socket(lines, port))
    return result


def snapshot(provider, consumer):
    return (udp_counters(provider, UDP), udp_counters(consumer))


def counter_deltas(before, after):
    if before[0]['service_inode'] != after[0]['service_inode']:
        raise RuntimeError('provider UDP socket changed during the test case')
    return {side: {key: end - start[key] for key, end in finish.items()
                   if key != 'service_inode'}
            for side, start, finish in zip(('provider', 'consumer'), before, after)}


def worker(argv):
    kind, host, local, result, *params = argv
    result = Path(result)
    if kind == 'rr':
        transport, size, window, samples, gap_us = params
        size, window, samples, gap_us = map(int, (size, window, samples, gap_us))
        tcp = transport == 'tcp'
        try:
            row = measure(host, TCP if tcp else UDP, tcp, size, window, samples,
                          warmup=max(10, window), fragment_gap=gap_us / 1_000_000,
                          flow_warmup_packets=FLOW_WARMUP_PACKETS)
        except WorkloadError as error:
            row = dict(failed=True, message=str(error), **error.metrics)
    elif kind == 'fanout':
        count, rate = map(int, params)
        pairs = subscribe(host, local, SUBSCRIBERS)
        try:
            result.with_suffix('.ready').touch()
            row = receive_events(pairs, SIZE, count, count / rate + 4)
        finally:
            unsubscribe(host, pairs)
    else:
        raise ValueError(kind)
    result.write_text(json.dumps(row))


def fanout_status(kind, row, sent):
    # Validate the source actually kept pace; enqueue completion is not wire transmission.
    period = sent['interval_us']
    paced = (sent['accepted'] == row['sent_per_subscriber']
             and sent['max_lateness_us'] <= max(5000, period)
             and sent['loop_elapsed_us'] <= sent['accepted'] * period + max(5000, period))
    if not paced:
        return 'invalid_pacing'
    if row['duplicates'] or row['errors']:
        return 'failed'
    if kind == 'overload':
        return 'overload_observed'
    return 'failed' if row['lost'] else 'passed'


def rr_status(kind, row):
    if not row.get('failed'):
        return 'passed'
    if (kind == 'tight' and row['message'] in ('response deadline', 'timed out')
            and not row.get('failure_direction')):
        return 'observed_loss'
    return 'failed'


def sdk_fanout_configs(provider_ip, provider_iface, consumer_ip, consumer_iface,
                       instances=SUBSCRIBERS, udp_receive_bytes=None):
    def build(ip, iface):
        cfg, _ = configs(ip)
        cfg = cfg.replace('interface="enp0s1"', f'interface="{iface}"')
        if udp_receive_bytes is not None:
            cfg = cfg.replace('[domains.discovery]', '[domains.socket_buffers]\n'
                              f'udp_receive_bytes={udp_receive_bytes}\n[domains.discovery]', 1)
        for instance in range(2, instances + 1):
            port = UDP + instance
            cfg += (f'\n[[services]]\ndomain="performance"\nservice_id=27233\n'
                    f'instance_id={instance}\nmajor=1\nudp_port={port}\nttl_seconds=120\ngroups=[1]\n'
                    f'[[services.events]]\nid=32769\ntransport="udp"\ngroups=[1]\n')
        return cfg

    prov_cfg = build(provider_ip, provider_iface).replace('repetitions=1\ncyclic_offer_ms=1000',
                                                        'repetitions=2\ncyclic_offer_ms=300')
    cons_cfg = build(consumer_ip, consumer_iface)
    cons_cfg = cons_cfg.replace('[domains.discovery.offer]',
                                '[domains.discovery.find]\n'
                                'initial_delay_min_ms=50\ninitial_delay_max_ms=50\n'
                                'repetition_base_ms=100\nrepetitions=3\n'
                                '[domains.discovery.subscription]\nretry_delay_ms=200\nretry_max=5\n'
                                '[domains.discovery.offer]', 1)
    return prov_cfg, cons_cfg


def tp_metric_deltas(before, after):
    return {key: after.get(key, 0) - before.get(key, 0) for key in TP_METRIC_KEYS}


def sdk_consumer_enabled(selection, consumer_label):
    return selection in ('both', consumer_label)


def session_queue_failures(before, after):
    # Runtime snapshots omit counters that are still zero.
    return (after['metrics'].get('session_queue_failure', 0)
            - before['metrics'].get('session_queue_failure', 0))


def ensure_ports_free(host, udp_ports, tcp_ports=()):
    for port in udp_ports:
        if host.run(['ss', '-Huan', f'sport = :{port}'], capture_output=True).stdout:
            raise RuntimeError(f'UDP test port in use: {host.ip}:{port}')
    for port in tcp_ports:
        if host.run(['ss', '-Hltn', f'sport = :{port}'], capture_output=True).stdout:
            raise RuntimeError(f'TCP test port in use: {host.ip}:{port}')


def run_sdk_fanout(run, provider, consumer, args, wait_success):
    rates = (50, 100) if getattr(args, 'target_100hz', False) else (50,)
    prov_ports = (UDP, SD, *(UDP + i for i in range(2, SUBSCRIBERS + 1)))
    ensure_ports_free(provider.host, prov_ports, (TCP,))
    ensure_ports_free(consumer.host, (SD,))
    prov_cfg, cons_cfg = sdk_fanout_configs(
        provider.host.ip, provider.host.interface, consumer.host.ip, consumer.host.interface,
        instances=SUBSCRIBERS, udp_receive_bytes=args.udp_receive_bytes)
    run.daemon(provider, prov_cfg)
    run.daemon(consumer, cons_cfg)
    provider.host.run(['rm', '-f', str(provider.work / 'sdk-control'),
                       str(provider.work / 'sdk-control.ready'),
                       str(provider.work / 'sdk-control.done')])
    provider_proc = run.spawn(provider, [provider.binary('performance-server'), provider.work / 'sdk',
        provider.work / 'config.toml', provider.work / 'sdk-control', str(SUBSCRIBERS)], 'provider')
    provider.wait_file('sdk-control.ready', provider_proc)
    failed = False
    try:
        # Warm IPC buffers and subscriptions once before timed repeats, matching RR warmup.
        warm_rate = rates[0]
        warm_name = f'{provider.label}-sdk-warm.json'
        warm_ready = str(Path(warm_name).with_suffix('.ready'))
        provider.host.run(['rm', '-f', str(provider.work / 'sdk-control.done')])
        warm_proc = run.spawn(consumer, [consumer.binary('performance-server'),
            consumer.work / 'sdk', consumer.work / 'config.toml', 'consume',
            str(SUBSCRIBERS), '5', str(SIZE), '10000', consumer.work / warm_name], 'sdk-consumer')
        consumer.wait_file(warm_ready, warm_proc, timeout=20)
        warm_cmd = f'notify sdk-warm {SIZE} 5 {1_000_000 // warm_rate}'
        provider.write('sdk-control', warm_cmd)
        provider.wait_file('sdk-control.done', provider_proc, timeout=15)
        wait_success(warm_proc, 15)
        warm_row = json.loads(consumer.read(warm_name))
        if warm_row['lost'] or warm_row['duplicates'] or warm_row['errors']:
            raise RuntimeError(f'SDK consumer warmup failed: {warm_row}')
        for repeat in range(1, args.repeats + 1):
            for rate in rates:
                kind = 'target' if rate == 100 else 'in_link'
                before_net = (udp_counters(provider), udp_counters(consumer))
                before_prov = provider.snapshot()
                before_cons = consumer.snapshot()
                name = f'{provider.label}-sdk-fanout-{repeat}-{rate}.json'
                ready = str(Path(name).with_suffix('.ready'))
                timeout_ms = int((args.events / rate + 8) * 1000)
                provider.host.run(['rm', '-f', str(provider.work / 'sdk-control.done')])
                cons_proc = run.spawn(consumer, [consumer.binary('performance-server'),
                    consumer.work / 'sdk', consumer.work / 'config.toml', 'consume',
                    str(SUBSCRIBERS), str(args.events), str(SIZE), str(timeout_ms),
                    consumer.work / name], 'sdk-consumer')
                consumer.wait_file(ready, cons_proc, timeout=20)
                command = f'notify sdk-{repeat}-{rate} {SIZE} {args.events} {1_000_000 // rate}'
                provider.write('sdk-control', command)
                provider.wait_file('sdk-control.done', provider_proc, timeout=args.events / rate + 10)
                wait_success(cons_proc, args.events / rate + 20)
                after_net = (udp_counters(provider), udp_counters(consumer))
                after_prov = provider.snapshot()
                after_cons = consumer.snapshot()
                row = json.loads(consumer.read(name))
                sent = json.loads(provider.read('sdk-control.done'))
                if sent['command'] != command:
                    raise RuntimeError('publication timing does not belong to this case')
                status = fanout_status(kind, row, sent)
                failed |= status in ('failed', 'invalid_pacing')
                counters = {side: {k: e - s[k] for k, e in f.items()}
                            for side, s, f in zip(('provider', 'consumer'), before_net, after_net)}
                counters['provider_tp'] = tp_metric_deltas(before_prov['tp_metrics'], after_prov['tp_metrics'])
                counters['consumer_tp'] = tp_metric_deltas(before_cons['tp_metrics'], after_cons['tp_metrics'])
                counters['provider_session_queue_failure'] = session_queue_failures(before_prov, after_prov)
                counters['consumer_session_queue_failure'] = session_queue_failures(before_cons, after_cons)
                run.record('load_sdk_fanout', provider=provider.label, repeat=repeat, kind=kind,
                           status=status, rate_hz=rate, offered_payload_bps=rate * SIZE * SUBSCRIBERS * 8,
                           counters=counters, publication=sent, result=row)
    finally:
        if provider_proc.poll() is None:
            provider.write('sdk-control', 'stop')
            wait_success(provider_proc)
        run.record('load_sdk_idle', provider=provider.label,
                   provider_state=provider.idle(), consumer_state=consumer.idle())
        for node in (consumer, provider):
            proc, pid = node.processes['daemon']
            node.host.finish(proc, pid)
    return failed


def run_load(run, nodes, args, worker_command, wait_success):
    failed = False
    # Tight RR quantifies bounded microbursts, not a claim about sustainable bit rate.
    rr_cases = [
        ('control', 'udp', 64, 1, 0),
        ('control', 'tcp', SIZE, 16, 0),
        ('control', 'udp', SIZE, 1, 0),
        ('paced', 'udp', SIZE, 4, FRAGMENT_GAP_US),
        ('paced', 'udp', SIZE, 16, FRAGMENT_GAP_US),
        ('tight', 'udp', SIZE, 4, 0),
        ('tight', 'udp', SIZE, 16, 0),
    ]
    for provider, consumer in (nodes, nodes[::-1]):
        cfg, _ = configs(provider.host.ip)
        cfg = cfg.replace('interface="enp0s1"', f'interface="{provider.host.interface}"')
        if args.udp_receive_bytes is not None:
            cfg = cfg.replace('[domains.discovery]', '[domains.socket_buffers]\n'
                              f'udp_receive_bytes={args.udp_receive_bytes}\n[domains.discovery]', 1)
        for node in (provider, consumer):
            node.host.run(['test', '-r', '/proc/net/snmp'])
        # Both hosts use the test's SD port, but only the provider runs a daemon.
        ensure_ports_free(provider.host, (UDP, SD), (TCP,))
        ensure_ports_free(consumer.host, (SD,))
        run.daemon(provider, cfg)
        process = run.spawn(provider, [provider.binary('performance-server'), provider.work/'sdk',
                            provider.work/'config.toml', provider.work/'control'], 'provider')
        provider.wait_file('control.ready', process)
        try:
            sockets = provider.host.run(['ss', '-Huanm', f'sport = :{UDP}'],
                                        capture_output=True, text=True).stdout
            memory = re.search(r'skmem:\(r\d+,rb(\d+),', sockets)
            run.record('load_buffers', provider=provider.label, receive_request_bytes=args.udp_receive_bytes,
                       service_receive_bytes=int(memory[1]) if memory else None)
            for repeat in range(1, args.repeats + 1):
                for kind, transport, size, window, gap in rr_cases:
                    before = snapshot(provider, consumer)
                    before_metrics = provider.snapshot()['tp_metrics']
                    name = f'{provider.label}-rr-{repeat}-{kind}-{transport}-{size}-{window}.json'
                    result = run.spawn(consumer, worker_command(consumer, 'load-rr', provider.host.ip,
                        consumer.host.ip, consumer.work/name, transport, size, window,
                        args.samples, gap), 'load-consumer')
                    wait_success(result)
                    after = snapshot(provider, consumer)
                    after_metrics = provider.snapshot()['tp_metrics']
                    row = json.loads(consumer.read(name))
                    status = rr_status(kind, row)
                    failed |= status == 'failed'
                    counters = counter_deltas(before, after)
                    counters['provider_tp'] = tp_metric_deltas(before_metrics, after_metrics)
                    run.record('load_rr', provider=provider.label, repeat=repeat, kind=kind, status=status,
                               transport=transport, bytes=size, window=window, fragment_gap_us=gap,
                               counters=counters, result=row)
            fanout_cases = [] if args.rr_only else [
                (repeat, 'in_link', rate) for repeat in range(1, args.repeats + 1)
                for rate in FANOUT_RATES]
            if getattr(args, 'target_100hz', False):
                fanout_cases.extend((repeat, 'target', 100) for repeat in range(1, args.repeats + 1))
            if args.overload:
                fanout_cases.extend([(1, 'overload', 200), (1, 'recovery', FANOUT_RATES[0])])
            for repeat, kind, rate in fanout_cases:
                before = snapshot(provider, consumer)
                name = f'{provider.label}-fanout-{repeat}-{kind}-{rate}.json'
                ready = str(Path(name).with_suffix('.ready'))
                provider.host.run(['rm', '-f', str(provider.work/'control.done')])
                result = run.spawn(consumer, worker_command(consumer, 'load-fanout', provider.host.ip,
                    consumer.host.ip, consumer.work/name, args.events, rate), 'load-consumer')
                consumer.wait_file(ready, result)
                command = f'notify {name} {SIZE} {args.events} {1_000_000 // rate}'
                provider.write('control', command)
                provider.wait_file('control.done', process, timeout=args.events/rate+10)
                wait_success(result, args.events/rate+10)
                after = snapshot(provider, consumer)
                row = json.loads(consumer.read(name))
                sent = json.loads(provider.read('control.done'))
                if sent['command'] != command:
                    raise RuntimeError('publication timing does not belong to this case')
                status = fanout_status(kind, row, sent)
                failed |= status in ('failed', 'invalid_pacing')
                run.record('load_fanout', provider=provider.label, repeat=repeat, kind=kind, status=status,
                           rate_hz=rate, offered_payload_bps=rate*SIZE*SUBSCRIBERS*8,
                           counters=counter_deltas(before, after), publication=sent, result=row)
        finally:
            if process.poll() is None:
                provider.write('control', 'stop')
                wait_success(process)
            run.record('load_idle', provider=provider.label, **provider.idle())
            proc, pid = provider.processes['daemon']
            provider.host.finish(proc, pid)
        if not args.rr_only and sdk_consumer_enabled(getattr(args, 'sdk_consumer', None), consumer.label):
            failed |= run_sdk_fanout(run, provider, consumer, args, wait_success)
    if failed:
        raise RuntimeError('load check failed; see per-case status and counters in observations.jsonl')
