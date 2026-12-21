"""Bidirectional sustained traffic, malformed input and restart recovery over SSH."""
import argparse
import json
from pathlib import Path
import subprocess
import threading
import time

from physical import bundle, worker
from remote_run import Run, add_hosts, hosts
from two_host import configuration
from soak_results import write_summary


def status(node):
    return json.loads(node.read('consumer.status'))


def checkpoint(run, directions, number, generation, timeout=30):
    for provider, consumer in directions:
        consumer.write('consumer.command',f'{number} {generation}')
    deadline=time.monotonic()+timeout
    while True:
        values=[]
        for provider, consumer in directions:
            if any(consumer.processes[name][0].poll() is not None for name in ('daemon','consumer')):
                raise RuntimeError(f'{consumer.label}: workload exited during recovery')
            if consumer.exists('consumer.status'):values.append(status(consumer))
        if len(values)==len(directions) and all(v['checkpoint']==number for v in values):
            run.record('checkpoint',number=number,generation=generation,consumers=values)
            return values
        if time.monotonic()>=deadline:raise TimeoutError(f'checkpoint {number}: {values}')
        time.sleep(.2)


def start_app(run, node, role, generation):
    # Status and stop files belong to this generation, not to a prior process.
    node.host.run(['rm','-f',*[str(node.work/f'{role}.{suffix}') for suffix in ('status','json','stop','command')]])
    return run.spawn(node,[node.binary('network_acceptance'),role,node.work/'sdk',node.work/'config.toml',
                           node.work/(role+'.json'),node.work/(role+'.stop'),'sustained',generation],role)


def stop_app(node,role):
    node.write(role+'.stop','stop')
    proc,_=node.processes[role]
    if proc.wait(timeout=15)!=0:raise RuntimeError(f'{node.label}: {role} shutdown failed')


def healthy(value):
    if value['errors'] or value['duplicates'] or value['reordered'] or value['gaps']:
        raise RuntimeError(f'normal-window traffic failed: {value}')


def restart_interruptions(before, after):
    # Killing a publisher can interrupt its current TP event. The normal-window
    # counters were checked immediately before the kill; only this explicit
    # restart interval may contain lost events or transport errors.
    if after['duplicates'] or after['reordered']:
        raise RuntimeError(f'notification failure across recovery: {after}')
    return {key:after[key]-before[key] for key in ('errors','gaps')}


def main():
    parser=argparse.ArgumentParser(description=__doc__);add_hosts(parser)
    parser.add_argument('--output',required=True,type=Path)
    parser.add_argument('--seconds',required=True,type=int)
    parser.add_argument('--hold',type=int,default=240)
    parser.add_argument('--sample-seconds',type=int,default=60)
    parser.add_argument('--capture-tp',action='store_true',help='bounded 2 x 8 MB rotating header captures; requires sudo -n tcpdump')
    args=parser.parse_args()
    if min(args.seconds,args.hold,args.sample_seconds)<1:parser.error('durations must be positive')
    with Run(args.output) as run:
        pair=hosts(args);directions=[];captures=[]
        for index,(p,c) in enumerate((pair,pair[::-1])):
            nodes=[]
            for role,h in (('provider',p),('consumer',c)):
                n=run.node(h,f'{index}-{role}',args.packages);nodes.append(n);bundle(n)
                cfg=configuration(h,role=='provider')
                cfg=cfg.replace('[domains.discovery]','tp_reassembly_timeout_ms=300\n[domains.discovery]')
                for a,b in [('30490',str(32790+index)),('30571',str(32771+index*10)),
                            ('30572',str(32772+index*10)),('30573',str(32773+index*10)),
                            ('239.255.43.78',f'239.255.127.{90+index*2}'),
                            ('239.255.43.79',f'239.255.127.{91+index*2}')]:cfg=cfg.replace(a,b)
                run.daemon(n,cfg)
                run.record('baseline',host=n.label,**n.idle())
                if args.capture_tp:
                    stream=run.stack.enter_context((run.output/(n.label+'-capture.log')).open('wb'))
                    pid=n.work/'capture.pid'
                    owner=h.run(['id','-un'],capture_output=True,text=True).stdout.strip()
                    process=h.start(['tcpdump',*(['-Z',owner] if h.remote else []),'-U','-n','-i',h.interface,'-s','80','-C','8','-W','2',
                        '-w',str(n.work/'wire.pcap'),f'udp port {32771+index*10}'],pid,stream,sudo=h.remote)
                    captures.append(process)
                    run.stack.callback(h.finish,process,pid,h.remote)
            directions.append(tuple(nodes))
        live=time.monotonic();deadline=live+args.seconds;generation=0
        total_cycles={n.label:0 for _,n in directions}
        stopped=threading.Event();snapshot_lock=threading.Lock();sampling_errors=[]
        def sample():
            next_sample=live+args.sample_seconds
            while not stopped.wait(max(0,next_sample-time.monotonic())):
                try:
                    with snapshot_lock:
                        run.record('sample',generation=generation,
                                   hosts={n.label:n.snapshot() for pair in directions for n in pair})
                except Exception as error:
                    sampling_errors.append(error)
                    run.record('sample_failed',error=str(error))
                next_sample+=args.sample_seconds
        sampler=threading.Thread(target=sample,name='soak-sampler');sampler.start()
        def stop_sampler():
            stopped.set();sampler.join(timeout=150)
            if sampler.is_alive():raise RuntimeError('resource sampler failed to stop')
        run.stack.callback(stop_sampler)
        while time.monotonic()<deadline:
            generation+=1
            for provider,consumer in directions:
                start_app(run,consumer,'consumer',generation)
                start_app(run,provider,'provider',generation)
            checkpoint(run,directions,1,generation)
            # Abnormal traffic comes from the consumer's physical IP, concurrently
            # with its SDK traffic. Its independent source does not share SDK IDs.
            for i,(provider,consumer) in enumerate(directions):
                consumer.host.run(['rm','-f',str(consumer.work/'abnormal.stop')])
                run.spawn(consumer,worker(consumer,'abnormal',consumer.host.ip,provider.host.ip,
                    32771+i*10,32772+i*10,32790+i,consumer.work/'abnormal.stop'),'abnormal')
            until=min(deadline,time.monotonic()+args.hold)
            prior={n.label:status(n)['cycles'] for _,n in directions}
            while time.monotonic()<until:
                time.sleep(min(5,max(.01,until-time.monotonic())))
                if sampling_errors:raise RuntimeError('resource sampling failed') from sampling_errors[0]
                if any(p.poll() is not None for p in captures):raise RuntimeError('packet capture stopped unexpectedly')
                for provider,consumer in directions:
                    for n,name in ((provider,'provider'),(consumer,'consumer'),(consumer,'abnormal')):
                        if n.processes[name][0].poll() is not None:
                            raise RuntimeError(f'{n.label}: {name} exited in normal window')
                    value=status(consumer);healthy(value)
                    if value['cycles']<=prior[consumer.label] and time.monotonic()+1<until:
                        raise RuntimeError(f'{consumer.label}: workload made no progress: {value}')
                    prior[consumer.label]=value['cycles']
            for _,consumer in directions:
                consumer.write('abnormal.stop','stop')
                if consumer.processes['abnormal'][0].wait(timeout=10)!=0:
                    raise RuntimeError('abnormal-input recovery probe failed')
            views={n.label:n.snapshot() for pair in directions for n in pair}
            before={n.label:status(n) for _,n in directions}
            for value in before.values():healthy(value)
            run.record('before_restart',generation=generation,consumers=before,
                       hosts=views)
            # Alternate graceful and forced application loss. Consumers stay alive
            # across Offer expiry, validate the old token and rebuild subscriptions.
            for provider,_ in directions:
                run.record('fault_begin',generation=generation,provider=provider.label,
                           signal='SIGKILL' if generation%2 else 'graceful_stop')
                if generation%2:
                    proc,pid=provider.processes['provider'];provider.host.send_signal(pid,'SIGKILL');proc.wait(timeout=10)
                else:stop_app(provider,'provider')
            time.sleep(8.2)
            for provider,_ in directions:start_app(run,provider,'provider',generation+100000)
            recovered=checkpoint(run,directions,2,generation+100000)
            interruptions={}
            for (_,consumer),value in zip(directions,recovered):
                if value['stale_rejections']<1:raise RuntimeError(f'old token not rejected: {value}')
                interruptions[consumer.label]=restart_interruptions(before[consumer.label],value)
            # Only expected transport failures in the declared restart window may
            # change. Payload corruption and duplicate/reordered delivery still fail.
            run.record('recovered',generation=generation,consumers=recovered,expected_interruptions=interruptions)
            for provider,consumer in directions:
                stop_app(consumer,'consumer');stop_app(provider,'provider')
                final=json.loads(consumer.read('consumer.json'));total_cycles[consumer.label]+=final['cycles']
            time.sleep(.7)
            for pair in directions:
                for n in pair:run.record('idle',generation=generation,host=n.label,**n.idle())
            # Periodically force an actual daemon restart as well. The next round
            # reconnects both SDK applications to fresh daemon sessions.
            if generation%4==0:
                # Keep the reverse-direction daemons alive for the full RSS
                # trend; restart only the forward pair in this fault scenario.
                # A sample must not attempt diagnostic IPC midway through a restart.
                with snapshot_lock:
                    for pair in directions[:1]:
                        for n in pair:
                            proc,pid=n.processes['daemon'];n.host.send_signal(pid,'SIGKILL');proc.wait(timeout=10)
                            n.host.run(['rm','-f',str(n.work/'sdk')])
                            run.daemon(n,n.read('config.toml'))
                run.record('daemon_restart',generation=generation)
        stop_sampler()
        if sampling_errors:raise RuntimeError('resource sampling failed') from sampling_errors[0]
        for pair in directions:
            for n in pair:run.record('final_idle',host=n.label,**n.idle())
        run.record('soak_result',requested_seconds=args.seconds,workload_seconds=time.monotonic()-live,
                   generations=generation,cycles=total_cycles,normal_window_errors=0)
        write_summary(run.output)


if __name__=='__main__':main()
