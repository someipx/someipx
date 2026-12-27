import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, call

from two_host import Host
from remote_run import Run
import physical  # Makes the existing performance helpers available to the physical runner.
from physical_load import (FANOUT_RATES, FLOW_WARMUP_PACKETS, fanout_status, rr_status,
                           sdk_consumer_enabled, sdk_fanout_configs, session_queue_failures, tp_metric_deltas, udp_socket)
from vm_soak import healthy, restart_interruptions
from soak_results import slope, write_summary


class RunnerTests(unittest.TestCase):
    def test_linux_udp_queue_counts_are_selected_by_port(self):
        lines = ('Udp: InDatagrams NoPorts InErrors OutDatagrams RcvbufErrors SndbufErrors\n'
                 '194: 0A1FA8C0:7BB7 00000000:0000 07 00000000:00000000 00:00000000'
                 ' 00000000 1000 0 1121360 2 0000000024d1b99a 37\n')
        self.assertEqual(udp_socket(lines, 31671), dict(service_inode=1121360, service_drops=37))
        with self.assertRaisesRegex(RuntimeError, 'got 0'):
            udp_socket(lines, 31672)

    def test_fanout_distinguishes_underload_overload_and_source_pacing(self):
        self.assertEqual(FANOUT_RATES, (10, 25, 50))
        row = dict(sent_per_subscriber=100, duplicates=0, errors=0, lost=0)
        sent = dict(accepted=100, interval_us=5000, max_lateness_us=1000, loop_elapsed_us=501000)
        self.assertEqual(fanout_status('recovery', row, sent), 'passed')
        self.assertEqual(fanout_status('target', row, sent), 'passed')
        self.assertEqual(fanout_status('target', dict(row, lost=1), sent), 'failed')
        self.assertEqual(fanout_status('in_link', dict(row, lost=1), sent), 'failed')
        self.assertEqual(fanout_status('overload', dict(row, lost=1), sent), 'overload_observed')
        self.assertEqual(fanout_status('overload', dict(row, errors=1), sent), 'failed')
        self.assertEqual(fanout_status('in_link', row, dict(sent, max_lateness_us=8000)), 'invalid_pacing')

    def test_session_queue_failures_are_per_run(self):
        empty = {'metrics': {}}
        failed = {'metrics': {'session_queue_failure': 14}}
        self.assertEqual(session_queue_failures(empty, empty), 0)
        self.assertEqual(session_queue_failures(empty, failed), 14)
        self.assertEqual(session_queue_failures(failed, failed), 0)
        self.assertEqual(session_queue_failures(failed, {'metrics': {'session_queue_failure': 16}}), 2)

    def test_sdk_fanout_config_and_tp_metric_deltas(self):
        prov, cons = sdk_fanout_configs('192.0.2.10', 'eth0', '192.0.2.20', 'eth1',
                                        instances=16, udp_receive_bytes=4194304)
        self.assertEqual(prov.count('[[services]]'), 16)
        self.assertEqual(prov.count('repetitions='), 1)
        self.assertIn('cyclic_offer_ms=300', prov)
        self.assertIn('instance_id=16', prov)
        self.assertIn('udp_port=31687', prov)
        self.assertIn('udp_receive_bytes=4194304', prov)
        self.assertEqual(cons.count('[[services]]'), 16)
        self.assertIn('instance_id=16', cons)
        self.assertIn('udp_receive_bytes=4194304', cons)
        self.assertEqual(
            tp_metric_deltas({'tp_session_superseded': 2, 'tp_timeouts': 1},
                             {'tp_session_superseded': 5, 'tp_timeouts': 1}),
            {'tp_timeouts': 0, 'tp_session_superseded': 3,
             'tp_resource_rejections': 0, 'tp_invalid_segments': 0},
        )
        self.assertFalse(sdk_consumer_enabled(None, 'local'))
        self.assertFalse(sdk_consumer_enabled(None, 'remote'))
        self.assertTrue(sdk_consumer_enabled('local', 'local'))
        self.assertFalse(sdk_consumer_enabled('local', 'remote'))
        self.assertFalse(sdk_consumer_enabled('remote', 'local'))
        self.assertTrue(sdk_consumer_enabled('remote', 'remote'))
        self.assertTrue(sdk_consumer_enabled('both', 'local'))
        self.assertTrue(sdk_consumer_enabled('both', 'remote'))

    def test_tight_echo_only_treats_missing_replies_as_an_observed_limit(self):
        self.assertGreaterEqual(FLOW_WARMUP_PACKETS, 96)
        timeout = dict(failed=True, message='response deadline')
        self.assertEqual(rr_status('tight', timeout), 'observed_loss')
        self.assertEqual(rr_status('paced', timeout), 'failed')
        self.assertEqual(rr_status('tight', dict(timeout, failure_direction='client_send')), 'failed')
        self.assertEqual(rr_status('tight', dict(timeout, message='unmatched response')), 'failed')

    def test_ssh_keepalive_and_argument_quoting(self):
        host=Host('/sdk','192.0.2.1','eth0','test-host')
        command=host.command(['cat',"/tmp/a b's"])
        self.assertIn('ServerAliveInterval=30',command)
        self.assertIn('ServerAliveCountMax=6',command)
        import shlex
        self.assertEqual(shlex.split(command[-1]),['cat',"/tmp/a b's"])

    def test_file_commands_are_replaced_atomically_without_temporary_residue(self):
        with tempfile.TemporaryDirectory() as tmp:
            host=Host(tmp,'127.0.0.1','lo')
            path=Path(tmp)/'commands'/'next'
            for text in ('1 3','2 100003'):
                host.write(path,text)
                self.assertEqual(path.read_text(),text)
                self.assertEqual(list(path.parent.iterdir()),[path])

    def test_cleanup_kills_remote_process_not_ssh_client(self):
        host=Host('/sdk','192.0.2.1','eth0','test-host')
        host.send_signal=Mock()
        process=Mock();process.poll.return_value=None
        process.wait.side_effect=[subprocess.TimeoutExpired('ssh',10),0]
        host.finish(process,Path('/tmp/run/app.pid'))
        self.assertEqual(host.send_signal.call_args_list,[
            call(Path('/tmp/run/app.pid'),'SIGCONT',False),
            call(Path('/tmp/run/app.pid'),'SIGINT',False),
            call(Path('/tmp/run/app.pid'),'SIGKILL',False)])
        process.terminate.assert_not_called()

    def test_controller_failure_still_reaps_child_and_removes_remote_work(self):
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)/'result'
            with self.assertRaisesRegex(ValueError,'injected'):
                with Run(out) as run:
                    node=run.node(Host(tmp,'127.0.0.1','lo'),'local',False)
                    proc=run.spawn(node,['python3','-c','import time;time.sleep(300)'],'app')
                    node.wait_file('app.pid',proc)
                    sample=node.process_samples()['app']
                    self.assertGreater(sample['rss_kib'],0)
                    self.assertGreater(sample['fd'],0)
                    run.record('sample',rss_kib=1)
                    self.assertIn('sample',(out/'observations.jsonl').read_text())
                    raise ValueError('injected')
            self.assertIsNotNone(proc.poll())
            self.assertFalse(node.work.exists())
            self.assertEqual(json.loads((out/'results.json').read_text())['status'],'failed')
            self.assertTrue((out/'local-files.tar').is_file())

    def test_normal_window_does_not_tolerate_transport_or_notification_errors(self):
        good=dict(errors=0,duplicates=0,reordered=0,gaps=0)
        healthy(good)
        for key in good:
            with self.assertRaises(RuntimeError):healthy(dict(good,**{key:1}))

    def test_only_explicit_restart_interval_allows_interrupted_tp_event(self):
        before=dict(errors=0,duplicates=0,reordered=0,gaps=0)
        after=dict(before,errors=1,gaps=1)
        self.assertEqual(restart_interruptions(before,after),dict(errors=1,gaps=1))
        with self.assertRaises(RuntimeError):healthy(after)
        with self.assertRaises(RuntimeError):restart_interruptions(before,dict(after,duplicates=1))

    def test_rss_slope_uses_hours_and_never_joins_different_pids(self):
        self.assertEqual(slope([(0,100),(3600,200),(7200,300)]),100)
        self.assertIsNone(slope([(0,100)]))
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)
            rows=[dict(event='sample',elapsed_s=t,hosts={'test':dict(processes={
                'daemon':dict(pid=pid,rss_kib=rss,fd=16,cpu_seconds=0)})})
                for t,pid,rss in [(0,1,100),(3600,1,200),(7200,2,300)]]
            (out/'observations.jsonl').write_text(''.join(json.dumps(r)+'\n' for r in rows))
            result=write_summary(out)
            self.assertEqual(result['periodic_samples'],3)
            first,second=result['processes']
            self.assertEqual(first['slope_kib_per_hour'],100)
            self.assertEqual(second['pid'],2)
            self.assertIsNone(second['slope_kib_per_hour'])


if __name__=='__main__':unittest.main()
