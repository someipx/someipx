"""Local checks for the independent-stack test configuration and wire verdicts."""
import unittest
from pathlib import Path
from unittest.mock import patch

from run_vsomeip import GROUP, MULTICAST, peer_config, verify_wire


class ConfigurationTests(unittest.TestCase):
    def test_provider_tp_and_multicast(self):
        config = peer_config('192.168.64.2', '192.168.64.2', True)
        service = config['services'][0]
        self.assertNotIn('unicast', service)
        self.assertEqual(service['someip-tp']['service-to-client'], ['0x1', '0x8001', '0x8004'])
        self.assertEqual(service['eventgroups'][2]['threshold'], 1)
        self.assertEqual(service['eventgroups'][2]['multicast']['address'], MULTICAST)
        self.assertEqual(config['service-discovery']['multicast'], GROUP)
        self.assertNotIn('wait_route_netlink_notification', config['service-discovery'])

    def test_consumer_tp_requires_remote_address(self):
        config = peer_config('192.168.64.2', '192.168.64.1', False)
        self.assertEqual(config['services'][0]['unicast'], '192.168.64.1')
        self.assertEqual(config['services'][0]['someip-tp']['client-to-service'], ['0x1'])

    def test_capture_cannot_pass_without_multicast_tp(self):
        provider, consumer = '192.168.64.1', '192.168.64.2'
        entries = [dict(kind=0, source=consumer, target=GROUP, ttl=7)]
        entries += [dict(kind=1, source=provider, target=GROUP, ttl=ttl) for ttl in (7,0)]
        for group in (1,2,3):
            entries.extend(dict(kind=kind, source=source, group=group, ttl=ttl)
                           for kind, source, ttl in ((6,consumer,7),(7,provider,7),(6,consumer,0)))
        udp = [dict(source=source, target=target, method=method, kind=kind)
               for source, target, method, kind in ((consumer,provider,1,0x20),
                                                   (provider,consumer,1,0xa0),
                                                   (consumer,provider,3,1),
                                                   (provider,consumer,0x8001,0x22))]
        data = dict(sd=entries, someip_udp=udp, tcp_segments=1)
        with patch('run_vsomeip.analyse', return_value=data):
            with self.assertRaisesRegex(AssertionError, 'multicast_tp_event.*False'):
                verify_wire(Path('unused.pcap'), provider, consumer)
            udp.append(dict(source=provider, target=MULTICAST, method=0x8004, kind=0x22))
            self.assertTrue(all(verify_wire(Path('unused.pcap'), provider, consumer).values()))


if __name__ == '__main__':
    unittest.main()
