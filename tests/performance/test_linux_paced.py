import unittest
from unittest.mock import patch

from linux_paced import configured_local_ipv4, provider_interface, safe_rate, wire_config
from rr_window import measure


class LinuxPacedTests(unittest.TestCase):
    def test_rate_limits_and_window(self):
        self.assertEqual(safe_rate(64, 45), 45)
        self.assertEqual(safe_rate(1400, 45), 45)
        self.assertEqual(safe_rate(65536, 12), 12)
        for size, rate in [(64, 46), (65536, 13), (64, 0)]:
            with self.assertRaises(ValueError):
                safe_rate(size, rate)
        with self.assertRaisesRegex(ValueError, 'one request in flight'):
            measure('127.0.0.1', 1, False, 64, 2, 4, max_rps=45)

    def test_ports_and_discovery(self):
        sx, vs = wire_config(32749, 32750, 'unit-case', '192.0.2.2', 'test-nic')
        self.assertNotIn('[domains.discovery]', sx)
        self.assertIn('interface="test-nic"', sx)
        self.assertIn('address="192.0.2.2"', sx)
        self.assertEqual(vs['unicast'], '192.0.2.2')
        self.assertIn('udp_port=32749', sx)
        self.assertIn('tcp_port=32750', sx)
        self.assertFalse(vs['service-discovery']['enable'])
        self.assertEqual(vs['services'][0]['unreliable'], '32749')
        self.assertEqual(vs['services'][0]['reliable']['port'], '32750')
        self.assertEqual(vs['network'], 'unit-case')

    @patch.dict('os.environ', {'SX_PACED_PROVIDER_IP': '192.0.2.5',
                              'SX_PACED_CLIENT_IP': '224.0.0.2',
                              'SX_PACED_PROVIDER_INTERFACE': 'br-test'})
    def test_config_uses_operator_values_and_rejects_multicast_peer(self):
        self.assertEqual(configured_local_ipv4('SX_PACED_PROVIDER_IP'), '192.0.2.5')
        self.assertEqual(provider_interface(), 'br-test')
        with self.assertRaises(ValueError):
            configured_local_ipv4('SX_PACED_CLIENT_IP')
