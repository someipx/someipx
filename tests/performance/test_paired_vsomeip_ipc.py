import unittest
from pathlib import Path
from unittest.mock import patch

from paired_vsomeip_ipc import VS_REVISION, pairs, validate, verify_checkout, vs_config


class PairTests(unittest.TestCase):
    def test_config_disables_external_transport_and_tracing(self):
        config = vs_config('test-network', 4)
        self.assertNotIn('services', config)
        self.assertFalse(config['service-discovery']['enable'])
        self.assertEqual(config['tracing']['enable'], 'false')
        self.assertEqual(config['routing'], 'routingmanagerd')
        self.assertEqual({row['name'] for row in config['applications']},
                         {'routingmanagerd', 'performance', *(f'ipc-client-{i}' for i in range(4))})
        self.assertEqual(set(config['npdu-default-timings'].values()), {'0'})

    def test_alternated_order_and_equivalence(self):
        case = ('ipc', 64, 4, 100)
        self.assertEqual(list(pairs([case], 2)), [
            (1, case, ('someipx', 'vsomeip')),
            (2, case, ('vsomeip', 'someipx')),
        ])
        row = dict(payload_bytes=64, clients=4, samples_per_client=100,
                   warmup_per_client=50, ipc_completion='registered', errors=0)
        validate(row, case)
        with self.assertRaises(ValueError):
            validate(dict(row, ipc_completion='once'), case)

    @patch('paired_vsomeip_ipc.subprocess.check_output')
    def test_clean_checkout_is_required(self, command):
        command.side_effect = [VS_REVISION, '']
        self.assertEqual(verify_checkout(Path('.')), VS_REVISION)
        command.side_effect = [VS_REVISION, ' M test.txt']
        with self.assertRaises(ValueError):
            verify_checkout(Path('.'))
        command.side_effect = ['bogus']
        with self.assertRaises(ValueError):
            verify_checkout(Path('.'))


if __name__ == '__main__':
    unittest.main()
