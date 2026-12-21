"""Check stability measurements and fault-control mechanics without a VM."""
import unittest
from lifecycle import resource_summary


class ResourceTests(unittest.TestCase):
    def test_cpu_and_rss_units(self):
        rows=[]
        for second in (0,10,20,30):
            processes={name:dict(rss_kib=1000+second,fds=8,cpu_seconds=second/10)
                       for name in ('sdk','daemon')}
            processes['vsomeip']=dict(rss_kib=2000,fds=12,cpu_ticks=second*5,clock_ticks_per_second=100)
            rows.append(dict(elapsed_s=second,processes=processes))
        result=resource_summary(rows)
        self.assertAlmostEqual(result['daemon']['cpu_mean_percent'],10)
        self.assertAlmostEqual(result['vsomeip']['cpu_mean_percent'],5)
        self.assertAlmostEqual(result['sdk']['rss_slope_kib_per_hour'],3600)
        self.assertEqual(result['vsomeip']['rss_slope_kib_per_hour'],0)
        self.assertEqual(result['sdk']['fds_end'],8)

    def test_single_sample_does_not_invent_a_growth_rate(self):
        processes={name:dict(rss_kib=1000,fds=8,cpu_seconds=0,cpu_ticks=0,clock_ticks_per_second=100)
                   for name in ('sdk','daemon','vsomeip')}
        result=resource_summary([dict(elapsed_s=.2,processes=processes)])
        self.assertIsNone(result['sdk']['rss_slope_kib_per_hour'])
        self.assertIsNone(result['vsomeip']['cpu_mean_percent'])


class NeighborCounterTests(unittest.TestCase):
    def test_arp_drops_use_the_kernel_counter_not_capture_drops(self):
        import struct
        from neighbor import counters
        raw=struct.pack('=16I',*range(16))
        self.assertEqual(counters(raw)['dropped'],9)
        self.assertEqual(counters(raw)['held'],15)
        with self.assertRaises(ValueError):counters(raw[:-4])


if __name__=='__main__':unittest.main()
