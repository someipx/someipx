import unittest

from ets_tester import cases


class Selection(unittest.TestCase):
    def test_subsets_are_exact_and_follow_specification_order(self):
        ids = ['SOMEIP_ETS_168', 'SOMEIP_ETS_086']
        selected = cases([','.join(ids), ids[0]])
        self.assertEqual([row['id'] for row in selected], sorted(ids))
        self.assertEqual(cases([ids[0]]), [selected[1]])

    def test_unknown_id_is_an_error_even_in_a_valid_subset(self):
        with self.assertRaisesRegex(ValueError, 'SOMEIP_ETS_000'):
            cases(['SOMEIP_ETS_086,SOMEIP_ETS_000'])

    def test_catalog_includes_complete_session_wrap(self):
        rows = cases([])
        self.assertEqual(len(rows), 137)
        for row in rows:
            self.assertTrue(row['expected'])
            self.assertTrue(row['input'])
        [wrap] = cases(['SOMEIP_ETS_152'])
        self.assertEqual((wrap['action'], wrap['input']['find_count']), ('session_wrap', 65537))
        self.assertNotIn('unavailable', {r['action'] for r in rows})
