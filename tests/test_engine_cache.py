# SPDX-License-Identifier: GPL-3.0-or-later
import unittest
from modules.engine_state import prepare_metadata


class CacheTests(unittest.TestCase):
    def setUp(self):
        self.images = {'static': {'id': 'new-static'}, 'pe': {'id': 'new-pe'}}
        self.data = {'static_status': 'completed', 'yara_status': 'COMPLETED',
                     'hextopsy': {'binwalk': 'COMPLETED'}, 'yara_matches': ['rule'],
                     'cape_status': 'reported', 'speakeasy_status': 'reported',
                     'analysis_engines': {'static': {'id': 'old-static'},
                                          'pe': {'id': 'old-pe'}}}

    def test_update_invalidates_static_and_yara_without_touching_dynamic(self):
        prepare_metadata(self.data, self.images)
        self.assertEqual(self.data['static_status'], 'pending')
        self.assertEqual(self.data['yara_status'], 'pending')
        self.assertNotIn('hextopsy', self.data)
        self.assertNotIn('yara_matches', self.data)
        self.assertEqual(self.data['cape_status'], 'reported')
        self.assertEqual(self.data['speakeasy_status'], 'reported')
        self.assertNotIn('static', self.data['analysis_engines'])

    def test_same_image_preserves_cache(self):
        self.data['analysis_engines'].update(self.images)
        prepare_metadata(self.data, self.images)
        self.assertEqual(self.data['static_status'], 'completed')
        self.assertEqual(self.data['yara_status'], 'COMPLETED')
        self.assertIn('hextopsy', self.data)

    def test_only_pe_changed_preserves_cached_static_tools(self):
        self.data['analysis_engines']['static'] = self.images['static']
        prepare_metadata(self.data, self.images)
        self.assertEqual(self.data['static_status'], 'pending')
        self.assertIn('hextopsy', self.data)
        self.assertNotIn('yara_matches', self.data)

    def test_old_reports_without_provenance_are_reanalyzed(self):
        del self.data['analysis_engines']
        prepare_metadata(self.data, self.images)
        self.assertNotIn('hextopsy', self.data)
        self.assertEqual(self.data['analysis_engines']['pe_inspector'], self.images['pe'])


if __name__ == '__main__':
    unittest.main()
