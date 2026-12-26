import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import stats_emit_caller_7dfc0_115 as m

class T(unittest.TestCase):
    def test_bucket_heads_survive_rehash(self):
        table = m.HashTable()
        keys = [object() for _ in range(10)]
        for key in keys:
            self.assertTrue(table.insert(key))
        occupied = {id(k) % table.bucket_count for k in keys}
        filled = {i for i, b in enumerate(table.buckets) if b is not None}
        self.assertEqual(filled, occupied)
        for key in keys:
            self.assertTrue(table.find(key))

if __name__ == "__main__":
    unittest.main()
