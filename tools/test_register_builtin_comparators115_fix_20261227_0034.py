import os, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import register_builtin_comparators115 as m

class TestDuplicateComparator(unittest.TestCase):
    def test_existing_entry_kept_and_rest_register(self):
        registry = m.Registry()
        registry.entries["leveldb.BytewiseComparator"] = (111, 222)
        out = m.register_builtin_comparators(
            registry, m.NameCache(pre_built=True))
        self.assertEqual(out[0],
                         ("leveldb.BytewiseComparator", 111, 222))
        self.assertEqual([name for name, _mgr, _stub in out],
                         [m.BLOCKS[f]["name"] for f in m.BLOCK_ORDER])
        self.assertEqual(registry.duplicates, 1)
        self.assertEqual(len(registry.entries), 3)

if __name__ == "__main__":
    unittest.main()
