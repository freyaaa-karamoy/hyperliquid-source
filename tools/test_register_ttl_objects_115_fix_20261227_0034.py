import os, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import register_ttl_objects_115 as m

class TestCreateFindsTtlLibrary(unittest.TestCase):
    def test_ttl_library_not_first(self):
        registry = m.ObjectRegistry()
        registry.append_library(m.ObjectLibrary("other"))
        m.register_ttl_objects(registry)
        obj = m.create(registry, "CompactionFilter", "TtlCompactionFilter")
        self.assertIsInstance(obj, m.TtlCompactionFilter)
        slot = m.OutSlot()
        merged = m.create(registry, "MergeOperator", "TtlMergeOperator", slot)
        self.assertIsInstance(merged, m.TtlMergeOperator)
        self.assertIs(slot.ptr, merged)

if __name__ == "__main__":
    unittest.main()
