import os, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import table_factory_role9_115 as m

def source(role_value):
    src = m.BlockBasedTableFactory()
    ctrl = m.ControlBlock(0x1000)
    src.cache_shared = m.SharedPtr("cache", ctrl)
    src.role_map = m.RoleMap({9: role_value})
    return src, ctrl

class CopyFactoryCacheShared(unittest.TestCase):
    def test_destination_gets_own_copy_and_addref(self):
        src, ctrl = source(1)  # no holder build
        dst = m.copy_factory(src)
        self.assertIsNot(dst.cache_shared, src.cache_shared)
        self.assertEqual(ctrl.use, 2)

    def test_holder_build_counts_destination_copy(self):
        src, ctrl = source(0)  # holder + impl copy
        dst = m.copy_factory(src)
        self.assertIsNot(dst.cache_shared, src.cache_shared)
        # source + destination copy + impl copy
        self.assertEqual(ctrl.use, 3)

    def test_releasing_destination_keeps_source(self):
        src, ctrl = source(1)
        dst = m.copy_factory(src)
        dst.cache_shared.release()
        self.assertFalse(src.cache_shared.is_null())
        self.assertEqual(ctrl.use, 1)

if __name__ == "__main__":
    unittest.main()
