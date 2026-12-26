import os, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import systemclock_installers_115 as m

class OptionsVectorSsoUtf8(unittest.TestCase):
    def test_multibyte_name_over_15_bytes_is_heap(self):
        v = m.OptionsVector()
        rec = v.append("\u00e9" * 8, 1, 2)  # 8 chars, 16 UTF-8 bytes
        self.assertTrue(rec["heap"])

    def test_multibyte_name_at_15_bytes_is_inline(self):
        v = m.OptionsVector()
        rec = v.append("\u00e9" * 7 + "a", 1, 2)  # 15 UTF-8 bytes
        self.assertFalse(rec["heap"])

    def test_ascii_boundary_unchanged(self):
        v = m.OptionsVector()
        self.assertFalse(v.append("a" * 15, 1, 2)["heap"])
        self.assertTrue(v.append("a" * 16, 1, 2)["heap"])

if __name__ == "__main__":
    unittest.main()
