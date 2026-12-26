import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import registry_find_sibling_115 as m

class T(unittest.TestCase):
    def test_status_bytes_wrap(self):
        st = m.Status.build(256, 257, "msg", severity=258)
        self.assertEqual((st.code, st.subcode, st.severity), (0, 1, 2))
        self.assertTrue(st.is_ok())
        self.assertEqual(st, m.Status(0, 1, "msg", 2))
    def test_in_range_unchanged(self):
        st = m.Status.build(4, 0, "Option not changeable: x")
        self.assertFalse(st.is_ok())
        self.assertEqual(st.code, 4)

if __name__ == "__main__":
    unittest.main()
