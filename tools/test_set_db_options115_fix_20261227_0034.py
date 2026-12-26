import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import set_db_options115 as m

class T(unittest.TestCase):
    def test_status_bytes_wrap(self):
        st = m.Status(256, 257, 258, None)
        self.assertEqual((st.code, st.subcode, st.severity), (0, 1, 2))
        self.assertTrue(st.is_ok())
        self.assertEqual(m.status_tostring(st), "OK")
        self.assertEqual(st.image()[:3], bytes([0, 1, 2]))
    def test_in_range_unchanged(self):
        st = m.Status(4, 0, 0, "bad")
        self.assertEqual(m.status_tostring(st), "Invalid argument: bad")

if __name__ == "__main__":
    unittest.main()
