import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import spot_deploy_charge_115 as m

class T(unittest.TestCase):
    def test_ceil_fee_is_u64(self):
        self.assertEqual(m.ceil_div100(-1), (2**64 - 1 + 99) // 100)
        self.assertEqual(m.ceil_div100(101), 2)
    def test_rate_x_is_u64(self):
        self.assertEqual(m.rate_spec(-1, 1.0), 2**64 - 1)
        self.assertEqual(m.rate_spec(5, 1.0), 5)
    def test_rowget_idx_is_u64(self):
        self.assertEqual(m.rowget_spec(3, 0x1000, -1), "panic_row")
        self.assertEqual(m.rowget_spec(3, 0x1000, 2), 0x1000 + 2 * m.ROW_STRIDE)
    def test_usdc_block_is_u64(self):
        self.assertEqual(m.usdc_spec(2**64), "alloc_error")

if __name__ == "__main__":
    unittest.main()
