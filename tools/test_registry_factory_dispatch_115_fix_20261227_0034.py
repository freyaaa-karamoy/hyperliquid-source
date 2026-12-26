import os, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import registry_factory_dispatch_115 as m

class TestEncryptionLibraryGrouping(unittest.TestCase):
    def test_entries_grouped_by_type(self):
        lib = m.encryption_library()
        providers = lib.entries[m.TYPE_ENCRYPTION_PROVIDER]
        self.assertEqual([e.pattern for e in providers], ["CTR", "1://test"])
        self.assertEqual([e.record.invoker for e in providers],
                         [0x5FF6D60, 0x5FF6A00])
        ciphers = lib.entries[m.TYPE_BLOCK_CIPHER]
        self.assertEqual([e.pattern for e in ciphers], ["ROT13"])
        self.assertEqual(ciphers[0].record.invoker, 0x5FF7120)

if __name__ == "__main__":
    unittest.main()
