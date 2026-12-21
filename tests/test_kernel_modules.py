import unittest
from modules.kernel_modules import scan

class KernelModuleContractTests(unittest.TestCase):
    def test_unimplemented_backend_is_explicitly_unsupported(self):
        result = scan()
        self.assertEqual(result["module_id"], "M04")
        self.assertEqual(result["status"], "UNSUPPORTED")
        self.assertFalse(result["comparison_complete"])

if __name__ == "__main__":
    unittest.main()
