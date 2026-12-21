import unittest
from modules.process_detection import scan

class ProcessModuleContractTests(unittest.TestCase):
    def test_unimplemented_module_reports_unsupported(self):
        result = scan()
        self.assertEqual(result["module_id"], "M01")
        self.assertEqual(result["status"], "UNSUPPORTED")
        self.assertFalse(result["comparison_complete"])

if __name__ == "__main__":
    unittest.main()
