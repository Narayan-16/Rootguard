import unittest
from modules.file_integrity import scan

class FileIntegrityContractTests(unittest.TestCase):
    def test_missing_baseline_is_explicitly_unsupported(self):
        result = scan()
        self.assertEqual(result["module_id"], "M03")
        self.assertEqual(result["status"], "UNSUPPORTED")
        self.assertFalse(result["comparison_complete"])

if __name__ == "__main__":
    unittest.main()
