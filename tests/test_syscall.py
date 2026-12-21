import unittest
from modules.syscall_inspection import scan

class SyscallModuleContractTests(unittest.TestCase):
    def test_unavailable_backend_is_not_reported_as_match(self):
        result = scan()
        self.assertEqual(result["module_id"], "M02")
        self.assertEqual(result["status"], "UNSUPPORTED")
        self.assertFalse(result["comparison_complete"])

if __name__ == "__main__":
    unittest.main()
