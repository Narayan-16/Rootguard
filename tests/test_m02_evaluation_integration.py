import json
import unittest
from datetime import datetime
from unittest.mock import patch

from modules.syscall_inspection import scan
from modules.syscall_inspection.evaluation import evaluate


class EvaluationTests(unittest.TestCase):
    def test_fixture_evaluation(self):
        result = evaluate()
        self.assertEqual(result["case_count"], 12)
        self.assertEqual(result["passed_count"], 12)
        self.assertEqual(result["confusion_counts"], {"tp": 2, "tn": 3, "fp": 0, "fn": 0})
        self.assertEqual(result["classified_labeled_cases"], 5)
        self.assertEqual(result["inconclusive_count"], 7)
        self.assertFalse(result["live_accuracy_established"])
        self.assertGreaterEqual(result["median_runtime_seconds"], 0)

    @patch("modules.syscall_inspection.syscall_checker.collect_kernel_identity",
           return_value={"status": "UNAVAILABLE", "build_id": None})
    def test_result_contract_and_json_roundtrip(self, _):
        result = scan()
        expected_keys = {"module_id", "module_name", "timestamp", "status", "findings",
                         "evidence", "execution_time_seconds", "errors", "comparison_complete"}
        self.assertEqual(set(result), expected_keys)
        self.assertEqual(result["module_id"], "M02")
        self.assertEqual(result["status"], "UNSUPPORTED")
        self.assertFalse(result["comparison_complete"])
        self.assertIsNotNone(datetime.fromisoformat(result["timestamp"]).tzinfo)
        self.assertEqual(json.loads(json.dumps(result)), result)


if __name__ == "__main__":
    unittest.main()
