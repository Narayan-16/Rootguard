"""Scope policy tests; assertions represent synthetic source-review outcomes."""
import unittest

from modules.syscall_inspection.dispatch_scope import TableRole, describe_scope


class DispatchScopeTests(unittest.TestCase):
    def test_unreviewed_claim_is_not_accepted(self):
        for role in TableRole:
            with self.subTest(role=role):
                result = describe_scope(role, exact_build_reviewed=False)
                self.assertEqual(result["table_role"], "UNKNOWN")
                self.assertFalse(result["role_established"])
                self.assertFalse(result["live_comparison_performed"])

    def test_tracing_role_does_not_verify_dispatch(self):
        result = describe_scope(TableRole.TRACING_METADATA, exact_build_reviewed=True)
        self.assertTrue(result["role_established"])
        self.assertIn("not the active syscall dispatcher", result["scope_note"])
        self.assertFalse(result["execution_path_integrity_verified"])

    def test_active_role_does_not_verify_handler_code(self):
        result = describe_scope(TableRole.ACTIVE_DISPATCH, exact_build_reviewed=True)
        self.assertTrue(result["role_established"])
        self.assertIn("not handler code", result["scope_note"])
        self.assertFalse(result["execution_path_integrity_verified"])

    def test_unknown_role_remains_unknown(self):
        result = describe_scope(TableRole.UNKNOWN, exact_build_reviewed=True)
        self.assertFalse(result["role_established"])

    def test_invalid_inputs_rejected(self):
        with self.assertRaises(ValueError):
            describe_scope("ACTIVE_DISPATCH", exact_build_reviewed=True)
        with self.assertRaises(ValueError):
            describe_scope(TableRole.ACTIVE_DISPATCH, exact_build_reviewed="yes")


if __name__ == "__main__":
    unittest.main()
