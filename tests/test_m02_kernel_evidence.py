import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from modules.syscall_inspection import kernel_evidence as ke
from modules.syscall_inspection import scan


def note(name=b"GNU\0", desc=b"\x01\x02\x03\x04", kind=3, endian="<"):
    def padded(data):
        return data + b"\0" * (-len(data) % 4)
    return struct.pack(endian + "III", len(name), len(desc), kind) + padded(name) + padded(desc)


class KernelEvidenceTests(unittest.TestCase):
    def test_build_id_little_and_big_endian(self):
        for order, fmt in [("little", "<"), ("big", ">")]:
            self.assertEqual(ke.parse_build_id(note(endian=fmt), order), "01020304")

    def test_ignores_unrelated_notes(self):
        self.assertIsNone(ke.parse_build_id(note(name=b"OTHER"), "little"))
        self.assertEqual(ke.parse_build_id(note(kind=1) + note(), "little"), "01020304")

    def test_rejects_truncated_notes(self):
        for raw in (b"x", note()[:-1], struct.pack("<III", 1000, 5, 3)):
            with self.subTest(raw=raw):
                with self.assertRaises(ValueError):
                    ke.parse_build_id(raw, "little")

    def test_rejects_duplicate_and_empty_build_ids(self):
        for raw in (note() + note(), note(desc=b""), note(desc=b"x"*65)):
            with self.assertRaises(ValueError):
                ke.parse_build_id(raw, "little")

    def test_size_limit_and_invalid_byte_order(self):
        with self.assertRaises(ValueError):
            ke.parse_build_id(b"x" * (ke.MAX_NOTES_BYTES + 1), "little")
        with self.assertRaises(ValueError):
            ke.parse_build_id(note(), "invalid")

    def test_available_and_missing_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "notes"
            with patch.object(ke, "NOTES_PATH", path), patch.object(ke.sys, "byteorder", "little"):
                self.assertEqual(ke.collect_kernel_identity("Linux")["status"], "UNAVAILABLE")
                path.write_bytes(note())
                result = ke.collect_kernel_identity("Linux")
                self.assertEqual(result["status"], "OBSERVED")
                self.assertFalse(result["exact_build_verified"])
                self.assertFalse(result["table_entries_collected"])

    def test_non_linux_no_read(self):
        with patch.object(ke, "NOTES_PATH") as path:
            self.assertEqual(ke.collect_kernel_identity("Windows")["status"], "UNAVAILABLE")
            path.open.assert_not_called()

    @patch("modules.syscall_inspection.syscall_checker.collect_kernel_identity")
    def test_live_scan_stays_unsupported(self, collect):
        collect.return_value = {"status": "OBSERVED", "build_id": "test"}
        result = scan()
        self.assertEqual(result["status"], "UNSUPPORTED")
        self.assertFalse(result["comparison_complete"])
        self.assertFalse(result["evidence"]["table_entries_collected"])


if __name__ == "__main__":
    unittest.main()
