"""Synthetic tests for pure address normalization."""
import unittest

from modules.syscall_inspection.normalization import normalize_entries


class NormalizationTests(unittest.TestCase):
    def test_equal_offsets_after_relocation_and_reordering(self):
        expected = normalize_entries([(0, 1100), (1, 1200)], base=1000, region_size=500)
        observed = normalize_entries([(1, 2200), (0, 2100)], base=2000, region_size=500)
        self.assertEqual(expected, ((0, 100), (1, 200)))
        self.assertEqual(expected, observed)

    def test_changed_offset_is_preserved(self):
        expected = normalize_entries([(1, 1200)], base=1000, region_size=500)
        changed = normalize_entries([(1, 2250)], base=2000, region_size=500)
        self.assertNotEqual(expected, changed)

    def test_region_boundaries(self):
        self.assertEqual(
            normalize_entries([(0, 1000), (1, 1499)], base=1000, region_size=500),
            ((0, 0), (1, 499)),
        )
        for invalid in (999, 1500, -1, 1 << 64, True, "1100"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                normalize_entries([(0, invalid)], base=1000, region_size=500)

    def test_duplicate_numbers_rejected(self):
        with self.assertRaisesRegex(ValueError, "Duplicate"):
            normalize_entries([(0, 1100), (0, 1200)], base=1000, region_size=500)

    def test_empty_entries_rejected(self):
        with self.assertRaisesRegex(ValueError, "No entries"):
            normalize_entries([], base=1000, region_size=500)

    def test_invalid_region_rejected(self):
        for base, size in ((-1, 500), (True, 500), (1000, 0), (1000, False), ((1 << 64) - 1, 2)):
            with self.subTest(base=base, size=size), self.assertRaises(ValueError):
                normalize_entries([(0, 1100)], base=base, region_size=size)

    def test_invalid_numbers_rejected(self):
        for number in (-1, True, 1 << 64, "0"):
            with self.subTest(number=number), self.assertRaises(ValueError):
                normalize_entries([(number, 1100)], base=1000, region_size=500)


if __name__ == "__main__":
    unittest.main()
