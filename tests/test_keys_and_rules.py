import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from keys import ContactKey, KeyFile, SigningKey
from loan_rules import SlotRules

SECRET = bytes(range(1, 33))  # Fixed key for these tests only.
HOUR = 3600


class KeyFileTests(unittest.TestCase):
    def setUp(self):
        workspace = self.enterContext(tempfile.TemporaryDirectory(dir=Path(__file__).parent))
        self.path = Path(workspace) / "test.bin"
        self.path.write_bytes(SECRET)

    def test_key_is_overwritten_after_use(self):
        for kind in (ContactKey, SigningKey):
            with self.subTest(kind=kind.__name__):
                with kind(self.path) as key:
                    self.assertEqual(key, SECRET)
                self.assertEqual(key, bytes(32))

    def test_key_is_overwritten_after_an_error(self):
        with self.assertRaises(RuntimeError):
            with ContactKey(self.path) as key:
                raise RuntimeError("Something failed while the key was in use.")
        self.assertEqual(key, bytes(32))

    def test_each_kind_of_key_checks_its_own_size(self):
        self.path.write_bytes(SECRET[:16])
        with self.assertRaises(ValueError):
            ContactKey(self.path)
        for size in (0, KeyFile.MAX_BYTES + 1):
            self.path.write_bytes(bytes(size))
            with self.assertRaises(ValueError):
                SigningKey(self.path)

    def test_only_signing_runs_the_garbage_collector(self):
        with patch("keys.gc.collect") as collect:
            with ContactKey(self.path):
                pass
            collect.assert_not_called()
            with SigningKey(self.path):
                pass
            collect.assert_called_once()

    def test_key_is_private_and_not_shown_when_printed(self):
        holder = ContactKey(self.path)
        with self.assertRaises(AttributeError):
            getattr(holder, "__data")
        self.assertNotIn(str(SECRET), repr(holder))


class SlotRulesTests(unittest.TestCase):
    def test_actions_follow_their_time_rule(self):
        now = 10 * HOUR
        self.assertIsNone(SlotRules(now, now).problem("approve"))
        self.assertIsNone(SlotRules(now + HOUR, now).problem("approve"))
        self.assertIsNotNone(SlotRules(now - HOUR, now).problem("approve"))
        self.assertIsNone(SlotRules(now, now).problem("collect"))
        self.assertIsNotNone(SlotRules(now + HOUR, now).problem("collect"))

    def test_reflection_is_limited_to_the_fixed_list(self):
        rules = SlotRules(0, 0)
        for name in ("reject", "problem", "_approve_problem", "__init__", "__class__"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                rules.problem(name)
