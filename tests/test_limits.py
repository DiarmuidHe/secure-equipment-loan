import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from accounts import add_account
from limits import ACCOUNT_LIMIT, OVERALL_LIMIT, AttemptLimiter
from test_accounts import WebTests

NOW = 1_893_456_000


class AttemptLimiterTests(unittest.TestCase):
    def setUp(self):
        workspace = self.enterContext(tempfile.TemporaryDirectory(dir=Path(__file__).parent))
        self.clock = self.enterContext(patch("limits.time.time", return_value=NOW))
        # The file starts empty, so these tests also prove that the class adds its own table.
        self.limiter = AttemptLimiter(Path(workspace) / "limits.sqlite3")

    def use_up_account(self, account):
        for _ in range(ACCOUNT_LIMIT):
            self.assertTrue(self.limiter.allow(account))
        self.assertFalse(self.limiter.allow(account))

    def test_blocking_one_account_does_not_block_another(self):
        self.use_up_account("student-a")
        self.assertTrue(self.limiter.allow("student-b"))

    def test_refused_attempts_do_not_use_the_overall_limit(self):
        self.use_up_account("student-a")
        for _ in range(OVERALL_LIMIT * 2):
            self.assertFalse(self.limiter.allow("student-a"))
        self.assertTrue(self.limiter.allow("student-b"))

    def test_overall_limit_covers_many_accounts(self):
        for number in range(OVERALL_LIMIT):
            self.assertTrue(self.limiter.allow(f"student-{number}"))
        self.assertFalse(self.limiter.allow("another-student"))

    def test_limit_resets_in_the_next_minute(self):
        self.use_up_account("student-a")
        self.clock.return_value = NOW + 60
        self.assertTrue(self.limiter.allow("student-a"))


class SignInLimitTests(WebTests):
    def test_blocked_account_refuses_the_right_password_but_others_can_sign_in(self):
        for alias in ("student-a", "student-b"):
            add_account(self.database, alias, "student", self.PASSWORD)

        def sign_in(alias, password):
            return self.submit("/login", alias=alias, password=password).status_code

        with patch("limits.time.time", return_value=NOW):
            # A missing account is limited in the same way, so the limit does not reveal it.
            for alias in ("student-a", "missing-user"):
                for _ in range(ACCOUNT_LIMIT):
                    self.assertEqual(sign_in(alias, "wrong password"), 401)
                self.assertEqual(sign_in(alias, self.PASSWORD), 429)
            self.assertEqual(sign_in("student-b", self.PASSWORD), 303)
