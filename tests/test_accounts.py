import secrets
import unittest

from accounts import MAX_PASSWORD, MIN_PASSWORD, password_problem


class PasswordRuleTests(unittest.TestCase):
    def test_long_unpredictable_passwords_are_allowed(self):
        for password in ("violet kettle sails north", secrets.token_urlsafe(20)):
            self.assertIsNone(password_problem(password, "student-a"))

    def test_length_limits_are_enforced(self):
        phrase = "violet kettle sails north " * 6
        self.assertIsNotNone(password_problem(phrase[:MIN_PASSWORD - 1], "student-a"))
        self.assertIsNone(password_problem(phrase[:MIN_PASSWORD], "student-a"))
        self.assertIsNone(password_problem(phrase[:MAX_PASSWORD], "student-a"))
        self.assertIsNotNone(password_problem(phrase[:MAX_PASSWORD + 1], "student-a"))

    def test_guessable_passwords_are_refused(self):
        guesses = (
            "Password1234567", "passwordpassword", "123456789012345", "qwertyuiop12345",
            "aaaaaaaaaaaaaaaaaaaa", "student-a-student-a", "Student-A-2026!", "Welcome-Admin-123456",
            "P@ssword2026!!!",
        )
        for password in guesses:
            with self.subTest(password=password):
                self.assertIsNotNone(password_problem(password, "student-a"))