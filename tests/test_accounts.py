import secrets
import sqlite3
import tempfile
import unittest
from pathlib import Path

from accounts import MAX_PASSWORD, MIN_PASSWORD, password_problem
from db import connect
from manage import init_instance


class SetupPasswordTests(unittest.TestCase):
    def test_only_the_technician_setup_password_is_marked_for_change(self):
        workspace = self.enterContext(tempfile.TemporaryDirectory(dir=Path(__file__).parent))
        instance = Path(workspace) / "instance"
        init_instance(instance)

        with connect(instance / "loans.sqlite3") as connection:
            marked = connection.execute("SELECT alias FROM users WHERE must_change = 1").fetchall()
        self.assertEqual([row["alias"] for row in marked], ["lab-tech"])

        # The database itself refuses any value other than 0 or 1.
        with self.assertRaises(sqlite3.IntegrityError):
            with connect(instance / "loans.sqlite3", write=True) as connection:
                connection.execute("UPDATE users SET must_change = 2")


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