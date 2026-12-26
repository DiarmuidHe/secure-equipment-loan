import secrets
import sqlite3
import tempfile
import unittest
from pathlib import Path

from accounts import MAX_PASSWORD, MIN_PASSWORD, add_account, password_problem
from db import connect
from manage import init_instance

class AccountStorageTests(unittest.TestCase):
    def setUp(self):
        workspace = self.enterContext(tempfile.TemporaryDirectory(dir=Path(__file__).parent))
        init_instance(Path(workspace) / "instance")
        self.database = Path(workspace) / "instance" / "loans.sqlite3"

    def accounts(self):
        with connect(self.database) as connection:
            return connection.execute("SELECT * FROM users ORDER BY id").fetchall()

    def test_setup_creates_only_a_technician_with_a_one_time_password(self):
        found = [(row["alias"], row["role"], row["must_change"]) for row in self.accounts()]
        self.assertEqual(found, [("lab-tech", "technician", 1)])

        # The database itself refuses any value other than 0 or 1.
        with self.assertRaises(sqlite3.IntegrityError):
            with connect(self.database, write=True) as connection:
                connection.execute("UPDATE users SET must_change = 2")

    def test_same_password_is_stored_as_different_salted_hashes(self):
        password = "violet kettle sails north"
        add_account(self.database, "first-user", "student", password)
        add_account(self.database, "second-user", "student", password)
        first, second = self.accounts()[1:]

        self.assertNotEqual(first["salt"], second["salt"])
        self.assertNotEqual(first["password_hash"], second["password_hash"])
        self.assertNotIn(password.encode(), self.database.read_bytes())

    def test_a_username_can_only_be_used_once(self):
        with self.assertRaises(sqlite3.IntegrityError):
            add_account(self.database, "lab-tech", "student", "violet kettle sails north")
        self.assertEqual(len(self.accounts()), 1)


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