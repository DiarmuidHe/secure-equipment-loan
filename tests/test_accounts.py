import re
import secrets
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from accounts import MAX_PASSWORD, MIN_PASSWORD, add_account, password_problem
from app import create_app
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


class WebTests(unittest.TestCase):
    PASSWORD = "violet kettle sails north"

    def setUp(self):
        workspace = self.enterContext(tempfile.TemporaryDirectory(dir=Path(__file__).parent))
        instance = Path(workspace) / "instance"
        credentials, _ = init_instance(instance)
        self.setup_password = dict(credentials)["lab-tech"]
        self.database = instance / "loans.sqlite3"
        self.app = create_app(instance)
        self.addCleanup(self.app.extensions["loan_audit_handler"].close)
        self.client = self.app.test_client()

    def get(self, page, client=None):
        return (client or self.client).get(page, base_url="https://127.0.0.1")

    def submit(self, page, client=None, **fields):
        html = self.get(page, client).get_data(as_text=True)
        token = re.search(r'name="csrf" value="([^"]+)"', html)[1]
        return (client or self.client).post(
            page, data={"csrf": token, **fields}, base_url="https://127.0.0.1"
        )


class SignUpTests(WebTests):
    def sign_up(self, alias="new-student", password=WebTests.PASSWORD, repeat=None, **extra):
        repeat = password if repeat is None else repeat
        return self.submit("/signup", alias=alias, password=password, repeat=repeat, **extra)

    def roles(self):
        with connect(self.database) as connection:
            return dict(connection.execute("SELECT alias, role FROM users").fetchall())

    def test_new_user_can_sign_in_and_is_always_a_student(self):
        self.assertEqual(self.sign_up(role="technician").status_code, 303)
        self.assertEqual(self.roles()["new-student"], "student")
        response = self.submit("/login", alias="new-student", password=self.PASSWORD)
        self.assertEqual(response.status_code, 303)

    def test_invalid_details_do_not_create_an_account(self):
        attempts = (
            {"alias": "<script>"}, {"alias": "ab"}, {"alias": "Has Spaces"},
            {"password": "short"}, {"password": "Password1234567"},
            {"repeat": "something different"},
        )
        for fields in attempts:
            with self.subTest(fields=fields):
                response = self.sign_up(**fields)
                self.assertEqual(response.status_code, 400)
                self.assertNotIn(b"<script>", response.data)
        self.assertEqual(self.roles(), {"lab-tech": "technician"})

    def test_existing_username_cannot_be_taken_over(self):
        self.assertEqual(self.sign_up(alias="lab-tech").status_code, 409)
        self.assertEqual(self.roles(), {"lab-tech": "technician"})

    def test_form_token_is_required(self):
        response = self.client.post("/signup", base_url="https://127.0.0.1", data={
            "alias": "new-student", "password": self.PASSWORD, "repeat": self.PASSWORD,
        })
        self.assertEqual(response.status_code, 400)
        self.assertNotIn("new-student", self.roles())

    def test_sign_ups_are_limited(self):
        with patch("limits.OVERALL_LIMIT", 1), patch("app.time.time", return_value=1_893_456_000):
            self.assertEqual(self.sign_up(alias="first-user").status_code, 303)
            self.assertEqual(self.sign_up(alias="second-user").status_code, 429)
        self.assertNotIn("second-user", self.roles())

class PasswordChangeTests(WebTests):
    NEW_PASSWORD = "copper lantern meets river"

    def sign_in(self, alias, password, client=None):
        return self.submit("/login", client, alias=alias, password=password).status_code

    def change(self, current, password=NEW_PASSWORD, repeat=None):
        repeat = password if repeat is None else repeat
        return self.submit("/password", current=current, password=password, repeat=repeat)

    def test_technician_must_replace_the_setup_password_first(self):
        self.assertEqual(self.sign_in("lab-tech", self.setup_password), 303)
        for page in ("/", "/loans/" + "1" * 32):
            self.assertEqual(self.get(page).headers["Location"], "/password")

        self.assertEqual(self.change(self.setup_password).status_code, 303)
        self.assertEqual(self.sign_in("lab-tech", self.setup_password), 401)
        self.assertEqual(self.sign_in("lab-tech", self.NEW_PASSWORD), 303)
        self.assertIn(b"Technician queue", self.get("/").data)

    def test_change_ends_every_session_for_that_user(self):
        add_account(self.database, "new-student", "student", self.PASSWORD)
        other = self.app.test_client()
        self.assertEqual(self.sign_in("new-student", self.PASSWORD), 303)
        self.assertEqual(self.sign_in("new-student", self.PASSWORD, other), 303)
        self.assertEqual(self.get("/", other).status_code, 200)

        self.assertEqual(self.change(self.PASSWORD).status_code, 303)
        self.assertEqual(self.get("/", other).headers["Location"], "/login")

    def test_refused_changes_keep_the_old_password(self):
        add_account(self.database, "new-student", "student", self.PASSWORD)
        self.assertEqual(self.sign_in("new-student", self.PASSWORD), 303)
        self.assertEqual(self.change("wrong current password").status_code, 403)
        self.assertEqual(self.change(self.PASSWORD, "Password1234567").status_code, 400)
        self.assertEqual(self.change(self.PASSWORD, self.PASSWORD).status_code, 400)
        self.assertEqual(self.change(self.PASSWORD, repeat="something else").status_code, 400)
        self.assertEqual(self.sign_in("new-student", self.PASSWORD, self.app.test_client()), 303)

    def test_page_needs_a_signed_in_user(self):
        self.assertEqual(self.get("/password").status_code, 401)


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