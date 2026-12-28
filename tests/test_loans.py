import re
import secrets
import ssl
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.exceptions import InvalidTag

from accounts import add_account, change_password
from app import create_app
from db import connect
from manage import init_instance, renew_certificate
from security import open_contact, seal_contact, verify_proof

ORIGIN = "https://127.0.0.1"
SLOT = 1_893_456_000  # Fixed UTC hour for both the form and the pickup route.
CONTACT_A = "student-a@example.test"
CONTACT_B = "student-b@example.test"
CSRF = re.compile(rb'name="csrf" value="([A-Za-z0-9_-]+)"')


class ContactEncryptionTests(unittest.TestCase):
    def test_contact_can_only_be_opened_with_its_loan_id(self):
        key = bytes(range(32))  # Fixed key for this isolated unit test.
        loan_id = "1" * 32
        stored = seal_contact(key, loan_id, CONTACT_A)

        self.assertEqual(open_contact(key, loan_id, stored), CONTACT_A)
        with self.assertRaises(InvalidTag):
            open_contact(key, "2" * 32, stored)


class CertificateTests(unittest.TestCase):
    def test_renewal_replaces_only_the_https_files(self):
        workspace = self.enterContext(tempfile.TemporaryDirectory(dir=Path(__file__).parent))
        instance = Path(workspace) / "instance"
        init_instance(instance)

        def contents():
            return {path.name: path.read_bytes() for path in instance.rglob("*") if path.is_file()}

        before = contents()
        renew_certificate(instance)
        after = contents()

        self.assertEqual(set(before), set(after))
        changed = {name for name in before if before[name] != after[name]}
        self.assertEqual(changed, {"tls-cert.pem", "tls-key.pem"})
        # Loading the pair fails if the new certificate and key do not match.
        private = instance / "private"
        ssl.create_default_context(ssl.Purpose.CLIENT_AUTH).load_cert_chain(
            private / "tls-cert.pem", private / "tls-key.pem"
        )

    def test_renewal_needs_an_existing_instance(self):
        workspace = self.enterContext(tempfile.TemporaryDirectory(dir=Path(__file__).parent))
        with self.assertRaises(ValueError):
            renew_certificate(Path(workspace) / "missing")


class KeyFolderTests(unittest.TestCase):
    @unittest.skipUnless(sys.platform == "win32", "This test reads Windows permissions.")
    def test_only_one_account_can_open_the_keys(self):
        workspace = self.enterContext(tempfile.TemporaryDirectory(dir=Path(__file__).parent))
        instance = Path(workspace) / "instance"
        init_instance(instance)
        renew_certificate(instance)  # Replaced files must be protected too.

        private = instance / "private"
        for path in (private, *private.iterdir()):
            with self.subTest(name=path.name):
                listed = subprocess.run(
                    ["icacls", path], capture_output=True, text=True, check=True
                ).stdout
                self.assertEqual(listed.count(":("), 1)  # One entry means one account.
                self.assertIn("(F)", listed)


class LoanTests(unittest.TestCase):
    def setUp(self):
        workspace = self.enterContext(tempfile.TemporaryDirectory(dir=Path(__file__).parent))
        self.instance = Path(workspace) / "instance"
        credentials, _ = init_instance(self.instance)
        self.passwords = dict(credentials)
        self.database = self.instance / "loans.sqlite3"
        for alias in ("student-a", "student-b"):
            self.passwords[alias] = secrets.token_urlsafe(20)
            add_account(self.database, alias, "student", self.passwords[alias])
        # Setup creates the technician first, with a one time password that must be replaced.
        self.passwords["lab-tech"] = secrets.token_urlsafe(20)
        change_password(self.database, 1, self.passwords["lab-tech"])
        self.app = create_app(self.instance)
        self.app.config["TESTING"] = True
        self.addCleanup(self.app.extensions["loan_audit_handler"].close)
        self.enterContext(patch("app.current_slot", return_value=SLOT))

    def get(self, client, path):
        return client.get(path, base_url=ORIGIN)

    def post(self, client, path, **data):
        return client.post(path, data=data, base_url=ORIGIN)

    def csrf(self, client, page):
        response = self.get(client, page)
        self.assertEqual(response.status_code, 200)
        match = CSRF.search(response.data)
        self.assertIsNotNone(match)
        return match[1].decode("ascii")

    def signed_in(self, alias):
        client = self.app.test_client()
        token = self.csrf(client, "/login")
        response = self.post(
            client, "/login", csrf=token, alias=alias, password=self.passwords[alias]
        )
        self.assertEqual(response.status_code, 303)
        return client

    def submit_loan(self, client, contact):
        token = self.csrf(client, "/")
        response = self.post(client, "/loans", csrf=token, equipment="1", slot=SLOT, contact=contact)
        self.assertEqual(response.status_code, 303)
        return response.headers["Location"]

    def act(self, client, loan, action, **fields):
        token = self.csrf(client, "/")
        return self.post(client, loan + "/actions", csrf=token, action=action, **fields)

    def test_loan_lifecycle_stores_ciphertext_and_issues_signed_confirmation(self):
        owner = self.signed_in("student-a")
        staff = self.signed_in("lab-tech")
        loan = self.submit_loan(owner, CONTACT_A)

        detail = self.get(owner, loan)
        self.assertEqual(detail.status_code, 200)
        self.assertIn(CONTACT_A.encode(), detail.data)
        with connect(self.database) as connection:
            row = connection.execute(
                "SELECT contact FROM loans WHERE id = ?", (loan.rsplit("/", 1)[1],)
            ).fetchone()
        self.assertIsNotNone(row)
        self.assertNotIn(CONTACT_A.encode(), row["contact"])

        self.assertEqual(self.act(staff, loan, "approve").status_code, 303)
        self.assertEqual(self.act(staff, loan, "collect").status_code, 303)
        self.assertEqual(self.act(staff, loan, "return", condition="good").status_code, 303)

        confirmation = self.get(owner, loan + "/confirmation")
        self.assertEqual(confirmation.status_code, 200)
        self.assertNotIn(CONTACT_A.encode(), confirmation.data)
        verify_proof(confirmation.data, self.instance / "private" / "return-public.pem")

    def test_other_student_cannot_read_or_cancel_and_owner_cannot_approve(self):
        owner = self.signed_in("student-a")
        other = self.signed_in("student-b")
        loan = self.submit_loan(owner, CONTACT_A)

        self.assertEqual(self.get(other, loan).status_code, 404)
        self.assertEqual(self.act(other, loan, "cancel").status_code, 404)
        self.assertEqual(self.act(owner, loan, "approve").status_code, 403)

    def test_second_approval_for_same_item_and_slot_is_rejected(self):
        first = self.submit_loan(self.signed_in("student-a"), CONTACT_A)
        second = self.submit_loan(self.signed_in("student-b"), CONTACT_B)
        staff = self.signed_in("lab-tech")

        self.assertEqual(self.act(staff, first, "approve").status_code, 303)
        self.assertEqual(self.act(staff, second, "approve").status_code, 409)
        with connect(self.database) as connection:
            states = connection.execute("SELECT state FROM loans ORDER BY state").fetchall()
        self.assertEqual([row["state"] for row in states], ["approved", "pending"])
