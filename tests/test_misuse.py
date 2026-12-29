import base64
import json
import re
import time
from unittest.mock import patch
from urllib.parse import urlencode

from cryptography.exceptions import InvalidSignature

from accounts import add_account
from app import SESSION_TIME
from db import connect
from keys import ContactKey
from security import make_proof, password_hash, seal_contact, verify_proof
from test_accounts import WebTests

ORIGIN = "https://127.0.0.1"
CONTACT = "student-a@example.test"
SCRIPT = "<script>alert(1)</script>"


class MisuseTests(WebTests):
    """Try an attack on each control and check that it is refused."""

    def setUp(self):
        super().setUp()
        self.private = self.database.parent / "private"
        add_account(self.database, "student-a", "student", self.PASSWORD)

    def sign_in(self):
        response = self.submit("/login", alias="student-a", password=self.PASSWORD)
        self.assertEqual(response.status_code, 303)

    def loan_form(self, contact=CONTACT):
        html = self.get("/").get_data(as_text=True)
        slot = re.search(r'<option value="(\d{9,})"', html)[1]
        token = re.search(r'name="csrf" value="([^"]+)"', html)[1]
        return {"csrf": token, "equipment": "1", "slot": slot, "contact": contact}

    def post(self, page, form):
        return self.client.post(page, data=form, base_url=ORIGIN)

    def replace_stored_contact(self, change):
        """Request a loan, edit its encrypted contact in the database, then open the loan."""
        page = self.post("/loans", self.loan_form()).headers["Location"]
        loan_id = page.rsplit("/", 1)[1]
        with connect(self.database, write=True) as connection:
            stored = connection.execute("SELECT contact FROM loans").fetchone()["contact"]
            connection.execute("UPDATE loans SET contact = ?", (change(loan_id, stored),))
        return self.get(page)

    def test_sql_injection_does_not_sign_in(self):
        # This input would add a fake technician row with a password that the attacker chose.
        fake_hash = password_hash("x", bytes(16)).hex()
        fake_row = f"none' UNION SELECT 1, x'{'00' * 16}', x'{fake_hash}' --"
        for alias in ("lab-tech' --", "' OR 1=1 --", fake_row):
            with self.subTest(alias=alias):
                response = self.submit("/login", alias=alias, password="x")
                self.assertEqual(response.status_code, 401)
                # Skip the username check, so this proves the prepared query is safe on its own.
                with patch("app.ALIAS", re.compile(".+")):
                    response = self.submit("/login", alias=alias, password="x")
                self.assertEqual(response.status_code, 401)

    def test_script_is_refused_as_a_contact(self):
        self.sign_in()
        self.assertEqual(self.post("/loans", self.loan_form(SCRIPT)).status_code, 400)
        with connect(self.database) as connection:
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM loans").fetchone()[0], 0)

    def test_stored_script_is_shown_as_text(self):
        def add_script(loan_id, stored):
            with ContactKey(self.private / "contact.key") as key:
                return seal_contact(key, loan_id, SCRIPT)

        # Skip the input check, so this proves that the page is safe on its own.
        self.sign_in()
        response = self.replace_stored_contact(add_script)
        self.assertEqual(response.status_code, 200)
        self.assertNotIn(SCRIPT.encode(), response.data)
        self.assertIn(b"&lt;script&gt;", response.data)
        self.assertIn("default-src 'self'", response.headers["Content-Security-Policy"])

    def test_loan_request_needs_the_right_form_token(self):
        self.sign_in()
        form = self.loan_form()
        for token in ("", "A" * 43):
            with self.subTest(token=token):
                self.assertEqual(self.post("/loans", {**form, "csrf": token}).status_code, 400)
        self.assertEqual(self.post("/loans", form).status_code, 303)

    def test_oversized_request_is_refused_and_recorded(self):
        def padded(size):
            # Pad a valid loan form, so its size is the only reason to refuse it.
            body = urlencode(self.loan_form()) + "&padding="
            return body + "x" * (size - len(body))

        def send(size):
            return self.client.post(
                "/loans", data=padded(size), base_url=ORIGIN,
                content_type="application/x-www-form-urlencoded",
            )

        def loan_count():
            with connect(self.database) as connection:
                return connection.execute("SELECT COUNT(*) FROM loans").fetchone()[0]

        self.sign_in()
        self.assertEqual(send(4097).status_code, 413)
        self.assertEqual(loan_count(), 0)
        log = self.database.with_name("audit.log").read_text(encoding="utf-8")
        self.assertIn("outcome=http_413", log)

        # The same form is accepted when it is exactly at the limit.
        self.assertEqual(send(4096).status_code, 303)
        self.assertEqual(loan_count(), 1)

    def test_copied_cookie_stops_working_after_sign_out(self):
        self.sign_in()
        cookie = self.client.get_cookie("equipment_session", domain="127.0.0.1").value
        thief = self.app.test_client()
        thief.set_cookie("equipment_session", cookie, domain="127.0.0.1")
        self.assertEqual(self.get("/", thief).status_code, 200)

        self.post("/logout", {"csrf": self.loan_form()["csrf"]})
        self.assertEqual(self.get("/", thief).headers["Location"], "/login")

    def test_session_ends_after_its_time_limit(self):
        self.sign_in()
        now = time.time()
        with patch("app.time.time", return_value=now + SESSION_TIME - 60):
            self.assertEqual(self.get("/").status_code, 200)
        with patch("app.time.time", return_value=now + SESSION_TIME + 1):
            self.assertEqual(self.get("/").headers["Location"], "/login")

    def test_edited_ciphertext_is_refused_and_recorded(self):
        def flip_last_bit(loan_id, stored):
            return stored[:-1] + bytes([stored[-1] ^ 1])

        self.sign_in()
        response = self.replace_stored_contact(flip_last_bit)
        self.assertEqual(response.status_code, 500)
        self.assertNotIn(CONTACT.encode(), response.data)
        log = self.database.with_name("audit.log").read_text(encoding="utf-8")
        self.assertIn("action=contact_integrity outcome=failed", log)

    def test_edited_confirmation_is_refused(self):
        public_key = self.private / "return-public.pem"
        proof = make_proof(
            self.private / "return-private.pem", "1" * 32, "2026-12-28T12:00:00+00:00"
        )
        verify_proof(proof, public_key)

        edited = json.loads(proof)
        edited["record"]["returned_at_utc"] = "2026-12-29T12:00:00+00:00"
        with self.assertRaises(InvalidSignature):
            verify_proof(json.dumps(edited).encode(), public_key)

        unsigned = json.loads(proof)
        unsigned["signature"] = base64.b64encode(bytes(384)).decode("ascii")
        with self.assertRaises(InvalidSignature):
            verify_proof(json.dumps(unsigned).encode(), public_key)
