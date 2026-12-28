from accounts import add_account
from test_accounts import WebTests

CONTACT = "student-a@example.test"


class AuditTests(WebTests):
    def setUp(self):
        super().setUp()
        for alias in ("student-a", "student-b"):  # These accounts get IDs 2 and 3.
            add_account(self.database, alias, "student", self.PASSWORD)

    def log(self):
        return self.database.with_name("audit.log").read_text(encoding="utf-8")

    def last_event(self):
        return self.log().splitlines()[-1].split(" ", 1)[1]

    def sign_in(self, alias, password=WebTests.PASSWORD):
        return self.submit("/login", alias=alias, password=password)

    def request_loan(self):
        slot = self.get("/").get_data(as_text=True).split('id="slot"')[1].split('value="')[1]
        return self.send("/loans", equipment="1", slot=slot.split('"')[0], contact=CONTACT)

    def send(self, target, **fields):
        # The form token comes from the dashboard, and the form goes to another address.
        token = self.get("/").get_data(as_text=True).split('name="csrf" value="')[1].split('"')[0]
        return self.client.post(
            target, data={"csrf": token, **fields}, base_url="https://127.0.0.1"
        )

    def test_failed_sign_in_records_the_account_id_or_unknown(self):
        for alias, account in (("student-a", "2"), ("missing-user", "unknown"), ("Not Valid", "unknown")):
            self.assertEqual(self.sign_in(alias, "wrong password").status_code, 401)
            self.assertIn(f"actor=- account={account} action=login", self.last_event())
        self.assertNotIn("missing-user", self.log())
        self.assertNotIn("Not Valid", self.log())

    def test_sign_up_records_the_new_account_id(self):
        fields = {"alias": "new-student", "password": self.PASSWORD, "repeat": self.PASSWORD}
        self.assertEqual(self.submit("/signup", **fields).status_code, 303)
        self.assertEqual(
            self.last_event(), "actor=- account=4 action=signup outcome=accepted loan=-"
        )

    def test_access_without_signing_in_is_recorded(self):
        loan_id = "1" * 32
        self.assertEqual(self.get(f"/loans/{loan_id}").status_code, 401)
        self.assertEqual(
            self.last_event(),
            f"actor=- account=- action=loan_detail outcome=http_401 loan={loan_id}",
        )

    def test_refused_loan_actions_are_recorded_once_with_the_loan(self):
        self.sign_in("student-a")
        loan = self.request_loan().headers["Location"]
        loan_id = loan.rsplit("/", 1)[1]

        self.assertEqual(self.send(loan + "/actions", action="approve").status_code, 403)
        self.assertEqual(
            self.last_event(), f"actor=2 account=- action=role outcome=denied loan={loan_id}"
        )
        self.assertEqual(self.send(loan + "/actions", action="cancel").status_code, 303)
        before = len(self.log().splitlines())
        self.assertEqual(self.send(loan + "/actions", action="cancel").status_code, 409)
        self.assertEqual(
            self.last_event(),
            f"actor=2 account=- action=loan_action outcome=http_409 loan={loan_id}",
        )
        self.assertEqual(len(self.log().splitlines()), before + 1)

    def test_log_keeps_out_private_values_and_fake_entries(self):
        self.sign_in("student-a")
        with self.client.session_transaction(base_url="https://127.0.0.1") as session:
            token = session["auth"]
        self.request_loan()
        self.assertEqual(self.get("/loans/x%0Aactor=1 action=approve").status_code, 404)

        for value in (self.PASSWORD, CONTACT, token, "student-a", "action=approve"):
            self.assertNotIn(value, self.log())
