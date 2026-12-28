import logging
import re
import secrets
import sqlite3
import time
from datetime import UTC, datetime
from logging.handlers import RotatingFileHandler
from pathlib import Path

from cryptography.exceptions import InvalidTag
from flask import (
    Flask, abort, flash, g, make_response, redirect, render_template, request, session, url_for,
)
from werkzeug.exceptions import HTTPException

from accounts import (
    MAX_PASSWORD, MIN_PASSWORD, add_account, change_password, password_problem,
)
from db import connect
from keys import ContactKey
from limits import AttemptLimiter
from loan_rules import SlotRules
from security import make_proof, open_contact, password_matches, seal_contact, token_hash

ALIAS = re.compile(r"[a-z][a-z0-9-]{2,23}")
TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")
CONTACT = re.compile(r"[A-Za-z0-9_.+-]+@example\.test")
LOAN_ID = re.compile(r"[0-9a-f]{32}")
CONDITIONS = ("good", "wear noted")
SESSION_TIME = 30 * 60

LOAN_FIELDS = """
    SELECT loans.*, equipment.label
    FROM loans JOIN equipment ON equipment.id = loans.equipment_id
"""
STAFF_TRANSITIONS = {
    "approve": ("pending", "approved"),
    "reject": ("pending", "rejected"),
    "collect": ("approved", "collected"),
    "return": ("collected", "returned"),
}


def current_slot():
    return int(time.time()) // 3600 * 3600


def slot_label(slot):
    return datetime.fromtimestamp(slot, UTC).strftime("%a %d %b, %H:%M UTC")


def form_value(field):
    values = request.form.getlist(field)
    if len(values) != 1:
        abort(400, "Please submit each required field once.")
    return values[0]


def bounded_number(value, digits):
    if not re.fullmatch(r"[0-9]{1," + str(digits) + r"}", value):
        abort(400, "Choose a listed item and time.")
    return int(value)


def create_app(instance):
    instance = Path(instance).resolve()
    database = instance / "loans.sqlite3"
    private = instance / "private"
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=(private / "cookie.key").read_bytes(),
        SESSION_COOKIE_NAME="equipment_session",
        SESSION_COOKIE_SECURE=True,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        TRUSTED_HOSTS=["127.0.0.1", "localhost"],
        MAX_CONTENT_LENGTH=4096,
        MAX_FORM_MEMORY_SIZE=4096,
        MAX_FORM_PARTS=12,
    )
    audit_log = logging.Logger("equipment-loan-audit")
    handler = RotatingFileHandler(
        instance / "audit.log", maxBytes=128 * 1024, backupCount=3, encoding="utf-8",
    )
    formatter = logging.Formatter("%(asctime)sZ %(message)s", datefmt="%Y-%m-%dT%H:%M:%S")
    formatter.converter = time.gmtime
    handler.setFormatter(formatter)
    audit_log.addHandler(handler)
    app.extensions["loan_audit_handler"] = handler

    def audit(action, outcome, loan="", account="-"):
        # Log only fixed event names and internal IDs, never text that somebody typed.
        actor = g.user["id"] if g.get("user") else "-"
        loan = loan or (request.view_args or {}).get("loan_id", "")
        if not LOAN_ID.fullmatch(loan):
            loan = "-"  # A web address can hold any text, including a fake log entry.
        g.audited = True
        audit_log.info(
            "actor=%s account=%s action=%s outcome=%s loan=%s",
            actor, account, action, outcome, loan,
        )

    def csrf_token():
        if "csrf" not in session:
            session["csrf"] = secrets.token_urlsafe(32)
        return session["csrf"]

    app.jinja_env.globals.update(csrf_token=csrf_token, slot_label=slot_label)

    @app.before_request
    def load_session_and_check_form():
        g.user = None
        token = session.get("auth", "")
        if isinstance(token, str) and TOKEN.fullmatch(token):
            with connect(database) as connection:
                g.user = connection.execute(
                    """SELECT users.id, users.alias, users.role, users.must_change
                       FROM sessions JOIN users ON users.id = sessions.user_id
                       WHERE sessions.token_hash = ? AND sessions.expires > ?""",
                    (token_hash(token), int(time.time())),
                ).fetchone()
        if request.method == "POST":
            provided = request.form.getlist("csrf")
            expected = session.get("csrf", "")
            if (len(provided) != 1 or not TOKEN.fullmatch(provided[0])
                    or not secrets.compare_digest(provided[0], expected)):
                audit("csrf", "denied")
                abort(400, "Reload the page and submit the form again.")
        # A one-time password only gives access to the page that replaces it.
        if (g.user and g.user["must_change"]
                and request.endpoint not in ("password_page", "logout", "static")):
            return redirect(url_for("password_page"), code=303)
    @app.after_request
    def protect_response(response):
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'"
        )
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @app.errorhandler(HTTPException)
    def error_page(error):
        # Record any refused request that has not already been logged in more detail.
        if request.endpoint and not g.get("audited"):
            audit(request.endpoint, f"http_{error.code}")
        response = error.get_response()
        response.set_data(render_template("error.html", error=error))
        return response

    def require_user(role=None):
        if g.user is None:
            abort(401, "Sign in to continue.")
        if role is not None and g.user["role"] != role:
            audit("role", "denied")
            abort(403, "Your account cannot perform that action.")
        return g.user

    # Each attempt is counted before doing any slow password work.
    limiter = AttemptLimiter(database)

    @app.route("/signup", methods=["GET", "POST"])
    def signup():
        if g.user:
            return redirect(url_for("dashboard"))

        def page(error=None, alias="", status=200):
            return render_template(
                "signup.html", error=error, alias=alias,
                min_password=MIN_PASSWORD, max_password=MAX_PASSWORD,
            ), status

        if request.method == "GET":
            return page()

        alias = form_value("alias")
        password = form_value("password")
        if not ALIAS.fullmatch(alias):
            error = "Use 3 to 24 lowercase letters, numbers or hyphens, starting with a letter."
        elif password != form_value("repeat"):
            error = "The two passwords do not match."
        else:
            error = password_problem(password, alias)
        if error:
            audit("signup", "invalid")
            return page(error, alias, 400)
        if not limiter.allow():
            audit("signup", "limited")
            return page("Try again in one minute.", alias, 429)

        try:
            # The server chooses the role. Nothing in the form can change it.
            new_id = add_account(database, alias, "student", password)
        except sqlite3.IntegrityError:
            audit("signup", "conflict")
            return page("That username is already taken.", alias, 409)
        audit("signup", "accepted", account=new_id)
        flash("Your account is ready. Sign in to continue.")
        return redirect(url_for("login"), code=303)

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if g.user:
            return redirect(url_for("dashboard"))
        if request.method == "GET":
            return render_template("login.html")

        alias = form_value("alias")
        password = form_value("password")
        if not ALIAS.fullmatch(alias) or not 1 <= len(password) <= 128:
            audit("login", "invalid", account="unknown")
            return render_template("login.html", error="Sign-in details are invalid."), 401

        with connect(database) as connection:
            account = connection.execute(
                "SELECT id, salt, password_hash FROM users WHERE alias = ?", (alias,),
            ).fetchone()
        # The username could be a password typed in the wrong box, so log an ID instead.
        target = account["id"] if account else "unknown"

        # Count an attempt before running the expensive password check.
        now = int(time.time())
        if not limiter.allow(alias):
            audit("login", "limited", account=target)
            return render_template("login.html", error="Try again in one minute."), 429
        # Do comparable work for a well-formed alias that has no account.
        salt, expected = (account["salt"], account["password_hash"]) if account else (
            bytes(16), bytes(32)
        )
        if not password_matches(password, salt, expected) or account is None:
            audit("login", "denied", account=target)
            return render_template("login.html", error="Sign-in details are invalid."), 401

        token = secrets.token_urlsafe(32)
        with connect(database, write=True) as connection:
            connection.execute("DELETE FROM sessions WHERE expires <= ?", (now,))
            connection.execute(
                "INSERT INTO sessions (token_hash, user_id, expires) VALUES (?, ?, ?)",
                (token_hash(token), account["id"], now + SESSION_TIME),
            )
        session.clear()
        session["auth"] = token
        g.user = account  # Attach the authenticated actor to this login audit event.
        audit("login", "accepted")
        return redirect(url_for("dashboard"), code=303)

    @app.route("/password", methods=["GET", "POST"])
    def password_page():
        user = require_user()

        def page(error=None, status=200):
            return render_template(
                "password.html", error=error,
                min_password=MIN_PASSWORD, max_password=MAX_PASSWORD,
            ), status

        if request.method == "GET":
            return page()

        current = form_value("current")
        password = form_value("password")
        if password != form_value("repeat"):
            error = "The two new passwords do not match."
        elif password == current:
            error = "Choose a password that is different from your current one."
        else:
            error = password_problem(password, user["alias"])
        if error or len(current) > MAX_PASSWORD:
            audit("password_change", "invalid")
            return page(error or "Your current password is incorrect.", 400)
        if not limiter.allow(user["alias"]):
            audit("password_change", "limited")
            return page("Try again in one minute.", 429)

        # Ask for the current password so an unattended browser cannot be used to take over.
        with connect(database) as connection:
            account = connection.execute(
                "SELECT salt, password_hash FROM users WHERE id = ?", (user["id"],),
            ).fetchone()
        if not password_matches(current, account["salt"], account["password_hash"]):
            audit("password_change", "denied")
            return page("Your current password is incorrect.", 403)

        change_password(database, user["id"], password)
        audit("password_change", "accepted")
        session.clear()
        flash("Your password has changed. Sign in with the new one.")
        return redirect(url_for("login"), code=303)

    @app.post("/logout")
    def logout():
        require_user()
        with connect(database, write=True) as connection:
            connection.execute(
                "DELETE FROM sessions WHERE token_hash = ?", (token_hash(session["auth"]),)
            )
        session.clear()
        audit("logout", "accepted")
        return redirect(url_for("login"), code=303)

    @app.get("/")
    def dashboard():
        if g.user is None:
            return redirect(url_for("login"))
        with connect(database) as connection:
            if g.user["role"] == "technician":
                items = []
                loans = connection.execute(
                    LOAN_FIELDS + """ ORDER BY CASE loans.state
                    WHEN 'pending' THEN 1 WHEN 'approved' THEN 2 WHEN 'collected' THEN 3 ELSE 4
                    END, loans.slot DESC, loans.id LIMIT 100"""
                ).fetchall()
            else:
                items = connection.execute("SELECT * FROM equipment ORDER BY label").fetchall()
                loans = connection.execute(
                    LOAN_FIELDS + " WHERE owner_id = ? ORDER BY slot DESC, loans.id LIMIT 100",
                    (g.user["id"],),
                ).fetchall()
        first = current_slot()
        return render_template(
            "dashboard.html", items=items, loans=loans, slots=range(first, first + 86400, 3600)
        )

    @app.post("/loans")
    def request_loan():
        student = require_user("student")
        equipment_id = bounded_number(form_value("equipment"), 9)
        slot = bounded_number(form_value("slot"), 12)
        contact = form_value("contact").strip()
        first = current_slot()
        if (slot not in range(first, first + 86400, 3600)
                or len(contact) > 100 or not CONTACT.fullmatch(contact)):
            audit("request", "invalid")
            abort(400, "Use a listed time and a fictional contact ending in @example.test.")

        loan_id = secrets.token_hex(16)
        with ContactKey(private / "contact.key") as key:
            encrypted = seal_contact(key, loan_id, contact)
        try:
            with connect(database, write=True) as connection:
                item = connection.execute(
                    "SELECT id FROM equipment WHERE id = ?", (equipment_id,)
                ).fetchone()
                if item is None:
                    abort(400, "Choose a listed item.")
                active = connection.execute(
                    """SELECT COUNT(*) FROM loans WHERE owner_id = ?
                       AND state IN ('pending','approved','collected')""", (student["id"],)
                ).fetchone()[0]
                if active >= 8:
                    abort(409, "Finish or cancel an active loan before adding another.")
                connection.execute(
                    """INSERT INTO loans(id, owner_id, equipment_id, slot, contact)
                       VALUES (?, ?, ?, ?, ?)""",
                    (loan_id, student["id"], equipment_id, slot, encrypted),
                )
        except sqlite3.IntegrityError:
            audit("request", "conflict")
            abort(409, "You already have a request or reservation for that slot.")
        audit("request", "accepted", loan_id)
        return redirect(url_for("loan_detail", loan_id=loan_id), code=303)

    def find_loan(connection, loan_id, *, owner_only=False):
        user = require_user()
        if not LOAN_ID.fullmatch(loan_id):
            abort(404)
        if owner_only or user["role"] == "student":
            record = connection.execute(
                LOAN_FIELDS + " WHERE loans.id = ? AND owner_id = ?", (loan_id, user["id"])
            ).fetchone()
        else:
            record = connection.execute(
                LOAN_FIELDS + " WHERE loans.id = ?", (loan_id,)
            ).fetchone()
        if record is None:
            audit("loan_access", "denied", loan_id)
            abort(404)
        return record

    @app.get("/loans/<loan_id>")
    def loan_detail(loan_id):
        with connect(database) as connection:
            record = find_loan(connection, loan_id)
        try:
            with ContactKey(private / "contact.key") as key:
                contact = open_contact(key, loan_id, record["contact"])
        except (InvalidTag, ValueError):
            audit("contact_integrity", "failed", loan_id)
            abort(500, "The contact record could not be read safely.")
        return render_template("loan.html", record=record, contact=contact, conditions=CONDITIONS)

    @app.post("/loans/<loan_id>/actions")
    def loan_action(loan_id):
        action = form_value("action")
        if action == "cancel":
            require_user("student")
            source_states, target = ("pending", "approved"), "cancelled"
        elif action in STAFF_TRANSITIONS:
            require_user("technician")
            source, target = STAFF_TRANSITIONS[action]
            source_states = (source,)
        else:
            audit("loan_action", "invalid")
            abort(400, "Choose an available action.")

        condition = None
        if action == "return":
            condition = form_value("condition")
            if condition not in CONDITIONS:
                abort(400, "Choose a listed return condition.")

        try:
            with connect(database, write=True) as connection:
                record = find_loan(connection, loan_id)
                if record["state"] not in source_states:
                    abort(409, "That action is unavailable in the current loan state.")
                if action in SlotRules.ALLOWED:
                    problem = SlotRules(record["slot"], current_slot()).problem(action)
                    if problem:
                        abort(409, problem)
                # Store a durable return reference and time so later downloads attest to one event.
                proof_id = secrets.token_hex(16) if action == "return" else None
                returned_at = (
                    datetime.now(UTC).isoformat(timespec="seconds") if action == "return" else None
                )
                connection.execute(
                    """UPDATE loans SET state = ?, condition = ?, proof_id = ?, returned_at = ?
                       WHERE id = ?""", (target, condition, proof_id, returned_at, loan_id),
                )
        except sqlite3.IntegrityError:
            audit(action, "conflict", loan_id)
            abort(409, "That slot is reserved or the equipment is still out on loan.")
        audit(action, "accepted", loan_id)
        return redirect(url_for("loan_detail", loan_id=loan_id), code=303)

    @app.get("/loans/<loan_id>/confirmation")
    def confirmation(loan_id):
        require_user("student")
        with connect(database) as connection:
            record = find_loan(connection, loan_id, owner_only=True)
        if record["state"] != "returned":
            abort(409, "The return confirmation is available after the item is returned.")
        proof = make_proof(
            private / "return-private.pem", record["proof_id"], record["returned_at"]
        )
        audit("confirmation", "issued", loan_id)
        response = make_response(proof)
        response.headers["Content-Type"] = "application/json"
        response.headers["Content-Disposition"] = 'attachment; filename="return-confirmation.json"'
        return response

    return app