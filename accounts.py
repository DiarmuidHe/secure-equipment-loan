import secrets

from db import connect
from security import password_hash

MIN_PASSWORD = 15
MAX_PASSWORD = 128
MIN_DIFFERENT = 8

# Common password parts, longest first so that a whole pattern is removed in one go.
COMMON_PARTS = (
    "1234567890", "qwertyuiop", "technician", "123456789", "asdfghjkl", "equipment",
    "12345678", "football", "password", "passw0rd", "p@ssword", "p@ssw0rd",
    "1234567", "letmein", "student", "welcome", "123456", "abc123", "dragon", "monkey",
    "qwerty", "12345", "admin", "1234", "loan",
)


def add_account(database, alias, role, password, *, must_change=False):
    """Create an account with its own salt and return its ID. The password is never stored."""
    salt = secrets.token_bytes(16)
    # Hashing is slow on purpose, so finish it before locking the database.
    digest = password_hash(password, salt)
    with connect(database, write=True) as connection:
        return connection.execute(
            """INSERT INTO users (alias, role, salt, password_hash, must_change)
               VALUES (?, ?, ?, ?, ?)""",
            (alias, role, salt, digest, int(must_change)),
        ).lastrowid


def change_password(database, user_id, password):
    """Replace a password and end every session that was opened with the old one."""
    salt = secrets.token_bytes(16)
    digest = password_hash(password, salt)
    with connect(database, write=True) as connection:
        connection.execute(
            "UPDATE users SET salt = ?, password_hash = ?, must_change = 0 WHERE id = ?",
            (salt, digest, user_id),
        )
        connection.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))


def password_problem(password, alias):
    """Return a message explaining why a new password is refused, or None if it is allowed."""
    if len(password) < MIN_PASSWORD:
        return f"Use at least {MIN_PASSWORD} characters. Several unrelated words work well."
    if len(password) > MAX_PASSWORD:
        return f"Use no more than {MAX_PASSWORD} characters."

    # Judge only what is left once the username and common patterns are taken out.
    remaining = password.lower().replace(alias.lower(), "")
    for part in COMMON_PARTS:
        remaining = remaining.replace(part, "")
    if len(set(remaining)) < MIN_DIFFERENT:
        return "That password is too easy to guess. Avoid common words, patterns and your username."
    return None