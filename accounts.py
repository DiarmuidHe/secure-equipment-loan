MIN_PASSWORD = 15
MAX_PASSWORD = 128
MIN_DIFFERENT = 8

# Common password parts, longest first so that a whole pattern is removed in one go.
COMMON_PARTS = (
    "1234567890", "qwertyuiop", "technician", "123456789", "asdfghjkl", "equipment",
    "12345678", "football", "iloveyou", "password", "passw0rd", "p@ssword", "p@ssw0rd",
    "1234567", "letmein", "student", "welcome", "123456", "abc123", "dragon", "monkey",
    "qwerty", "12345", "admin", "1234", "loan",
)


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