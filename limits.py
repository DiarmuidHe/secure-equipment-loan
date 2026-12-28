import time

from db import connect

ACCOUNT_LIMIT = 5
OVERALL_LIMIT = 30
EVERYONE = "*"  # A username can never contain this character.

# Created when the app starts, so a database made before this change gains the table.
ATTEMPTS_TABLE = """
CREATE TABLE IF NOT EXISTS attempts (
    scope TEXT PRIMARY KEY,
    minute INTEGER NOT NULL,
    total INTEGER NOT NULL
)
"""


class AttemptLimiter:
    """Limit password attempts each minute for one account and for the whole app."""

    def __init__(self, database):
        self.__database = database  # Private, so other code has to go through allow().
        with connect(database, write=True) as connection:
            connection.execute(ATTEMPTS_TABLE)

    def allow(self, account=None):
        """Count one attempt and return True, or return False if a limit is used up."""
        limits = {EVERYONE: OVERALL_LIMIT}
        if account is not None:
            limits[account] = ACCOUNT_LIMIT

        minute = int(time.time()) // 60
        with connect(self.__database, write=True) as connection:
            connection.execute("DELETE FROM attempts WHERE minute <> ?", (minute,))
            used = dict(connection.execute("SELECT scope, total FROM attempts").fetchall())
            # A refused attempt is not counted, so guessing at one account
            # cannot use up the allowance that everyone shares.
            if any(used.get(scope, 0) >= limit for scope, limit in limits.items()):
                return False
            connection.executemany(
                """INSERT INTO attempts (scope, minute, total) VALUES (?, ?, 1)
                   ON CONFLICT (scope) DO UPDATE SET total = total + 1""",
                [(scope, minute) for scope in limits],
            )
        return True
