import sqlite3
from contextlib import contextmanager

SCHEMA = """
CREATE TABLE users (
    id INTEGER PRIMARY KEY,
    alias TEXT UNIQUE NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('student', 'technician')),
    salt BLOB NOT NULL,
    password_hash BLOB NOT NULL,
    must_change INTEGER NOT NULL DEFAULT 0 CHECK (must_change IN (0, 1))
);
CREATE TABLE equipment (
    id INTEGER PRIMARY KEY,
    label TEXT NOT NULL,
    location TEXT NOT NULL
);
CREATE TABLE loans (
    id TEXT PRIMARY KEY,
    owner_id INTEGER NOT NULL REFERENCES users(id),
    equipment_id INTEGER NOT NULL REFERENCES equipment(id),
    slot INTEGER NOT NULL CHECK (slot >= 0 AND slot % 3600 = 0),
    contact BLOB NOT NULL,
    state TEXT NOT NULL DEFAULT 'pending'
        CHECK (state IN ('pending','approved','rejected','cancelled','collected','returned')),
    condition TEXT CHECK (condition IN ('good','wear noted')),
    proof_id TEXT UNIQUE,
    returned_at TEXT,
    CHECK ((state = 'returned' AND condition IS NOT NULL
             AND proof_id IS NOT NULL AND returned_at IS NOT NULL)
           OR (state <> 'returned' AND condition IS NULL
             AND proof_id IS NULL AND returned_at IS NULL))
);
CREATE INDEX loans_by_owner ON loans(owner_id);
CREATE UNIQUE INDEX one_reservation ON loans(equipment_id, slot)
    WHERE state IN ('approved','collected','returned');
CREATE UNIQUE INDEX one_item_out ON loans(equipment_id) WHERE state = 'collected';
CREATE UNIQUE INDEX one_request_per_student ON loans(owner_id, equipment_id, slot)
    WHERE state IN ('pending','approved','collected','returned');

CREATE TABLE sessions (
    token_hash BLOB PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id),
    expires INTEGER NOT NULL
);
CREATE INDEX sessions_by_expiry ON sessions(expires);

-- This local demo uses a shared limit for all attempts from the loopback browser.
CREATE TABLE login_window (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    minute INTEGER NOT NULL,
    attempts INTEGER NOT NULL
);
INSERT INTO login_window VALUES (1, 0, 0);
"""


@contextmanager
def connect(path, *, write=False):
    connection = sqlite3.connect(path, timeout=5)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    try:
        if write:
            # Reserve the writer before reading availability and changing a loan.
            connection.execute("BEGIN IMMEDIATE")
        yield connection
        connection.commit()
    except Exception:
        connection.rollback()
        raise
    finally:
        connection.close()