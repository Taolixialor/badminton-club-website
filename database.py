"""
database.py
===========

SQLite database layer for the Badminton Club UW-Oshkosh application.

This module provides all persistent-storage and security operations for the
application using only the Python standard library:

    * sqlite3    - relational database storage
    * hashlib    - password hashing (PBKDF2-HMAC-SHA256)
    * hmac       - constant-time password comparison
    * secrets    - salts and session tokens
    * datetime   - automatic timestamps and session expiry
    * re         - email / date validation

No third-party packages are required.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import sqlite3
import threading
from datetime import datetime, timedelta, timezone

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

DB_FILENAME = "badminton_club.db"

# Allowed values for membership / contact select fields (mirrors the website).
ALLOWED_ROLES = ("UWO Student", "Professor / Faculty", "Staff", "Community Member")
ALLOWED_SKILL_LEVELS = ("Beginner", "Intermediate", "Advanced", "Competitive")
ALLOWED_SUBJECTS = (
    "General Inquiry",
    "Membership Question",
    "Event / Tournament",
    "Other",
)

# Session lifetime (hours). Sessions are re-validated on every request.
SESSION_LIFETIME_HOURS = 8

# PBKDF2 work factor (standard-library only, no external KDF required).
PBKDF2_ITERATIONS = 200_000

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
TIME_RE = re.compile(r"^\d{1,2}:\d{2}\s*(?:AM|PM)?$", re.IGNORECASE)


class DatabaseUnavailableError(RuntimeError):
    """Raised when the configured database is unreachable or misconfigured.

    The HTTP layer converts this into a clear ``503`` response. Messages
    raised with this exception must never contain credentials or secret keys.
    """


# ---------------------------------------------------------------------------
# Password hashing and session tokens
# ---------------------------------------------------------------------------

def hash_password(password: str) -> tuple[str, str]:
    """Return a (salt, hash) tuple for *password* using PBKDF2-HMAC-SHA256."""
    salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        bytes.fromhex(salt),
        PBKDF2_ITERATIONS,
    )
    return salt, digest.hex()


def verify_password(password: str, salt: str, expected_hex: str) -> bool:
    """Return True if *password* matches the stored *salt* / *expected_hex*."""
    try:
        digest = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            bytes.fromhex(salt),
            PBKDF2_ITERATIONS,
        )
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(digest.hex(), expected_hex)


def new_session_token() -> str:
    """Return a cryptographically random URL-safe session token."""
    return secrets.token_urlsafe(32)


# Minimum administrator password length (characters). Enforced whenever an
# admin password is created or changed, in both database backends.
MIN_ADMIN_PASSWORD_LENGTH = 12


def validate_admin_password(password) -> tuple[bool, str]:
    """Validate an administrator password. Returns (ok, message)."""
    if password is None or not str(password):
        return False, "Administrator password is required."
    if len(str(password)) < MIN_ADMIN_PASSWORD_LENGTH:
        return False, (f"Administrator password must be at least "
                       f"{MIN_ADMIN_PASSWORD_LENGTH} characters long.")
    return True, ""


def utcnow_iso() -> str:
    """Return the current UTC timestamp as an ISO-8601 string."""
    return datetime.now(timezone.utc).isoformat()


# ---------------------------------------------------------------------------
# Input validation (server-side)
# ---------------------------------------------------------------------------

def validate_name(name) -> tuple[bool, str]:
    """Validate a person's name. Returns (ok, message)."""
    if name is None or not str(name).strip():
        return False, "Name is required."
    if len(str(name).strip()) < 2:
        return False, "Name must be at least 2 characters."
    if len(str(name)) > 120:
        return False, "Name must be 120 characters or fewer."
    return True, ""


def validate_email(email) -> tuple[bool, str]:
    """Validate an email address. Returns (ok, message)."""
    if email is None or not str(email).strip():
        return False, "Email address is required."
    email = str(email).strip()
    if len(email) > 320 or not EMAIL_RE.match(email):
        return False, "Please enter a valid email address."
    return True, ""


def validate_choice(value, allowed, label) -> tuple[bool, str]:
    """Validate that *value* is one of the *allowed* choices."""
    if value is None or value not in allowed:
        return False, f"{label} must be one of: {', '.join(allowed)}."
    return True, ""


def validate_event_date(date_str) -> tuple[bool, str]:
    """Validate a YYYY-MM-DD event date. Returns (ok, message)."""
    if date_str is None or not DATE_RE.match(str(date_str)):
        return False, "Event date must be in YYYY-MM-DD format."
    try:
        datetime.strptime(str(date_str), "%Y-%m-%d")
    except ValueError:
        return False, "Event date is not a real calendar date."
    return True, ""


# ---------------------------------------------------------------------------
# Database
# ---------------------------------------------------------------------------

class _CursorResult:
    """Materialized result of a query (rows + rowcount + lastrowid).

    Duck-types the parts of ``sqlite3.Cursor`` this module uses, so callers
    can ``fetchone()``/``fetchall()``/iterate without holding a live cursor
    on the shared connection.
    """

    def __init__(self, rows, rowcount, lastrowid):
        self._rows = rows
        self.rowcount = rowcount
        self.lastrowid = lastrowid
        self._index = 0

    def fetchone(self):
        if self._index >= len(self._rows):
            return None
        row = self._rows[self._index]
        self._index += 1
        return row

    def fetchall(self):
        return list(self._rows)

    def __iter__(self):
        return iter(self._rows)


class Database:
    """Thin wrapper around a SQLite connection with application methods."""

    backend = "sqlite"

    def __init__(self, path: str = DB_FILENAME):
        self.path = path
        self._lock = threading.RLock()
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self._execute("PRAGMA foreign_keys = ON")
        self.init_schema()


    def _execute(self, sql, params=()):
        """Execute SQL under a lock and materialize rows before releasing it.

        Returning an in-memory result (instead of a live cursor) makes the
        shared connection safe for concurrent use by threaded servers:
        no cursor is ever touched by two threads at once.
        """
        with self._lock:
            cursor = self.conn.execute(sql, params)
            rows = cursor.fetchall()
            return _CursorResult(rows, cursor.rowcount, cursor.lastrowid)

    def _commit(self):
        with self._lock:
            self.conn.commit()

    # -- schema ------------------------------------------------------------
    def init_schema(self) -> None:
        self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS memberships (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                name        TEXT NOT NULL,
                email       TEXT NOT NULL UNIQUE,
                role        TEXT NOT NULL,
                skill_level TEXT NOT NULL,
                created_at  TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS messages (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                name       TEXT NOT NULL,
                email      TEXT NOT NULL,
                subject    TEXT NOT NULL,
                message    TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS events (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                name        TEXT NOT NULL,
                event_date  TEXT NOT NULL,
                start_time  TEXT NOT NULL,
                end_time    TEXT,
                location    TEXT,
                description TEXT,
                created_at  TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS board_members (
                id    INTEGER PRIMARY KEY AUTOINCREMENT,
                name  TEXT NOT NULL,
                role  TEXT NOT NULL,
                email TEXT,
                bio   TEXT,
                photo TEXT
            );

            CREATE TABLE IF NOT EXISTS club_info (
                key   TEXT PRIMARY KEY,
                value TEXT
            );

            CREATE TABLE IF NOT EXISTS admins (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                username      TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                salt          TEXT NOT NULL,
                created_at    TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS sessions (
                token      TEXT PRIMARY KEY,
                admin_id   INTEGER NOT NULL,
                expires_at TEXT NOT NULL,
                FOREIGN KEY (admin_id) REFERENCES admins(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS rate_limit_hits (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                limiter_key TEXT NOT NULL,
                hit_at      TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS rate_limit_hits_key_time_idx
                ON rate_limit_hits (limiter_key, hit_at);

            CREATE TABLE IF NOT EXISTS login_attempts (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                limiter_key TEXT NOT NULL,
                attempted_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS login_attempts_key_time_idx
                ON login_attempts (limiter_key, attempted_at);

            CREATE TABLE IF NOT EXISTS admin_activity_log (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                admin_username TEXT NOT NULL,
                action        TEXT NOT NULL,
                target        TEXT,
                created_at    TEXT NOT NULL
            );
            """
        )
        self._commit()

    def close(self) -> None:
        self.conn.close()

    def ping(self) -> bool:
        """Return True if the database answers a trivial query."""
        self._execute("SELECT 1").fetchone()
        return True

    # -- memberships -------------------------------------------------------
    def email_registered(self, email: str) -> bool:
        cur = self._execute(
            "SELECT 1 FROM memberships WHERE email = ?", (email.strip().lower(),)
        )
        return cur.fetchone() is not None

    def add_membership(self, name, email, role, skill_level) -> int:
        """Insert a membership registration. Raises ValueError on duplicate email."""
        email = email.strip().lower()
        if self.email_registered(email):
            raise ValueError("This email is already registered as a member.")
        cur = self._execute(
            "INSERT INTO memberships (name, email, role, skill_level, created_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (name.strip(), email, role, skill_level, utcnow_iso()),
        )
        self._commit()
        return cur.lastrowid

    # -- messages ----------------------------------------------------------
    def add_message(self, name, email, subject, message) -> int:
        cur = self._execute(
            "INSERT INTO messages (name, email, subject, message, created_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (name.strip(), email.strip().lower(), subject, message.strip(), utcnow_iso()),
        )
        self._commit()
        return cur.lastrowid

    # -- submissions (combined view for the admin) -------------------------
    def get_submissions(self) -> list[dict]:
        """Return all memberships and messages, newest first."""
        memberships = [
            {
                "id": r["id"],
                "type": "Membership Sign-Up",
                "name": r["name"],
                "email": r["email"],
                "created_at": r["created_at"],
                "details": {
                    "role": r["role"],
                    "skill_level": r["skill_level"],
                },
            }
            for r in self._execute(
                "SELECT id, name, email, role, skill_level, created_at "
                "FROM memberships ORDER BY created_at DESC"
            )
        ]
        messages = [
            {
                "id": r["id"],
                "type": "Contact Message",
                "name": r["name"],
                "email": r["email"],
                "created_at": r["created_at"],
                "details": {
                    "subject": r["subject"],
                    "message": r["message"],
                },
            }
            for r in self._execute(
                "SELECT id, name, email, subject, message, created_at "
                "FROM messages ORDER BY created_at DESC"
            )
        ]
        combined = memberships + messages
        combined.sort(key=lambda s: s["created_at"], reverse=True)
        return combined

    def submission_totals(self) -> dict:
        """Return counts of memberships and contact messages."""
        m = self._execute("SELECT COUNT(*) FROM memberships").fetchone()[0]
        c = self._execute("SELECT COUNT(*) FROM messages").fetchone()[0]
        return {"memberships": m, "messages": c, "total": m + c}

    # -- submission deletion (admin only; enforced by the HTTP layer) -------
    def delete_membership(self, membership_id) -> bool:
        cur = self._execute(
            "DELETE FROM memberships WHERE id = ?", (int(membership_id),)
        )
        self._commit()
        return cur.rowcount > 0

    def delete_message(self, message_id) -> bool:
        cur = self._execute(
            "DELETE FROM messages WHERE id = ?", (int(message_id),)
        )
        self._commit()
        return cur.rowcount > 0

    # -- events ------------------------------------------------------------
    def list_events(self) -> list[dict]:
        rows = self._execute(
            "SELECT id, name, event_date, start_time, end_time, location, "
            "description, created_at FROM events ORDER BY event_date ASC"
        ).fetchall()
        return [dict(r) for r in rows]

    def get_event(self, event_id: int) -> dict | None:
        r = self._execute(
            "SELECT id, name, event_date, start_time, end_time, location, "
            "description, created_at FROM events WHERE id = ?",
            (event_id,),
        ).fetchone()
        return dict(r) if r else None

    def add_event(self, name, event_date, start_time, end_time, location, description) -> int:
        cur = self._execute(
            "INSERT INTO events (name, event_date, start_time, end_time, location, "
            "description, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (name.strip(), event_date, start_time.strip(), end_time or "",
             location or "", description or "", utcnow_iso()),
        )
        self._commit()
        return cur.lastrowid

    def update_event(self, event_id, name, event_date, start_time, end_time,
                     location, description) -> bool:
        cur = self._execute(
            "UPDATE events SET name = ?, event_date = ?, start_time = ?, "
            "end_time = ?, location = ?, description = ? WHERE id = ?",
            (name.strip(), event_date, start_time.strip(), end_time or "",
             location or "", description or "", event_id),
        )
        self._commit()
        return cur.rowcount > 0

    def delete_event(self, event_id) -> bool:
        cur = self._execute("DELETE FROM events WHERE id = ?", (event_id,))
        self._commit()
        return cur.rowcount > 0

    # -- board members -----------------------------------------------------
    def list_board_members(self) -> list[dict]:
        rows = self._execute(
            "SELECT id, name, role, email, bio, photo FROM board_members ORDER BY id"
        ).fetchall()
        return [dict(r) for r in rows]

    def replace_board_members(self, members: list[dict]) -> None:
        """Replace the entire executive board with *members*."""
        self._execute("DELETE FROM board_members")
        for m in members:
            self._execute(
                "INSERT INTO board_members (name, role, email, bio, photo) "
                "VALUES (?, ?, ?, ?, ?)",
                (m.get("name", ""), m.get("role", ""), m.get("email", ""),
                 m.get("bio", ""), m.get("photo", "")),
            )
        self._commit()

    # -- club info ---------------------------------------------------------
    def get_club_info(self) -> dict:
        rows = self._execute("SELECT key, value FROM club_info").fetchall()
        return {r["key"]: r["value"] for r in rows}

    def set_club_info(self, data: dict) -> None:
        for key, value in data.items():
            self._execute(
                "INSERT INTO club_info (key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, value),
            )
        self._commit()

    # -- admin authentication ---------------------------------------------
    def get_admin(self, username: str) -> sqlite3.Row | None:
        return self._execute(
            "SELECT id, username, password_hash, salt FROM admins WHERE username = ?",
            (username,),
        ).fetchone()

    def get_admin_by_id(self, admin_id):
        return self._execute(
            "SELECT id, username, password_hash, salt FROM admins WHERE id = ?",
            (int(admin_id),),
        ).fetchone()

    def create_admin(self, username: str, password: str) -> int:
        ok, msg = validate_admin_password(password)
        if not ok:
            raise ValueError(msg)
        salt, pwd_hash = hash_password(password)
        cur = self._execute(
            "INSERT INTO admins (username, password_hash, salt, created_at) "
            "VALUES (?, ?, ?, ?)",
            (username, pwd_hash, salt, utcnow_iso()),
        )
        self._commit()
        return cur.lastrowid

    def update_admin_password(self, username: str, password: str) -> bool:
        """Change an admin password and revoke all of their existing sessions."""
        ok, msg = validate_admin_password(password)
        if not ok:
            raise ValueError(msg)
        salt, pwd_hash = hash_password(password)
        cur = self._execute(
            "UPDATE admins SET password_hash = ?, salt = ? WHERE username = ?",
            (pwd_hash, salt, username),
        )
        if cur.rowcount <= 0:
            self._commit()
            return False
        # Revoke every existing session for this admin (e.g. after a reset).
        self._execute(
            "DELETE FROM sessions WHERE admin_id = "
            "(SELECT id FROM admins WHERE username = ?)",
            (username,),
        )
        self._commit()
        return True

    def authenticate(self, username: str, password: str) -> sqlite3.Row | None:
        """Return the admin row if credentials are valid, else None."""
        admin = self.get_admin(username)
        if admin is None:
            return None
        if not verify_password(password, admin["salt"], admin["password_hash"]):
            return None
        return admin

    # -- sessions ----------------------------------------------------------
    def create_session(self, admin_id: int) -> str:
        token = new_session_token()
        expires = (datetime.now(timezone.utc)
                   + timedelta(hours=SESSION_LIFETIME_HOURS)).isoformat()
        self._execute(
            "INSERT INTO sessions (token, admin_id, expires_at) VALUES (?, ?, ?)",
            (token, admin_id, expires),
        )
        self._commit()
        self._purge_expired_sessions()
        return token

    def validate_session(self, token: str) -> int | None:
        """Return the admin id for a valid, non-expired token, else None."""
        if not token:
            return None
        row = self._execute(
            "SELECT admin_id, expires_at FROM sessions WHERE token = ?", (token,)
        ).fetchone()
        if row is None:
            return None
        try:
            expires = datetime.fromisoformat(row["expires_at"])
        except ValueError:
            return None
        if datetime.now(timezone.utc) >= expires:
            self.delete_session(token)
            return None
        return row["admin_id"]

    def delete_session(self, token: str) -> None:
        self._execute("DELETE FROM sessions WHERE token = ?", (token,))
        self._commit()

    def _purge_expired_sessions(self) -> None:
        now = datetime.now(timezone.utc).isoformat()
        self._execute("DELETE FROM sessions WHERE expires_at <= ?", (now,))
        self._commit()

    # -- persistent rate limiting & login-attempt tracking -----------------
    # Counters live in the database (not process memory), so limits and
    # lockouts survive application restarts. Timestamps are ISO-8601 UTC,
    # which sorts lexicographically.
    @staticmethod
    def _cutoff_iso(window_seconds: float) -> str:
        return (datetime.now(timezone.utc)
                - timedelta(seconds=window_seconds)).isoformat()

    def rate_limit_allow(self, key: str, max_requests: int,
                         window_seconds: float) -> bool:
        """Record a hit for *key*; return False if the limit is exceeded.

        The purge/count/insert sequence runs under the database lock, so
        concurrent callers cannot all observe the same count and slip past
        the limit.
        """
        cutoff = self._cutoff_iso(window_seconds)
        with self._lock:
            self._execute("DELETE FROM rate_limit_hits WHERE hit_at <= ?", (cutoff,))
            count = self._execute(
                "SELECT COUNT(*) FROM rate_limit_hits "
                "WHERE limiter_key = ? AND hit_at > ?",
                (key, cutoff),
            ).fetchone()[0]
            if count >= max_requests:
                self._commit()
                return False
            self._execute(
                "INSERT INTO rate_limit_hits (limiter_key, hit_at) VALUES (?, ?)",
                (key, utcnow_iso()),
            )
            self._commit()
            return True

    def record_login_failure(self, key: str) -> None:
        self._execute(
            "INSERT INTO login_attempts (limiter_key, attempted_at) VALUES (?, ?)",
            (key, utcnow_iso()),
        )
        self._commit()

    def login_is_locked(self, key: str, max_attempts: int,
                        lockout_seconds: float) -> bool:
        cutoff = self._cutoff_iso(lockout_seconds)
        with self._lock:
            self._execute(
                "DELETE FROM login_attempts WHERE attempted_at <= ?", (cutoff,))
            count = self._execute(
                "SELECT COUNT(*) FROM login_attempts "
                "WHERE limiter_key = ? AND attempted_at > ?",
                (key, cutoff),
            ).fetchone()[0]
            self._commit()
            return count >= max_attempts

    def record_login_attempt(self, key: str, max_attempts: int,
                             lockout_seconds: float) -> bool:
        """Atomically check-and-record a login attempt.

        Returns True if the key is already locked (attempt blocked, nothing
        recorded); otherwise records the attempt under the lock and returns
        False. The login handler records *before* verifying the password, so
        parallel guesses cannot all pass the check first.
        """
        cutoff = self._cutoff_iso(lockout_seconds)
        with self._lock:
            self._execute(
                "DELETE FROM login_attempts WHERE attempted_at <= ?", (cutoff,))
            count = self._execute(
                "SELECT COUNT(*) FROM login_attempts "
                "WHERE limiter_key = ? AND attempted_at > ?",
                (key, cutoff),
            ).fetchone()[0]
            if count >= max_attempts:
                self._commit()
                return True
            self._execute(
                "INSERT INTO login_attempts (limiter_key, attempted_at) VALUES (?, ?)",
                (key, utcnow_iso()),
            )
            self._commit()
            return False

    def reset_login_failures(self, key: str) -> None:
        self._execute(
            "DELETE FROM login_attempts WHERE limiter_key = ?", (key,))
        self._commit()

    def clear_rate_limits(self) -> None:
        """Remove all rate-limit hits (used by tests)."""
        self._execute("DELETE FROM rate_limit_hits")
        self._commit()

    def clear_login_failures(self) -> None:
        """Remove all recorded login failures (used by tests)."""
        self._execute("DELETE FROM login_attempts")
        self._commit()

    # -- admin activity log --------------------------------------------------
    def log_admin_activity(self, admin_username: str, action: str,
                           target: str = "") -> None:
        """Record an admin action (never includes submission contents)."""
        self._execute(
            "INSERT INTO admin_activity_log (admin_username, action, target, created_at) "
            "VALUES (?, ?, ?, ?)",
            (admin_username, action, target or "", utcnow_iso()),
        )
        self._commit()

    def list_admin_activity(self, limit: int = 100) -> list[dict]:
        rows = self._execute(
            "SELECT id, admin_username, action, target, created_at "
            "FROM admin_activity_log ORDER BY created_at DESC LIMIT ?",
            (int(limit),),
        ).fetchall()
        return [dict(r) for r in rows]


# ---------------------------------------------------------------------------
# Sample / seed data (fictional, safe for public repositories)
# ---------------------------------------------------------------------------

def seed_database(db) -> None:
    """Load fictional sample data for demonstration and testing.

    Works with any object implementing the ``Database`` interface (SQLite
    locally, Supabase in production).
    """
    # Executive board (fictional names already used in the site UI).
    db.replace_board_members([
        {"name": "Khang Nguyen", "role": "Vice President",
         "email": "nguyenkh60@uwosh.edu",
         "bio": "Supports the president in executive duties and club operations.",
         "photo": "images/khang.jpeg"},
        {"name": "Dana Valdez Berber", "role": "Marketing",
         "email": "valdezbeda99@uwosh.edu",
         "bio": "Leads club promotion and social media outreach.",
         "photo": "images/dana.jpeg"},
        {"name": "Evan Kurzeja", "role": "Secretary",
         "email": "kurzejaev13@uwosh.edu",
         "bio": "Handles communications, records, and scheduling.",
         "photo": "images/evan.jpeg"},
        {"name": "Yijun Fan", "role": "Event Coordinator",
         "email": "fanyi97@uwosh.edu",
         "bio": "Plans and coordinates tournaments and social events.",
         "photo": "images/fan.jpeg"},
    ])

    db.set_club_info({
        "club_name": "Badminton Club UW-Oshkosh",
        "contact_email": "uwobc@outlook.com",
        "location": "Albee Hall, UW-Oshkosh Campus, Oshkosh, WI",
        "instagram": "https://www.instagram.com/uwob_c/",
    })

    # A couple of fictional sample events for the calendar.
    if not db.list_events():
        db.add_event(
            name="Open Practice",
            event_date="2027-01-15",
            start_time="5:00 PM",
            end_time="7:00 PM",
            location="Albee Hall 0115",
            description="Casual open practice for all skill levels.",
        )
        db.add_event(
            name="Club Tournament",
            event_date="2027-02-05",
            start_time="4:00 PM",
            end_time="8:00 PM",
            location="Albee Hall 0115",
            description="Friendly in-club tournament for members.",
        )
