"""
app.py
======

Badminton Club UW-Oshkosh - Python application server.

Serves the website's static files (HTML, CSS, JavaScript, images) and exposes a
JSON API backed by Supabase PostgreSQL in production (SQLite locally) for:

    * membership registrations
    * contact messages
    * badminton events
    * executive board / club info
    * administrator authentication and authorization

Built entirely with the Python standard library (http.server, sqlite3, json,
datetime, pathlib, secrets, hashlib, hmac). No third-party packages are used.

Run with:

    python app.py

Optional flags:

    --host HOST          Interface to bind (default: 127.0.0.1)
    --port PORT          Port to listen on (default: 8000)
    --db PATH            SQLite database path (default: badminton_club.db)
    --seed               Load fictional sample data on first run
    --no-password        Skip admin creation (for automated tests)
    --reset-admin-password
                         Change the admin password without deleting data

The administrator account is initialized on first run. Set the ADMIN_PASSWORD
environment variable to choose the initial password, otherwise a random one is
generated and printed to the console once.

Environment variables:

    ADMIN_PASSWORD   Initial/override administrator password (first run only,
                     or use --reset-admin-password to change it later).
    DATABASE_PATH    Location of the SQLite database file (default:
                     badminton_club.db). Used for local development when
                     Supabase is not configured.
    SUPABASE_URL     Supabase project URL, e.g. https://<ref>.supabase.co.
                     When set (with the secret key), Supabase is the
                     permanent database and takes precedence over SQLite.
    SUPABASE_SECRET_KEY
                     Supabase secret/service-role key. Server-side ONLY --
                     never expose it in frontend code, Git, logs, or API
                     responses. (SUPABASE_SERVICE_ROLE_KEY is also accepted.)
    DEMO_MODE        When "1"/"true"/"yes"/"on", enables demonstration mode:
                     membership and contact submissions are rejected unless the
                     client explicitly marks them as fictional test data.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import mimetypes
import os
import secrets
import sys
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlparse

from database import (ALLOWED_ROLES, ALLOWED_SKILL_LEVELS, ALLOWED_SUBJECTS,
                      DB_FILENAME, SESSION_LIFETIME_HOURS, Database,
                      DatabaseUnavailableError, seed_database, validate_admin_password,
                      validate_choice, validate_email, validate_event_date,
                      validate_name)
from security import LoginGuard, RateLimiter, message_looks_like_spam
from supabase_db import SupabaseDatabase, SupabaseError, create_database

# Directory containing this script (used to locate static files).
BASE_DIR = Path(__file__).resolve().parent

# Default admin username.
ADMIN_USERNAME = "owner"

# Maximum size (bytes) of a JSON request body.
MAX_BODY_BYTES = 64 * 1024

# Rate limits for public (unauthenticated) endpoints.
PUBLIC_RATE_LIMIT = 5        # requests allowed ...
PUBLIC_RATE_WINDOW = 60.0    # ... per 60 seconds, per client

# Login attempt protection.
LOGIN_MAX_ATTEMPTS = 5
LOGIN_LOCKOUT_SECONDS = 900.0  # 15 minutes

# File extensions that may be served as static assets. Anything else
# (databases, source code, environment files, Git metadata) is refused so that
# private data can never be exposed through a direct URL.
SERVABLE_EXTENSIONS = {
    ".html", ".htm", ".css", ".js", ".mjs",
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico",
    ".pdf", ".txt", ".json", ".woff", ".woff2", ".ttf",
}

# Suffixes that must never be served, even if their extension looks harmless.
BLOCKED_SUFFIXES = (".db", ".sqlite", ".sqlite3", ".env", ".py", ".pyc", ".git")

# Clean public URLs mapped to page files:
#   /           -> index.html      /events  -> events.html
#   /privacy    -> privacy.html    /admin   -> submissions.html (dashboard)
CLEAN_PAGE_ROUTES = {
    "/events": "events.html",
    "/privacy": "privacy.html",
    "/admin": "submissions.html",
}

# Legacy .html URLs permanently redirect to their clean equivalents so old
# bookmarks/links keep working (301).
LEGACY_REDIRECTS = {
    "/index.html": "/",
    "/events.html": "/events",
    "/privacy.html": "/privacy",
    "/submissions.html": "/admin",
}

# Content-Security-Policy sent with every response. The site needs inline
# scripts/styles (single-file pages), Google Fonts, and the ui-avatars
# fallback images used by board photos; everything else stays same-origin.
# In particular, the browser never talks to Supabase directly (connect-src
# 'self'), so the secret key can never be needed client-side.
CSP_POLICY = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline'; "
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
    "font-src 'self' https://fonts.gstatic.com; "
    "img-src 'self' data: https://ui-avatars.com; "
    "connect-src 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "form-action 'self'"
)

# Name of the HttpOnly cookie carrying the admin session token.
SESSION_COOKIE_NAME = "admin_session"


def add_security_headers(handler) -> None:
    """Add standard browser security headers to a response being built."""
    handler.send_header("Content-Security-Policy", CSP_POLICY)
    handler.send_header("X-Content-Type-Options", "nosniff")
    handler.send_header("X-Frame-Options", "DENY")
    handler.send_header("Referrer-Policy", "no-referrer")


def extract_client_ip(forwarded_for, remote_addr) -> str:
    """Return the trusted client IP behind Render's proxy.

    Render appends the originating client IP as the **last** entry of
    X-Forwarded-For. Earlier entries are client-supplied and spoofable, so
    only the last entry is trusted for rate limiting / lockout keys.
    """
    if forwarded_for:
        parts = [p.strip() for p in str(forwarded_for).split(",") if p.strip()]
        if parts:
            return parts[-1]
    return remote_addr


# ---------------------------------------------------------------------------
# Small HTTP helpers
# ---------------------------------------------------------------------------

def json_response(handler, status: int, payload: dict, extra_headers=None) -> None:
    """Write a JSON response and end the request."""
    body = json.dumps(payload).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json; charset=utf-8")
    handler.send_header("Content-Length", str(len(body)))
    handler.send_header("Cache-Control", "no-store")
    add_security_headers(handler)
    for key, value in (extra_headers or {}).items():
        handler.send_header(key, value)
    handler.end_headers()
    if not getattr(handler, "_head_only", False):
        handler.wfile.write(body)


def read_json_body(handler) -> dict:
    """Read and parse a JSON request body, returning {} on failure."""
    try:
        length = int(handler.headers.get("Content-Length", "0"))
    except ValueError:
        length = 0
    if length <= 0 or length > MAX_BODY_BYTES:
        return {}
    raw = handler.rfile.read(length)
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


class BadmintonHandler(BaseHTTPRequestHandler):
    """HTTP request handler: static files + JSON API."""

    server_version = "BadmintonClub/1.0"

    # -- shared state ------------------------------------------------------
    # These are set on the server instance before serving (see create_server).
    # `db` is either the SQLite `Database` (local/tests) or `SupabaseDatabase`
    # (Render/production); both expose the same interface.
    db = None

    def _get_db(self):
        return self.server.db  # type: ignore[attr-defined]

    def _rate_limiter(self) -> RateLimiter:
        return self.server.rate_limiter  # type: ignore[attr-defined]

    def _login_guard(self) -> LoginGuard:
        return self.server.login_guard  # type: ignore[attr-defined]

    def _demo_mode(self) -> bool:
        return self.server.demo_mode  # type: ignore[attr-defined]

    def _client_ip(self) -> str:
        """Return the trusted client IP (last X-Forwarded-For hop on Render)."""
        return extract_client_ip(self.headers.get("X-Forwarded-For", ""),
                                 self.client_address[0])

    def _check_rate_limit(self, scope: str) -> bool:
        """Return True if the request is within limits, else respond 429.

        Limits are recorded in the database when the backend supports it, so
        they persist across restarts; otherwise an in-memory fallback is used.
        """
        key = f"{scope}:{self._client_ip()}"
        db = self._get_db()
        if hasattr(db, "rate_limit_allow"):
            allowed = db.rate_limit_allow(key, PUBLIC_RATE_LIMIT, PUBLIC_RATE_WINDOW)
        else:
            allowed = self._rate_limiter().allow(key)
        if allowed:
            return True
        json_response(self, 429, {"error": "Too many requests. Please try again later."})
        return False

    def _log_activity(self, action: str, target: str = "", username=None) -> None:
        """Best-effort admin activity logging (never breaks the main action)."""
        try:
            self._get_db().log_admin_activity(
                username or getattr(self, "_current_admin_username", "admin"),
                action, target,
            )
        except Exception:
            pass

    def log_message(self, fmt, *args):  # keep console output concise
        sys.stderr.write("[%s] %s\n" % (self.log_date_time_string(), fmt % args))

    # -- routing -----------------------------------------------------------
    def _db_error_response(self, exc) -> None:
        """Send a clear 503 when the configured database is unavailable.

        The exception message is logged server-side only (it never contains
        credentials). There is deliberately NO fallback to another database:
        when Supabase is configured, losing data silently is worse than
        failing loudly.
        """
        sys.stderr.write(f"Database unavailable: {exc}\n")
        try:
            json_response(self, 503, {
                "error": "Database temporarily unavailable. Please try again later."
            })
        except Exception:
            pass

    def do_GET(self):
        try:
            self._route_get()
        except (DatabaseUnavailableError, SupabaseError) as exc:
            self._db_error_response(exc)

    def do_HEAD(self):
        # Identical routing/auth/status/headers to GET, but no body is
        # written (the _head_only flag suppresses body writes in
        # json_response/static/CSV paths while keeping Content-Length).
        self._head_only = True
        self.do_GET()

    def do_POST(self):
        try:
            self._route_post()
        except (DatabaseUnavailableError, SupabaseError) as exc:
            self._db_error_response(exc)

    def do_PUT(self):
        try:
            self._route_put()
        except (DatabaseUnavailableError, SupabaseError) as exc:
            self._db_error_response(exc)

    def do_DELETE(self):
        try:
            self._route_delete()
        except (DatabaseUnavailableError, SupabaseError) as exc:
            self._db_error_response(exc)

    def _route_get(self):
        path = urlparse(self.path).path
        if path.startswith("/api/admin/"):
            self.handle_admin_get(path)
        elif path.startswith("/api/"):
            self.handle_api_get(path)
        else:
            self.serve_static(path)

    def _route_post(self):
        path = urlparse(self.path).path
        if path == "/api/membership":
            self.handle_membership()
        elif path == "/api/contact":
            self.handle_contact()
        elif path == "/api/admin/login":
            self.handle_login()
        elif path == "/api/admin/logout":
            self.handle_logout()
        elif path == "/api/admin/events":
            self.handle_admin_event_create()
        else:
            json_response(self, 404, {"error": "Not found."})

    def _route_put(self):
        path = urlparse(self.path).path
        if path.startswith("/api/admin/events/"):
            self.handle_admin_event_update(path)
        elif path in ("/api/admin/board", "/api/admin/club-info"):
            self.handle_admin_put(path)
        else:
            json_response(self, 404, {"error": "Not found."})

    def _route_delete(self):
        path = urlparse(self.path).path
        if path.startswith("/api/admin/submissions/"):
            self.handle_submission_delete(path)
        elif path.startswith("/api/admin/events/"):
            self.handle_admin_event_delete(path)
        else:
            json_response(self, 404, {"error": "Not found."})

    # -- authentication ----------------------------------------------------
    def _is_https(self) -> bool:
        # Trust the LAST X-Forwarded-Proto hop (appended by Render's proxy);
        # earlier entries are client-supplied and spoofable.
        parts = [p.strip().lower()
                 for p in (self.headers.get("X-Forwarded-Proto", "") or "").split(",")
                 if p.strip()]
        return bool(parts) and parts[-1] == "https"

    def _session_cookie_header(self, token: str, max_age: int) -> str:
        parts = [
            f"{SESSION_COOKIE_NAME}={token}",
            "Path=/",
            f"Max-Age={int(max_age)}",
            "HttpOnly",
            "SameSite=Lax",
        ]
        if self._is_https():
            parts.append("Secure")
        return "; ".join(parts)

    def _cookie_token(self) -> str:
        raw = self.headers.get("Cookie", "")
        if not raw:
            return ""
        try:
            parsed = SimpleCookie()
            parsed.load(raw)
            morsel = parsed.get(SESSION_COOKIE_NAME)
            return morsel.value if morsel else ""
        except Exception:
            return ""

    def _request_token(self) -> tuple[str, bool]:
        """Return (token, via_cookie) from the Bearer header or session cookie."""
        auth = self.headers.get("Authorization", "")
        if auth.startswith("Bearer "):
            return auth[7:].strip(), False
        token = self._cookie_token()
        return token, bool(token)

    def _require_auth(self, method: str = "GET") -> int | None:
        """Return the admin id if authorized, else respond 401 (or 403/CSRF).

        Accepts either a Bearer token (API clients/tests) or the HttpOnly
        session cookie (dashboard). Cookie-authenticated mutating requests
        must also send ``X-Requested-With: XMLHttpRequest`` -- a custom
        header cross-site forms cannot set without a CORS preflight (which
        this app never grants), giving effective CSRF protection. Bearer
        requests need no header because that credential is not ambient.
        """
        token, via_cookie = self._request_token()
        admin_id = self._get_db().validate_session(token) if token else None
        if admin_id is None:
            json_response(self, 401, {"error": "Authentication required."})
            return None
        if via_cookie and str(method).upper() not in ("GET", "HEAD", "OPTIONS"):
            if self.headers.get("X-Requested-With", "") != "XMLHttpRequest":
                json_response(self, 403, {
                    "error": "Forbidden: missing CSRF protection header."
                })
                return None
        # Remember who is acting, for the activity log (best-effort).
        self._current_admin_username = str(admin_id)
        try:
            admin = self._get_db().get_admin_by_id(admin_id)
            if admin:
                self._current_admin_username = admin["username"]
        except Exception:
            pass
        return admin_id

    # -- public API --------------------------------------------------------
    def handle_api_get(self, path):
        if path == "/api/events":
            json_response(self, 200, {"events": self._get_db().list_events()})
        elif path == "/api/health":
            json_response(self, 200, {"status": "ok"})
        elif path == "/api/status":
            json_response(self, 200, {
                "demo_mode": self._demo_mode(),
                "database": getattr(self._get_db(), "backend", "sqlite"),
            })
        else:
            json_response(self, 404, {"error": "Not found."})

    def _reject_oversized(self) -> bool:
        """Return True (and send 413) if the request body is too large."""
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        if length > MAX_BODY_BYTES:
            json_response(self, 413, {"error": "Request body too large."})
            return True
        return False

    def _honeypot_triggered(self, body: dict) -> bool:
        """Return True if a hidden anti-bot field was filled in."""
        # "website" is a hidden field real users never see or fill.
        for field in ("website", "url", "company_website"):
            value = body.get(field)
            if value and str(value).strip():
                return True
        return False

    def handle_membership(self):
        if self._reject_oversized():
            return
        if not self._check_rate_limit("membership"):
            return
        body = read_json_body(self)

        # Silently drop obvious bot submissions (hidden field filled in).
        if self._honeypot_triggered(body):
            return json_response(self, 201, {
                "message": "Thank you! Your membership registration has been received."
            })

        name = body.get("mName") or body.get("name")
        email = body.get("mEmail") or body.get("email")
        role = body.get("mRole") or body.get("role")
        skill = body.get("mLevel") or body.get("skill_level")

        # Demonstration mode: require an explicit test-data flag.
        if self._demo_mode() and not body.get("test_submission"):
            return json_response(self, 403, {
                "error": "This site is in demonstration mode. "
                         "Only fictional test submissions are accepted. "
                         "Please tick the 'This is fictional test data' box."
            })

        ok, msg = validate_name(name)
        if not ok:
            return json_response(self, 400, {"error": msg})
        ok, msg = validate_email(email)
        if not ok:
            return json_response(self, 400, {"error": msg})
        ok, msg = validate_choice(role, ALLOWED_ROLES, "Role")
        if not ok:
            return json_response(self, 400, {"error": msg})
        ok, msg = validate_choice(skill, ALLOWED_SKILL_LEVELS, "Skill level")
        if not ok:
            return json_response(self, 400, {"error": msg})

        try:
            membership_id = self._get_db().add_membership(name, email, role, skill)
        except ValueError as exc:
            return json_response(self, 409, {"error": str(exc)})
        return json_response(self, 201, {
            "message": "Thank you! Your membership registration has been received.",
            "id": membership_id,
        })

    def handle_contact(self):
        if self._reject_oversized():
            return
        if not self._check_rate_limit("contact"):
            return
        body = read_json_body(self)

        # Silently drop obvious bot submissions (hidden field filled in).
        if self._honeypot_triggered(body):
            return json_response(self, 201, {
                "message": "Thank you! Your message has been sent."
            })

        name = body.get("cName") or body.get("name")
        email = body.get("cEmail") or body.get("email")
        subject = body.get("cSubject") or body.get("subject")
        message = body.get("cMessage") or body.get("message")

        # Demonstration mode: require an explicit test-data flag.
        if self._demo_mode() and not body.get("test_submission"):
            return json_response(self, 403, {
                "error": "This site is in demonstration mode. "
                         "Only fictional test submissions are accepted. "
                         "Please tick the 'This is fictional test data' box."
            })

        # Basic spam protection: reject messages that contain links.
        if message_looks_like_spam(message):
            return json_response(self, 400, {
                "error": "Your message contains a link, which is not allowed."
            })

        ok, msg = validate_name(name)
        if not ok:
            return json_response(self, 400, {"error": msg})
        ok, msg = validate_email(email)
        if not ok:
            return json_response(self, 400, {"error": msg})
        ok, msg = validate_choice(subject, ALLOWED_SUBJECTS, "Subject")
        if not ok:
            return json_response(self, 400, {"error": msg})
        if message is None or not str(message).strip():
            return json_response(self, 400, {"error": "Message is required."})
        if len(str(message)) > 5000:
            return json_response(self, 400, {"error": "Message is too long."})

        message_id = self._get_db().add_message(name, email, subject, message)
        return json_response(self, 201, {
            "message": "Thank you! Your message has been sent.",
            "id": message_id,
        })

    # -- admin authentication ---------------------------------------------
    def _login_is_locked(self, guard_key: str) -> bool:
        db = self._get_db()
        if hasattr(db, "login_is_locked"):
            return db.login_is_locked(guard_key, LOGIN_MAX_ATTEMPTS, LOGIN_LOCKOUT_SECONDS)
        return self._login_guard().is_locked(guard_key)

    def _record_login_failure(self, guard_key: str) -> None:
        db = self._get_db()
        if hasattr(db, "record_login_failure"):
            db.record_login_failure(guard_key)
        else:
            self._login_guard().record_failure(guard_key)

    def _reset_login_failures(self, guard_key: str) -> None:
        db = self._get_db()
        if hasattr(db, "reset_login_failures"):
            db.reset_login_failures(guard_key)
        else:
            self._login_guard().reset(guard_key)

    def handle_login(self):
        if self._reject_oversized():
            return
        body = read_json_body(self)
        username = str(body.get("username", "")).strip()
        password = str(body.get("password", ""))

        # Lockout key combines the username and client IP to prevent both
        # targeted brute-force and distributed guessing. Counters are stored
        # in the database, so lockouts survive application restarts.
        guard_key = f"{username.lower()}:{self._client_ip()}"
        db = self._get_db()
        if hasattr(db, "record_login_attempt"):
            # Atomic check-and-record BEFORE password verification: parallel
            # guesses cannot all slip past the lockout check while each is
            # still hashing. A successful login resets the counter below.
            if db.record_login_attempt(guard_key, LOGIN_MAX_ATTEMPTS,
                                       LOGIN_LOCKOUT_SECONDS):
                return json_response(self, 429, {
                    "error": "Too many failed login attempts. Please try again later."
                })
            admin = db.authenticate(username, password)
            if admin is None:
                return json_response(self, 401, {"error": "Incorrect username or password."})
            self._reset_login_failures(guard_key)
        else:
            # Fallback for backends without atomic attempt recording.
            if self._login_is_locked(guard_key):
                return json_response(self, 429, {
                    "error": "Too many failed login attempts. Please try again later."
                })
            admin = db.authenticate(username, password)
            if admin is None:
                self._record_login_failure(guard_key)
                return json_response(self, 401, {"error": "Incorrect username or password."})
            self._reset_login_failures(guard_key)
        token = self._get_db().create_session(admin["id"])
        self._current_admin_username = admin["username"]
        self._log_activity("login", "", username=admin["username"])
        cookie = self._session_cookie_header(
            token, SESSION_LIFETIME_HOURS * 3600)
        # The JSON token is retained for API-client/test compatibility; the
        # dashboard itself relies on the HttpOnly cookie and does not store it.
        return json_response(
            self, 200, {"token": token, "username": admin["username"]},
            extra_headers={"Set-Cookie": cookie},
        )

    def handle_logout(self):
        token, _via_cookie = self._request_token()
        if token:
            try:
                admin_id = self._get_db().validate_session(token)
                if admin_id is not None:
                    admin = self._get_db().get_admin_by_id(admin_id)
                    self._current_admin_username = (
                        admin["username"] if admin else str(admin_id))
                    self._log_activity("logout")
            except Exception:
                pass
            self._get_db().delete_session(token)
        clear_cookie = self._session_cookie_header("", 0)
        json_response(self, 200, {"message": "Logged out."},
                      extra_headers={"Set-Cookie": clear_cookie})

    # -- admin submissions ------------------------------------------------
    def handle_admin_get(self, path):
        if self._require_auth("GET") is None:
            return
        if path == "/api/admin/submissions":
            db = self._get_db()
            json_response(self, 200, {
                "submissions": db.get_submissions(),
                "totals": db.submission_totals(),
            })
        elif path == "/api/admin/export/submissions.csv":
            self._send_submissions_csv()
        elif path == "/api/admin/activity":
            json_response(self, 200, {
                "activity": self._get_db().list_admin_activity(100)
            })
        elif path == "/api/admin/events":
            json_response(self, 200, {"events": self._get_db().list_events()})
        elif path == "/api/admin/board":
            json_response(self, 200, {"board": self._get_db().list_board_members()})
        elif path == "/api/admin/club-info":
            json_response(self, 200, {"club_info": self._get_db().get_club_info()})
        else:
            json_response(self, 404, {"error": "Not found."})

    def _send_submissions_csv(self):
        """Download all submissions as CSV (admin only; contents are logged nowhere)."""
        submissions = self._get_db().get_submissions()
        output = io.StringIO(newline="")
        writer = csv.writer(output)
        writer.writerow(["type", "id", "name", "email", "created_at",
                         "role", "skill_level", "subject", "message"])
        for s in submissions:
            details = s.get("details") or {}
            writer.writerow([
                s.get("type", ""),
                s.get("id", ""),
                s.get("name") or "",
                s.get("email") or "",
                s.get("created_at") or "",
                details.get("role", ""),
                details.get("skill_level", ""),
                details.get("subject", ""),
                details.get("message", ""),
            ])
        body = output.getvalue().encode("utf-8")
        self._log_activity("submissions.export", "csv")
        self.send_response(200)
        self.send_header("Content-Type", "text/csv; charset=utf-8")
        self.send_header("Content-Disposition",
                         'attachment; filename="badminton-submissions.csv"')
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        add_security_headers(self)
        self.end_headers()
        if not getattr(self, "_head_only", False):
            self.wfile.write(body)

    def handle_submission_delete(self, path):
        """DELETE /api/admin/submissions/{memberships|messages}/{id}"""
        if self._require_auth("DELETE") is None:
            return
        parts = [p for p in path.split("/") if p]
        # ["api", "admin", "submissions", kind, id]
        if len(parts) != 5:
            return json_response(self, 404, {"error": "Not found."})
        kind = parts[3]
        try:
            submission_id = int(parts[4])
        except ValueError:
            return json_response(self, 400, {"error": "Invalid submission id."})
        db = self._get_db()
        if kind == "memberships":
            deleted = db.delete_membership(submission_id)
        elif kind == "messages":
            deleted = db.delete_message(submission_id)
        else:
            return json_response(self, 404, {"error": "Not found."})
        if not deleted:
            return json_response(self, 404, {"error": "Submission not found."})
        self._log_activity("submission.delete", f"{kind}/{submission_id}")
        json_response(self, 200, {"message": "Submission deleted."})

    # -- admin event create / update / delete -----------------------------
    def _parse_event(self, body) -> tuple[dict | None, str | None]:
        """Validate an event payload. Returns (data, error)."""
        name = body.get("name")
        date = body.get("event_date") or body.get("date")
        start = body.get("start_time") or body.get("time")
        end = body.get("end_time") or ""
        location = body.get("location") or ""
        description = body.get("description") or ""

        if name is None or not str(name).strip():
            return None, "Event name is required."
        ok, msg = validate_event_date(date)
        if not ok:
            return None, msg
        if start is None or not str(start).strip():
            return None, "Start time is required."
        return {
            "name": name,
            "event_date": date,
            "start_time": start,
            "end_time": end,
            "location": location,
            "description": description,
        }, None

    def handle_admin_event_create(self):
        if self._require_auth("POST") is None:
            return
        data, err = self._parse_event(read_json_body(self))
        if err:
            return json_response(self, 400, {"error": err})
        event_id = self._get_db().add_event(**data)
        self._log_activity("event.create", f"events/{event_id}")
        json_response(self, 201, {"message": "Event created.", "id": event_id})

    def handle_admin_event_update(self, path):
        if self._require_auth("PUT") is None:
            return
        try:
            event_id = int(path.rsplit("/", 1)[-1])
        except ValueError:
            return json_response(self, 400, {"error": "Invalid event id."})
        data, err = self._parse_event(read_json_body(self))
        if err:
            return json_response(self, 400, {"error": err})
        if not self._get_db().update_event(event_id, **data):
            return json_response(self, 404, {"error": "Event not found."})
        self._log_activity("event.update", f"events/{event_id}")
        json_response(self, 200, {"message": "Event updated."})

    def handle_admin_event_delete(self, path):
        if self._require_auth("DELETE") is None:
            return
        try:
            event_id = int(path.rsplit("/", 1)[-1])
        except ValueError:
            return json_response(self, 400, {"error": "Invalid event id."})
        if not self._get_db().delete_event(event_id):
            return json_response(self, 404, {"error": "Event not found."})
        self._log_activity("event.delete", f"events/{event_id}")
        json_response(self, 200, {"message": "Event deleted."})

    # -- admin board / club info ------------------------------------------
    def handle_admin_put(self, path):
        if self._require_auth("PUT") is None:
            return
        if path == "/api/admin/board":
            body = read_json_body(self)
            members = body.get("board")
            if not isinstance(members, list):
                return json_response(self, 400, {"error": "Expected a board list."})
            self._get_db().replace_board_members(members)
            self._log_activity("board.update", "board_members")
            return json_response(self, 200, {"message": "Board updated."})
        if path == "/api/admin/club-info":
            body = read_json_body(self)
            data = body.get("club_info")
            if not isinstance(data, dict):
                return json_response(self, 400, {"error": "Expected club_info object."})
            self._get_db().set_club_info(data)
            self._log_activity("club_info.update", "club_info")
            return json_response(self, 200, {"message": "Club info updated."})
        json_response(self, 404, {"error": "Not found."})

    # -- static file serving ----------------------------------------------
    def _redirect(self, location: str):
        self.send_response(301)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        add_security_headers(self)
        self.end_headers()

    def serve_static(self, path):
        # Legacy .html URLs -> clean URLs (permanent redirect).
        if path in LEGACY_REDIRECTS:
            return self._redirect(LEGACY_REDIRECTS[path])

        # Trailing-slash variants redirect to the canonical clean URL so
        # relative assets (images) keep resolving from the site root.
        if len(path) > 1 and path.endswith("/"):
            return self._redirect(path.rstrip("/") or "/")

        # Clean page routes.
        if path in CLEAN_PAGE_ROUTES:
            path = "/" + CLEAN_PAGE_ROUTES[path]

        if path == "/":
            path = "/index.html"

        # Decode percent-encoded characters (e.g. %20 for spaces in image
        # filenames such as "Morepicture (2).jpeg").
        path = unquote(path)

        # Reject any path that traverses into a hidden entry (".git", ".env",
        # etc.) or targets a blocked file (database, source, environment).
        rel = path.lstrip("/")
        parts = [p for p in rel.split("/") if p]
        if any(part.startswith(".") for part in parts):
            return json_response(self, 404, {"error": "Not found."})
        lowered = rel.lower()
        if any(lowered.endswith(suffix) for suffix in BLOCKED_SUFFIXES):
            return json_response(self, 404, {"error": "Not found."})

        # Only serve files with a known-safe web extension.
        if Path(rel).suffix.lower() not in SERVABLE_EXTENSIONS:
            return json_response(self, 404, {"error": "Not found."})

        # Resolve safely within BASE_DIR to prevent path traversal.
        target = (BASE_DIR / rel).resolve()
        if not str(target).startswith(str(BASE_DIR)) or not target.is_file():
            return json_response(self, 404, {"error": "File not found."})

        ctype = mimetypes.guess_type(str(target))[0] or "application/octet-stream"
        if ctype.startswith("text/") or ctype in ("application/javascript",):
            ctype += "; charset=utf-8"
        data = target.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        add_security_headers(self)
        self.end_headers()
        if not getattr(self, "_head_only", False):
            self.wfile.write(data)


# ---------------------------------------------------------------------------
# Server setup
# ---------------------------------------------------------------------------

def initialize_admin(db, skip: bool) -> None:
    """Create the initial admin account and print credentials if generated."""
    if skip:
        return
    if db.get_admin(ADMIN_USERNAME) is not None:
        return

    password = os.environ.get("ADMIN_PASSWORD")
    generated = False
    ok, msg = validate_admin_password(password) if password else (False, "")
    if password and not ok:
        # Refuse weak env passwords: generate a strong one instead so the
        # deployment is never left with a guessable administrator password.
        print(f"Warning: ADMIN_PASSWORD rejected ({msg}). "
              "Generating a strong password instead.", file=sys.stderr)
        password = secrets.token_urlsafe(16)
        generated = True
    elif not password:
        password = secrets.token_urlsafe(16)
        generated = True

    db.create_admin(ADMIN_USERNAME, password)

    print("=" * 62)
    print("Administrator account initialized")
    print(f"  Username: {ADMIN_USERNAME}")
    if generated:
        # Only ever print a password that was generated just now (it exists
        # nowhere else). A password supplied via ADMIN_PASSWORD is already
        # known to the operator and must not be echoed into logs.
        print(f"  Password: {password}")
        print("  (A random password was generated because ADMIN_PASSWORD was")
        print("   not set. Save it now - it will not be shown again.)")
    else:
        print("  Password: (from ADMIN_PASSWORD environment variable)")
    print("=" * 62)


def create_server(db, host: str, port: int,
                  demo_mode: bool = False) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer((host, port), BadmintonHandler)
    server.db = db  # type: ignore[attr-defined]
    server.rate_limiter = RateLimiter(PUBLIC_RATE_LIMIT, PUBLIC_RATE_WINDOW)  # type: ignore[attr-defined]
    server.login_guard = LoginGuard(LOGIN_MAX_ATTEMPTS, LOGIN_LOCKOUT_SECONDS)  # type: ignore[attr-defined]
    server.demo_mode = demo_mode  # type: ignore[attr-defined]
    return server


def env_flag(name: str, default: bool = False) -> bool:
    """Read a boolean environment variable ('1', 'true', 'yes', 'on')."""
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() in ("1", "true", "yes", "on")


def reset_admin_password(db) -> None:
    """Change the existing admin password without touching saved submissions.

    The new password is read from the ADMIN_PASSWORD environment variable or,
    if that is unset, prompted for interactively. Submissions, events, and
    board data are left untouched.
    """
    if db.get_admin(ADMIN_USERNAME) is None:
        print("No administrator account exists yet. Run `python app.py` first.")
        return

    password = os.environ.get("ADMIN_PASSWORD")
    if not password:
        try:
            password = input("Enter a new administrator password: ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nNo password entered; aborting.")
            return

    if not password:
        print("Password cannot be empty; aborting.")
        return

    ok, msg = validate_admin_password(password)
    if not ok:
        print(f"Error: {msg} Aborting.")
        return

    try:
        db.update_admin_password(ADMIN_USERNAME, password)
    except ValueError as exc:
        print(f"Error: {exc} Aborting.")
        return
    print(f"Password updated for administrator '{ADMIN_USERNAME}'.")
    print("All existing admin sessions have been revoked.")
    print("Existing submissions, events, and board data were preserved.")


def main(argv=None) -> int:
    # Configurable locations: SUPABASE_URL + SUPABASE_SECRET_KEY select
    # Supabase (permanent, production); otherwise DATABASE_PATH/--db selects
    # local SQLite (development/tests). See create_database() for the exact
    # precedence and the no-silent-fallback rule.
    default_db = os.environ.get("DATABASE_PATH", DB_FILENAME)

    parser = argparse.ArgumentParser(description="Badminton Club UW-Oshkosh server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--db", default=default_db,
                        help="SQLite database path (ignored when Supabase is configured)")
    parser.add_argument("--seed", action="store_true",
                        help="Load fictional sample data on first run")
    parser.add_argument("--no-password", action="store_true",
                        help="Skip admin creation (for automated tests)")
    parser.add_argument("--reset-admin-password", action="store_true",
                        help="Change the admin password without deleting data")
    args = parser.parse_args(argv)

    demo_mode = env_flag("DEMO_MODE", default=False)

    try:
        db = create_database(args.db)
    except DatabaseUnavailableError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    using_supabase = isinstance(db, SupabaseDatabase)
    try:
        db.ping()
    except (DatabaseUnavailableError, SupabaseError) as exc:
        # Fail loudly. Never fall back to temporary SQLite storage, which
        # would silently lose data on Render's ephemeral filesystem.
        print(f"Error: configured database is unavailable: {exc}", file=sys.stderr)
        if using_supabase:
            print("Check SUPABASE_URL / SUPABASE_SECRET_KEY and confirm that "
                  "supabase_setup.sql has been run in the Supabase SQL Editor.",
                  file=sys.stderr)
        db.close()
        return 1

    if using_supabase:
        print("Using Supabase database (PostgreSQL via REST API).")
    else:
        print(f"Using local SQLite database: {args.db}")

    if args.reset_admin_password:
        reset_admin_password(db)
        db.close()
        return 0

    if args.seed:
        seed_database(db)

    initialize_admin(db, args.no_password)

    server = create_server(db, args.host, args.port, demo_mode=demo_mode)
    url = f"http://{args.host}:{args.port}"
    print(f"Serving Badminton Club UW-Oshkosh at {url}")
    if demo_mode:
        print("[DEMO MODE] Only fictional test submissions are accepted.")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down.")
    finally:
        server.server_close()
        db.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
