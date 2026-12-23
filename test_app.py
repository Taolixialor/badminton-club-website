"""
test_app.py
===========

Automated tests for the Badminton Club UW-Oshkosh application.

Covers the database layer, input validation, password hashing, session
management, and the HTTP API. Uses only the Python standard library
(unittest, tempfile, threading, urllib.request).

Run with:

    python test_app.py
    python -m unittest test_app -v
"""

from __future__ import annotations

import contextlib
import http.client
import io
import json
import os
import re
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from app import (BadmintonHandler, create_server, extract_client_ip,
                 initialize_admin)
from database import (ALLOWED_ROLES, ALLOWED_SKILL_LEVELS, Database,
                      DatabaseUnavailableError, hash_password, seed_database,
                      validate_admin_password, validate_choice,
                      validate_email, validate_event_date, validate_name,
                      verify_password)
from security import LoginGuard, RateLimiter, message_looks_like_spam
from supabase_db import (SupabaseDatabase, SupabaseError, create_database)
from wsgi import create_app
from concurrent.futures import ThreadPoolExecutor
from wsgiref.util import setup_testing_defaults


# ---------------------------------------------------------------------------
# Unit tests - validation and password hashing
# ---------------------------------------------------------------------------

class ValidationTests(unittest.TestCase):
    def test_valid_name(self):
        ok, _ = validate_name("Taolixia Lor")
        self.assertTrue(ok)

    def test_missing_name(self):
        ok, msg = validate_name("")
        self.assertFalse(ok)
        self.assertIn("required", msg)

    def test_short_name(self):
        ok, _ = validate_name("A")
        self.assertFalse(ok)

    def test_valid_email(self):
        ok, _ = validate_email("student@uwosh.edu")
        self.assertTrue(ok)

    def test_invalid_email(self):
        ok, _ = validate_email("not-an-email")
        self.assertFalse(ok)

    def test_valid_choice(self):
        ok, _ = validate_choice("UWO Student", ALLOWED_ROLES, "Role")
        self.assertTrue(ok)

    def test_invalid_choice(self):
        ok, _ = validate_choice("Hacker", ALLOWED_ROLES, "Role")
        self.assertFalse(ok)

    def test_valid_event_date(self):
        ok, _ = validate_event_date("2027-01-15")
        self.assertTrue(ok)

    def test_invalid_event_date(self):
        ok, _ = validate_event_date("2027-13-40")
        self.assertFalse(ok)

    def test_skill_levels_valid(self):
        for level in ALLOWED_SKILL_LEVELS:
            ok, _ = validate_choice(level, ALLOWED_SKILL_LEVELS, "Skill")
            self.assertTrue(ok)


class PasswordTests(unittest.TestCase):
    def test_hash_and_verify(self):
        salt, digest = hash_password("secret-password")
        self.assertTrue(verify_password("secret-password", salt, digest))

    def test_wrong_password_fails(self):
        salt, digest = hash_password("secret-password")
        self.assertFalse(verify_password("wrong", salt, digest))

    def test_salt_is_unique(self):
        salt1, _ = hash_password("same")
        salt2, _ = hash_password("same")
        self.assertNotEqual(salt1, salt2)


# ---------------------------------------------------------------------------
# Unit tests - database operations
# ---------------------------------------------------------------------------

class DatabaseTests(unittest.TestCase):
    def setUp(self):
        fd, self.db_path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        self.db = Database(self.db_path)

    def tearDown(self):
        self.db.close()
        if os.path.exists(self.db_path):
            os.remove(self.db_path)

    def test_add_membership(self):
        mid = self.db.add_membership(
            "Taolixia Lor", "test@uwosh.edu", "UWO Student", "Beginner"
        )
        self.assertGreater(mid, 0)

    def test_duplicate_membership_rejected(self):
        self.db.add_membership("A", "dup@uwosh.edu", "UWO Student", "Beginner")
        with self.assertRaises(ValueError):
            self.db.add_membership("B", "dup@uwosh.edu", "Staff", "Advanced")

    def test_email_case_insensitive_duplicate(self):
        self.db.add_membership("A", "DUP@uwosh.edu", "UWO Student", "Beginner")
        with self.assertRaises(ValueError):
            self.db.add_membership("B", "dup@uwosh.edu", "Staff", "Advanced")

    def test_add_message(self):
        mid = self.db.add_message(
            "Student", "msg@uwosh.edu", "General Inquiry", "Hello!"
        )
        self.assertGreater(mid, 0)

    def test_submission_totals(self):
        self.db.add_membership("A", "a@uwosh.edu", "UWO Student", "Beginner")
        self.db.add_membership("B", "b@uwosh.edu", "Staff", "Advanced")
        self.db.add_message("C", "c@uwosh.edu", "Other", "Hi")
        totals = self.db.submission_totals()
        self.assertEqual(totals["memberships"], 2)
        self.assertEqual(totals["messages"], 1)
        self.assertEqual(totals["total"], 3)

    def test_event_crud(self):
        eid = self.db.add_event(
            "Practice", "2027-01-15", "5:00 PM", "7:00 PM", "Albee Hall", "Open"
        )
        self.assertGreater(eid, 0)
        events = self.db.list_events()
        self.assertEqual(len(events), 1)
        self.db.update_event(
            eid, "Practice", "2027-01-22", "5:00 PM", "7:00 PM", "Albee Hall", "Open"
        )
        self.assertEqual(self.db.list_events()[0]["event_date"], "2027-01-22")
        self.db.delete_event(eid)
        self.assertEqual(len(self.db.list_events()), 0)

    def test_persistence_after_reopen(self):
        self.db.add_membership("Persist", "persist@uwosh.edu", "UWO Student", "Beginner")
        self.db.close()
        reopened = Database(self.db_path)
        try:
            self.assertTrue(reopened.email_registered("persist@uwosh.edu"))
        finally:
            reopened.close()

    def test_admin_auth(self):
        self.db.create_admin("owner", "topsecret-123")
        self.assertIsNotNone(self.db.authenticate("owner", "topsecret-123"))
        self.assertIsNone(self.db.authenticate("owner", "wrong"))

    def test_session_flow(self):
        admin_id = self.db.create_admin("owner", "topsecret-123")
        token = self.db.create_session(admin_id)
        self.assertEqual(self.db.validate_session(token), admin_id)
        self.db.delete_session(token)
        self.assertIsNone(self.db.validate_session(token))


# ---------------------------------------------------------------------------
# Integration tests - HTTP API
# ---------------------------------------------------------------------------

class ApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fd, cls.db_path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        cls.db = Database(cls.db_path)
        cls.db.create_admin("owner", "test-password-123")
        cls.server = create_server(cls.db, "127.0.0.1", 0)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.db.close()
        if os.path.exists(cls.db_path):
            os.remove(cls.db_path)

    def _request(self, method, path, payload=None, token=None):
        url = f"http://127.0.0.1:{self.port}{path}"
        data = json.dumps(payload).encode() if payload is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("Content-Type", "application/json")
        if token:
            req.add_header("Authorization", f"Bearer {token}")
        try:
            with urllib.request.urlopen(req) as resp:
                body = resp.read()
                return resp.status, self._parse_body(body)
        except urllib.error.HTTPError as exc:
            with exc:
                body = exc.read()
                return exc.code, self._parse_body(body)

    @staticmethod
    def _parse_body(body):
        """Parse a response body as JSON, returning {} for non-JSON/binary."""
        if not body:
            return {}
        try:
            return json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return {}

    def setUp(self):
        self.db.clear_rate_limits()
        self.db.clear_login_failures()

    def test_health(self):
        status, _ = self._request("GET", "/api/health")
        self.assertEqual(status, 200)

    def test_successful_membership(self):
        status, body = self._request("POST", "/api/membership", {
            "mName": "Test Person", "mEmail": "member@example.com",
            "mRole": "UWO Student", "mLevel": "Beginner",
        })
        self.assertEqual(status, 201, body)
        self.assertIn("message", body)

    def test_duplicate_membership(self):
        payload = {"mName": "Dup", "mEmail": "dup@example.com",
                   "mRole": "Staff", "mLevel": "Advanced"}
        self._request("POST", "/api/membership", payload)
        status, body = self._request("POST", "/api/membership", payload)
        self.assertEqual(status, 409)

    def test_invalid_email(self):
        status, body = self._request("POST", "/api/membership", {
            "mName": "Bad", "mEmail": "nope", "mRole": "Staff", "mLevel": "Beginner",
        })
        self.assertEqual(status, 400)

    def test_missing_field(self):
        status, _ = self._request("POST", "/api/contact", {
            "cName": "OnlyName", "cEmail": "x@example.com",
            "cSubject": "General Inquiry", "cMessage": "",
        })
        self.assertEqual(status, 400)

    def test_successful_contact(self):
        status, body = self._request("POST", "/api/contact", {
            "cName": "Contact Person", "cEmail": "contact@example.com",
            "cSubject": "General Inquiry", "cMessage": "Hello there.",
        })
        self.assertEqual(status, 201, body)

    def test_public_events(self):
        status, body = self._request("GET", "/api/events")
        self.assertEqual(status, 200)
        self.assertIn("events", body)

    def test_unauthorized_admin_access(self):
        status, _ = self._request("GET", "/api/admin/submissions")
        self.assertEqual(status, 401)

    def test_login_and_submissions(self):
        status, body = self._request("POST", "/api/admin/login", {
            "username": "owner", "password": "test-password-123",
        })
        self.assertEqual(status, 200)
        token = body["token"]
        status, body = self._request("GET", "/api/admin/submissions", token=token)
        self.assertEqual(status, 200)
        self.assertIn("submissions", body)

    def test_wrong_password_login(self):
        status, _ = self._request("POST", "/api/admin/login", {
            "username": "owner", "password": "wrong",
        })
        self.assertEqual(status, 401)

    def test_event_creation_and_display(self):
        status, body = self._request("POST", "/api/admin/login", {
            "username": "owner", "password": "test-password-123",
        })
        token = body["token"]
        status, body = self._request("POST", "/api/admin/events", {
            "name": "Test Event", "event_date": "2027-02-01",
            "start_time": "5:00 PM", "end_time": "7:00 PM",
            "location": "Albee Hall", "description": "Test",
        }, token=token)
        self.assertEqual(status, 201, body)
        status, body = self._request("GET", "/api/events")
        names = [e["name"] for e in body["events"]]
        self.assertIn("Test Event", names)

    def test_event_requires_auth(self):
        status, _ = self._request("POST", "/api/admin/events", {
            "name": "X", "event_date": "2027-02-01", "start_time": "5:00 PM",
        })
        self.assertEqual(status, 401)

    # -- static file serving security -------------------------------------
    def test_serve_index_page(self):
        status, _ = self._request("GET", "/")
        self.assertEqual(status, 200)

    def test_block_database_file(self):
        status, _ = self._request("GET", "/badminton_club.db")
        self.assertEqual(status, 404)

    def test_block_python_source(self):
        status, _ = self._request("GET", "/app.py")
        self.assertEqual(status, 404)

    def test_block_hidden_git_path(self):
        status, _ = self._request("GET", "/.git/config")
        self.assertEqual(status, 404)

    def test_block_env_file(self):
        status, _ = self._request("GET", "/.env")
        self.assertEqual(status, 404)

    def test_serve_image_with_spaces_and_parentheses(self):
        # "Morepicture (2).jpeg" must be reachable via a percent-encoded URL.
        encoded = urllib.parse.quote("Morepicture (2).jpeg")
        status, _ = self._request("GET", "/" + encoded)
        self.assertEqual(status, 200)


# ---------------------------------------------------------------------------
# Unit tests - security helpers
# ---------------------------------------------------------------------------

class SecurityUnitTests(unittest.TestCase):
    def test_rate_limiter_allows_then_blocks(self):
        rl = RateLimiter(3, 60.0)
        self.assertTrue(rl.allow("x"))
        self.assertTrue(rl.allow("x"))
        self.assertTrue(rl.allow("x"))
        self.assertFalse(rl.allow("x"))  # 4th exceeds limit

    def test_rate_limiter_isolated_by_key(self):
        rl = RateLimiter(1, 60.0)
        self.assertTrue(rl.allow("a"))
        self.assertTrue(rl.allow("b"))  # different key, not blocked

    def test_login_guard_locks_after_failures(self):
        lg = LoginGuard(3, 60.0)
        for _ in range(3):
            lg.record_failure("k")
        self.assertTrue(lg.is_locked("k"))

    def test_login_guard_reset(self):
        lg = LoginGuard(3, 60.0)
        lg.record_failure("k")
        lg.reset("k")
        self.assertFalse(lg.is_locked("k"))

    def test_spam_detection(self):
        self.assertTrue(message_looks_like_spam("visit http://example.com"))
        self.assertTrue(message_looks_like_spam("check www.example.com"))
        self.assertFalse(message_looks_like_spam("When do you play?"))


# ---------------------------------------------------------------------------
# Integration tests - HTTP security features
# ---------------------------------------------------------------------------

class SecurityApiTests(unittest.TestCase):
    """Tests for rate limiting, lockout, size limits, spam, and honeypot."""

    @classmethod
    def setUpClass(cls):
        fd, cls.db_path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        cls.db = Database(cls.db_path)
        cls.db.create_admin("owner", "test-password-123")
        cls.server = create_server(cls.db, "127.0.0.1", 0, demo_mode=False)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.db.close()
        if os.path.exists(cls.db_path):
            os.remove(cls.db_path)

    def setUp(self):
        self.server.rate_limiter.clear()
        self.server.login_guard.clear()
        if hasattr(self, "db"):
            self.db.clear_rate_limits()
            self.db.clear_login_failures()

    def _request(self, method, path, payload=None, token=None):
        url = f"http://127.0.0.1:{self.port}{path}"
        data = json.dumps(payload).encode() if payload is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("Content-Type", "application/json")
        if token:
            req.add_header("Authorization", f"Bearer {token}")
        try:
            with urllib.request.urlopen(req) as resp:
                return resp.status, self._parse_body(resp.read())
        except urllib.error.HTTPError as exc:
            with exc:
                return exc.code, self._parse_body(exc.read())

    @staticmethod
    def _parse_body(body):
        if not body:
            return {}
        try:
            return json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return {}

    def test_rate_limit_membership(self):
        for i in range(5):
            payload = {"mName": "Rate", "mEmail": f"rate{i}@example.com",
                       "mRole": "UWO Student", "mLevel": "Beginner"}
            status, _ = self._request("POST", "/api/membership", payload)
            self.assertEqual(status, 201)
        payload = {"mName": "Rate", "mEmail": "rate9@example.com",
                   "mRole": "UWO Student", "mLevel": "Beginner"}
        status, _ = self._request("POST", "/api/membership", payload)
        self.assertEqual(status, 429)

    def test_login_lockout(self):
        for _ in range(5):
            status, _ = self._request("POST", "/api/admin/login",
                                      {"username": "owner", "password": "wrong"})
            self.assertEqual(status, 401)
        # 6th attempt is locked, even with the correct password.
        status, _ = self._request("POST", "/api/admin/login",
                                  {"username": "owner", "password": "test-password-123"})
        self.assertEqual(status, 429)

    def test_request_size_limit(self):
        big = "x" * 70000
        status, _ = self._request("POST", "/api/contact", {
            "cName": "Big", "cEmail": "big@example.com",
            "cSubject": "Other", "cMessage": big,
        })
        self.assertEqual(status, 413)

    def test_spam_url_rejected(self):
        status, _ = self._request("POST", "/api/contact", {
            "cName": "Spam", "cEmail": "spam@example.com",
            "cSubject": "Other", "cMessage": "Check http://spam.example.com",
        })
        self.assertEqual(status, 400)

    def test_honeypot_dropped(self):
        status, _ = self._request("POST", "/api/membership", {
            "mName": "Bot", "mEmail": "bot@example.com",
            "mRole": "Staff", "mLevel": "Beginner", "website": "spam.example.com",
        })
        self.assertEqual(status, 201)  # fake success, silently dropped
        # Verify the bot submission was not stored.
        _, login = self._request("POST", "/api/admin/login",
                                 {"username": "owner", "password": "test-password-123"})
        status, body = self._request("GET", "/api/admin/submissions", token=login["token"])
        self.assertEqual(status, 200)
        emails = [s["email"] for s in body["submissions"]]
        self.assertNotIn("bot@example.com", emails)


# ---------------------------------------------------------------------------
# Integration tests - demonstration mode
# ---------------------------------------------------------------------------

class DemoModeTests(unittest.TestCase):
    """Tests for DEMO_MODE behavior (only fictional test submissions)."""

    @classmethod
    def setUpClass(cls):
        fd, cls.db_path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        cls.db = Database(cls.db_path)
        cls.db.create_admin("owner", "test-password-123")
        cls.server = create_server(cls.db, "127.0.0.1", 0, demo_mode=True)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.db.close()
        if os.path.exists(cls.db_path):
            os.remove(cls.db_path)

    def setUp(self):
        self.server.rate_limiter.clear()
        self.db.clear_rate_limits()
        self.db.clear_login_failures()

    def _request(self, method, path, payload=None, token=None):
        url = f"http://127.0.0.1:{self.port}{path}"
        data = json.dumps(payload).encode() if payload is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("Content-Type", "application/json")
        if token:
            req.add_header("Authorization", f"Bearer {token}")
        try:
            with urllib.request.urlopen(req) as resp:
                return resp.status, self._parse_body(resp.read())
        except urllib.error.HTTPError as exc:
            with exc:
                return exc.code, self._parse_body(exc.read())

    @staticmethod
    def _parse_body(body):
        if not body:
            return {}
        try:
            return json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return {}

    def test_status_reports_demo_mode(self):
        status, body = self._request("GET", "/api/status")
        self.assertEqual(status, 200)
        self.assertTrue(body["demo_mode"])

    def test_membership_rejected_without_test_flag(self):
        status, _ = self._request("POST", "/api/membership", {
            "mName": "Real Person", "mEmail": "real@example.com",
            "mRole": "UWO Student", "mLevel": "Beginner",
        })
        self.assertEqual(status, 403)

    def test_contact_rejected_without_test_flag(self):
        status, _ = self._request("POST", "/api/contact", {
            "cName": "Real Person", "cEmail": "real@example.com",
            "cSubject": "General Inquiry", "cMessage": "When do you play?",
        })
        self.assertEqual(status, 403)

    def test_membership_accepted_with_test_flag(self):
        status, _ = self._request("POST", "/api/membership", {
            "mName": "Test Person", "mEmail": "test@example.com",
            "mRole": "UWO Student", "mLevel": "Beginner", "test_submission": "yes",
        })
        self.assertEqual(status, 201)


# ---------------------------------------------------------------------------
# Fake PostgREST transport for Supabase tests (no network required)
# ---------------------------------------------------------------------------

class _FakeResponse:
    def __init__(self, status, body: bytes, headers=None):
        self.status = status
        self._body = body
        self.headers = headers or {}

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class FakePostgrest:
    """In-memory stand-in for the Supabase PostgREST API.

    Implements the subset of PostgREST the client uses: filtering
    (eq/lt/gt/gte/lte), ordering, projection, Range pagination, exact
    counts, inserts (incl. upsert), patches, and deletes -- plus unique
    violation (23505) behaviour for membership emails and admin usernames.
    Set ``fail = True`` to simulate an unreachable database.
    """

    TABLES = ("memberships", "messages", "events", "board_members",
              "club_info", "admins", "sessions", "rate_limit_hits",
              "login_attempts", "admin_activity_log")

    def __init__(self, expected_key="test-secret"):
        self.expected_key = expected_key
        self.tables = {name: [] for name in self.TABLES}
        self.counters = {name: 0 for name in self.TABLES}
        self.fail = False
        # When True, /rpc/* calls answer 404 PGRST202 like a project where
        # supabase_migration_atomic_limits.sql has not been run yet.
        self.rpc_missing = False
        self._rpc_lock = threading.Lock()

    # -- helpers -----------------------------------------------------------
    @staticmethod
    def _http_error(url, status, code, message):
        payload = json.dumps({"code": code, "message": message}).encode()
        return urllib.error.HTTPError(url, status, message, {}, io.BytesIO(payload))

    @staticmethod
    def _compare(row_value, op, target):
        if row_value is None:
            return False
        try:
            left, right = float(row_value), float(target)
        except (TypeError, ValueError):
            left, right = str(row_value), str(target)
        return {"eq": left == right, "neq": left != right, "lt": left < right,
                "lte": left <= right, "gt": left > right,
                "gte": left >= right}.get(op, False)

    def _apply_filters(self, rows, params):
        reserved = {"select", "order", "limit", "offset", "on_conflict"}
        result = list(rows)
        for key, values in params.items():
            if key in reserved:
                continue
            expr = values[0]
            op, _, target = expr.partition(".")
            result = [r for r in result if self._compare(r.get(key), op, target)]
        return result

    @staticmethod
    def _apply_order(rows, params):
        order = params.get("order", [None])[0]
        if not order:
            return rows
        column, _, direction = order.partition(".")
        return sorted(rows, key=lambda r: str(r.get(column) or ""),
                      reverse=(direction == "desc"))

    @staticmethod
    def _project(rows, params):
        select = params.get("select", ["*"])[0]
        if select == "*":
            return [dict(r) for r in rows]
        columns = [c.strip() for c in select.split(",")]
        return [{c: r.get(c) for c in columns} for r in rows]

    # -- transport entry point --------------------------------------------
    def __call__(self, req, timeout=None):
        if self.fail:
            raise urllib.error.URLError("Connection refused")
        url = req.full_url
        headers = {k.lower(): v for k, v in req.headers.items()}
        if headers.get("apikey") != self.expected_key:
            raise self._http_error(url, 401, "401", "Invalid API key")

        parsed = urllib.parse.urlparse(url)
        segments = parsed.path.rstrip("/").split("/")
        method = req.get_method()
        body = req.data
        if len(segments) >= 2 and segments[-2] == "rpc":
            payload = json.loads(body.decode()) if body else {}
            return self._handle_rpc(url, segments[-1], payload)
        table = segments[-1]
        if table not in self.tables:
            raise self._http_error(url, 404, "PGRST205",
                                   f"Could not find the table '{table}' in the schema cache")
        params = urllib.parse.parse_qs(parsed.query)
        prefer = headers.get("prefer", "")
        payload = json.loads(body.decode()) if body else None

        if method == "GET":
            rows = self._apply_order(self._apply_filters(self.tables[table], params), params)
            total = len(rows)
            range_header = headers.get("range")
            if range_header:
                start_s, _, end_s = range_header.partition("-")
                start = int(start_s or 0)
                end = int(end_s) if end_s else total - 1
                page = rows[start:end + 1]
                resp_headers = {"Content-Range": f"{start}-{start + len(page) - 1}/{total}"}
            elif "limit" in params:
                page = rows[:int(params["limit"][0])]
                resp_headers = {"Content-Range": f"*/{total}"}
            else:
                page = rows
                resp_headers = {"Content-Range": f"*/{total}"}
            return _FakeResponse(200, json.dumps(self._project(page, params)).encode(),
                                 resp_headers)

        if method == "POST":
            items = payload if isinstance(payload, list) else [payload]
            inserted = []
            on_conflict = params.get("on_conflict", [None])[0]
            for item in items:
                item = dict(item)
                if on_conflict:
                    key = on_conflict
                    existing = [r for r in self.tables[table] if r.get(key) == item.get(key)]
                    if existing:
                        existing[0].update(item)
                        inserted.append(dict(existing[0]))
                        continue
                if table == "memberships":
                    lower = str(item.get("email", "")).lower()
                    if any(str(r.get("email", "")).lower() == lower
                           for r in self.tables[table]):
                        raise self._http_error(
                            url, 409, "23505",
                            "duplicate key value violates unique constraint")
                if table == "admins":
                    if any(r.get("username") == item.get("username")
                           for r in self.tables[table]):
                        raise self._http_error(
                            url, 409, "23505",
                            "duplicate key value violates unique constraint")
                if table not in ("club_info", "sessions"):
                    self.counters[table] += 1
                    item["id"] = self.counters[table]
                self.tables[table].append(item)
                inserted.append(dict(item))
            if "return=representation" in prefer:
                return _FakeResponse(201, json.dumps(inserted).encode())
            return _FakeResponse(201, b"")

        if method in ("PATCH", "DELETE"):
            matched = self._apply_filters(self.tables[table], params)
            if method == "PATCH":
                for row in matched:
                    row.update(payload or {})
            else:
                self.tables[table] = [r for r in self.tables[table] if r not in matched]
            if "return=representation" in prefer:
                return _FakeResponse(200, json.dumps([dict(r) for r in matched]).encode())
            return _FakeResponse(204, b"")

        raise self._http_error(url, 405, "405", "Method not allowed")

    # -- Postgres RPC functions (atomic limits) ------------------------------
    def _handle_rpc(self, url, name, args):
        """Serve /rpc/rate_limit_allow and /rpc/record_login_attempt.

        Mirrors supabase_migration_atomic_limits.sql: purge expired rows,
        count, and conditionally insert -- serialized per key with a lock
        standing in for pg_advisory_xact_lock. An unknown (or simulated
        missing) function answers 404 PGRST202 like real PostgREST.
        """
        known = ("rate_limit_allow", "record_login_attempt")
        if self.rpc_missing or name not in known:
            raise self._http_error(
                url, 404, "PGRST202",
                f"Could not find the function public.{name}")
        with self._rpc_lock:
            if name == "rate_limit_allow":
                allowed = self._rpc_limit(args.get("p_key"),
                                          int(args.get("p_max", 0)),
                                          int(args.get("p_window_seconds", 0)),
                                          "rate_limit_hits", "hit_at")
                # SQL: returns false when at/over the limit, else records + true
                return _FakeResponse(200, json.dumps(allowed).encode())
            locked = not self._rpc_limit(args.get("p_key"),
                                         int(args.get("p_max", 0)),
                                         int(args.get("p_lockout_seconds", 0)),
                                         "login_attempts", "attempted_at")
            # SQL: returns true when already locked (records nothing),
            # else records the attempt and returns false
            return _FakeResponse(200, json.dumps(locked).encode())

    def _rpc_limit(self, key, maximum, window_seconds, table, ts_field):
        """Purge/count/insert under the RPC lock. True if a row was recorded."""
        cutoff = datetime.now(timezone.utc) - timedelta(seconds=window_seconds)
        rows = []
        for row in self.tables[table]:
            stamp = row.get(ts_field)
            try:
                when = datetime.fromisoformat(str(stamp))
            except (TypeError, ValueError):
                continue
            if when.tzinfo is None:
                when = when.replace(tzinfo=timezone.utc)
            if when > cutoff:
                rows.append(row)
        self.tables[table] = rows
        if sum(1 for r in rows if r.get("limiter_key") == key) >= maximum:
            return False
        self.tables[table].append({
            "limiter_key": key,
            ts_field: datetime.now(timezone.utc).isoformat(),
        })
        return True


# ---------------------------------------------------------------------------
# Unit tests - Supabase database layer (via fake PostgREST transport)
# ---------------------------------------------------------------------------

class SupabaseUnitTests(unittest.TestCase):
    def setUp(self):
        self.fake = FakePostgrest(expected_key="test-secret")
        self.db = SupabaseDatabase(
            "https://example.supabase.co", "test-secret", opener=self.fake)

    # -- backend selection -------------------------------------------------
    def test_factory_selects_supabase(self):
        db = create_database(environ={
            "SUPABASE_URL": "https://example.supabase.co",
            "SUPABASE_SECRET_KEY": "test-secret",
        })
        self.assertIsInstance(db, SupabaseDatabase)
        self.assertEqual(db.backend, "supabase")

    def test_factory_selects_sqlite_without_env(self):
        fd, path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        try:
            db = create_database(path, environ={})
            try:
                self.assertEqual(db.backend, "sqlite")
            finally:
                db.close()
        finally:
            os.remove(path)

    def test_factory_partial_config_raises(self):
        with self.assertRaises(DatabaseUnavailableError):
            create_database(environ={"SUPABASE_URL": "https://example.supabase.co"})
        with self.assertRaises(DatabaseUnavailableError):
            create_database(environ={"SUPABASE_SECRET_KEY": "test-secret"})

    def test_factory_partial_config_does_not_create_sqlite(self):
        fd, path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        os.remove(path)  # ensure it does not exist
        with self.assertRaises(DatabaseUnavailableError):
            create_database(path, environ={"SUPABASE_URL": "https://x.supabase.co"})
        self.assertFalse(os.path.exists(path))

    def test_factory_require_supabase_refuses_sqlite(self):
        fd, path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        os.remove(path)  # ensure it does not exist
        try:
            # No Supabase credentials at all -> refuse to start.
            with self.assertRaises(DatabaseUnavailableError):
                create_database(path, environ={"REQUIRE_SUPABASE": "true"})
            # Partially configured -> still refuse (never half-fallback).
            with self.assertRaises(DatabaseUnavailableError):
                create_database(path, environ={
                    "REQUIRE_SUPABASE": "true",
                    "SUPABASE_URL": "https://example.supabase.co",
                })
            self.assertFalse(os.path.exists(path))
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_factory_require_supabase_with_credentials_selects_supabase(self):
        db = create_database(environ={
            "REQUIRE_SUPABASE": "true",
            "SUPABASE_URL": "https://example.supabase.co",
            "SUPABASE_SECRET_KEY": "test-secret",
        })
        self.assertIsInstance(db, SupabaseDatabase)
        self.assertEqual(db.backend, "supabase")

    def test_factory_require_supabase_false_keeps_local_sqlite(self):
        fd, path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        try:
            db = create_database(path, environ={"REQUIRE_SUPABASE": "false"})
            try:
                self.assertEqual(db.backend, "sqlite")
            finally:
                db.close()
        finally:
            os.remove(path)

    # -- CRUD ---------------------------------------------------------------
    def test_membership_and_duplicate(self):
        mid = self.db.add_membership("A", "dup@example.com", "UWO Student", "Beginner")
        self.assertGreater(mid, 0)
        with self.assertRaises(ValueError):
            self.db.add_membership("B", "DUP@example.com", "Staff", "Advanced")

    def test_message_totals_and_submissions(self):
        self.db.add_membership("A", "a@example.com", "UWO Student", "Beginner")
        self.db.add_message("C", "c@example.com", "Other", "Hi")
        totals = self.db.submission_totals()
        self.assertEqual(totals, {"memberships": 1, "messages": 1, "total": 2})
        subs = self.db.get_submissions()
        self.assertEqual(len(subs), 2)
        self.assertEqual(subs[0]["type"], "Contact Message")  # newest first

    def test_event_crud(self):
        eid = self.db.add_event("Practice", "2027-01-15", "5:00 PM", "7:00 PM",
                                "Albee Hall", "Open")
        self.assertGreater(eid, 0)
        self.assertEqual(self.db.get_event(eid)["event_date"], "2027-01-15")
        self.assertTrue(self.db.update_event(
            eid, "Practice", "2027-01-22", "5:00 PM", "7:00 PM", "Albee Hall", "Open"))
        self.assertEqual(self.db.list_events()[0]["event_date"], "2027-01-22")
        self.assertFalse(self.db.update_event(
            9999, "X", "2027-01-22", "5:00 PM", "", "", ""))
        self.assertTrue(self.db.delete_event(eid))
        self.assertFalse(self.db.delete_event(eid))
        self.assertEqual(self.db.list_events(), [])

    def test_board_and_club_info(self):
        self.db.replace_board_members([
            {"name": "One", "role": "President", "email": "one@x.com",
             "bio": "Bio", "photo": "one.jpeg"},
        ])
        self.assertEqual(len(self.db.list_board_members()), 1)
        self.db.replace_board_members([])
        self.assertEqual(self.db.list_board_members(), [])
        self.db.set_club_info({"club_name": "Badminton Club"})
        self.db.set_club_info({"club_name": "Badminton Club UW-Oshkosh"})
        self.assertEqual(self.db.get_club_info()["club_name"],
                         "Badminton Club UW-Oshkosh")

    # -- authentication & sessions ------------------------------------------
    def test_admin_auth_and_password_update(self):
        self.db.create_admin("owner", "topsecret-123")
        self.assertIsNotNone(self.db.authenticate("owner", "topsecret-123"))
        self.assertIsNone(self.db.authenticate("owner", "wrong"))
        self.assertTrue(self.db.update_admin_password("owner", "new-password"))
        self.assertIsNone(self.db.authenticate("owner", "topsecret-123"))
        self.assertIsNotNone(self.db.authenticate("owner", "new-password"))
        with self.assertRaises(ValueError):
            self.db.create_admin("owner", "again-password-123")

    def test_sessions_stored_hashed_and_validate(self):
        admin_id = self.db.create_admin("owner", "topsecret-123")
        token = self.db.create_session(admin_id)
        stored = self.fake.tables["sessions"][0]
        self.assertNotEqual(stored["token_hash"], token)
        self.assertNotIn(token, str(stored))
        self.assertEqual(self.db.validate_session(token), admin_id)
        self.db.delete_session(token)
        self.assertIsNone(self.db.validate_session(token))

    def test_expired_session_rejected(self):
        admin_id = self.db.create_admin("owner", "topsecret-123")
        token = self.db.create_session(admin_id)
        self.fake.tables["sessions"][0]["expires_at"] = "2000-01-01T00:00:00+00:00"
        self.assertIsNone(self.db.validate_session(token))

    # -- failure handling / secret hygiene ----------------------------------
    def test_network_failure_raises_unavailable(self):
        self.assertTrue(self.db.ping())
        self.fake.fail = True
        with self.assertRaises(DatabaseUnavailableError) as ctx:
            self.db.ping()
        self.assertNotIn("test-secret", str(ctx.exception))
        with self.assertRaises(DatabaseUnavailableError):
            self.db.add_membership("A", "a@example.com", "UWO Student", "Beginner")

    def test_secret_not_in_repr(self):
        self.assertNotIn("test-secret", repr(self.db))

    def test_wrong_key_rejected(self):
        bad = SupabaseDatabase("https://example.supabase.co", "wrong-secret",
                               opener=self.fake)
        with self.assertRaises(SupabaseError) as ctx:
            bad.ping()
        self.assertEqual(ctx.exception.status, 401)
        self.assertNotIn("wrong-secret", str(ctx.exception))


# ---------------------------------------------------------------------------
# Integration tests - HTTP API backed by (fake) Supabase
# ---------------------------------------------------------------------------

class SupabaseApiTests(unittest.TestCase):
    """End-to-end API tests with SupabaseDatabase + fake PostgREST."""

    @classmethod
    def setUpClass(cls):
        cls.fake = FakePostgrest(expected_key="test-secret")
        cls.db = SupabaseDatabase("https://example.supabase.co", "test-secret",
                                  opener=cls.fake)
        cls.db.create_admin("owner", "test-password-123")
        cls.server = create_server(cls.db, "127.0.0.1", 0, demo_mode=True)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        self.server.rate_limiter.clear()
        self.server.login_guard.clear()
        if hasattr(self, "db"):
            self.db.clear_rate_limits()
            self.db.clear_login_failures()
        self.fake.fail = False

    def _request(self, method, path, payload=None, token=None):
        url = f"http://127.0.0.1:{self.port}{path}"
        data = json.dumps(payload).encode() if payload is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("Content-Type", "application/json")
        if token:
            req.add_header("Authorization", f"Bearer {token}")
        try:
            with urllib.request.urlopen(req) as resp:
                return resp.status, self._parse_body(resp.read())
        except urllib.error.HTTPError as exc:
            with exc:
                return exc.code, self._parse_body(exc.read())

    @staticmethod
    def _parse_body(body):
        if not body:
            return {}
        try:
            return json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return {}

    def test_status_reports_supabase_without_secret(self):
        status, body = self._request("GET", "/api/status")
        self.assertEqual(status, 200)
        self.assertTrue(body["demo_mode"])
        self.assertEqual(body["database"], "supabase")
        self.assertNotIn("test-secret", json.dumps(body))

    def test_demo_gate_on_supabase(self):
        status, _ = self._request("POST", "/api/membership", {
            "mName": "Real", "mEmail": "real-sofa@example.com",
            "mRole": "UWO Student", "mLevel": "Beginner",
        })
        self.assertEqual(status, 403)

    def test_membership_persists_across_clients(self):
        status, _ = self._request("POST", "/api/membership", {
            "mName": "Persist", "mEmail": "supabase-persist@example.com",
            "mRole": "UWO Student", "mLevel": "Beginner", "test_submission": "yes",
        })
        self.assertEqual(status, 201)
        # A brand-new client (simulating a server restart) still sees the row.
        restarted = SupabaseDatabase("https://example.supabase.co", "test-secret",
                                     opener=self.fake)
        self.assertTrue(restarted.email_registered("supabase-persist@example.com"))

    def test_duplicate_409_on_supabase(self):
        payload = {"mName": "Dup", "mEmail": "sofa-dup@example.com",
                   "mRole": "Staff", "mLevel": "Advanced", "test_submission": "yes"}
        self._request("POST", "/api/membership", payload)
        status, _ = self._request("POST", "/api/membership", payload)
        self.assertEqual(status, 409)

    def test_login_and_submissions_on_supabase(self):
        status, body = self._request("POST", "/api/admin/login", {
            "username": "owner", "password": "test-password-123",
        })
        self.assertEqual(status, 200)
        status, body = self._request("GET", "/api/admin/submissions",
                                     token=body["token"])
        self.assertEqual(status, 200)
        self.assertIn("totals", body)

    def test_event_create_visible_publicly_on_supabase(self):
        _, login = self._request("POST", "/api/admin/login", {
            "username": "owner", "password": "test-password-123",
        })
        status, _ = self._request("POST", "/api/admin/events", {
            "name": "Supabase Event", "event_date": "2027-03-01",
            "start_time": "5:00 PM", "end_time": "7:00 PM",
            "location": "Albee Hall", "description": "Test",
        }, token=login["token"])
        self.assertEqual(status, 201)
        _, body = self._request("GET", "/api/events")
        self.assertIn("Supabase Event", [e["name"] for e in body["events"]])

    def test_database_unavailable_returns_503(self):
        self.fake.fail = True
        try:
            status, body = self._request("GET", "/api/events")
            self.assertEqual(status, 503)
            self.assertIn("unavailable", body["error"].lower())
            self.assertNotIn("test-secret", json.dumps(body))
        finally:
            self.fake.fail = False


# ---------------------------------------------------------------------------
# Unit tests - password policy, session revocation, persistent counters
# ---------------------------------------------------------------------------

class PasswordPolicyTests(unittest.TestCase):
    def test_minimum_length_enforced_by_validator(self):
        ok, _ = validate_admin_password("short")
        self.assertFalse(ok)
        ok, _ = validate_admin_password("long-enough-password")
        self.assertTrue(ok)

    def test_create_admin_rejects_short_password(self):
        fd, path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        db = Database(path)
        try:
            with self.assertRaises(ValueError):
                db.create_admin("owner", "short")
        finally:
            db.close()
            os.remove(path)

    def test_password_change_revokes_sessions_sqlite(self):
        fd, path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        db = Database(path)
        try:
            admin_id = db.create_admin("owner", "first-password-123")
            token = db.create_session(admin_id)
            self.assertEqual(db.validate_session(token), admin_id)
            self.assertTrue(db.update_admin_password("owner", "second-password-456"))
            self.assertIsNone(db.validate_session(token))  # revoked
            self.assertIsNotNone(db.authenticate("owner", "second-password-456"))
            with self.assertRaises(ValueError):
                db.update_admin_password("owner", "short")
        finally:
            db.close()
            os.remove(path)

    def test_initialize_admin_rejects_weak_env_password(self):
        fd, path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        db = Database(path)
        try:
            out = io.StringIO()
            with mock.patch.dict(os.environ, {"ADMIN_PASSWORD": "short"}):
                with contextlib.redirect_stdout(out):
                    initialize_admin(db, False)
            printed = out.getvalue()
            generated = [line.split("Password:", 1)[1].strip()
                         for line in printed.splitlines() if "Password:" in line][0]
            self.assertGreaterEqual(len(generated), 12)
            self.assertNotEqual(generated, "short")
            self.assertIsNotNone(db.authenticate("owner", generated))
        finally:
            db.close()
            os.remove(path)


class ClientIpTests(unittest.TestCase):
    def test_trusted_last_hop_used(self):
        # Render appends the real client IP last; earlier entries are spoofable.
        self.assertEqual(
            extract_client_ip("1.2.3.4, 203.0.113.9", "10.0.0.1"), "203.0.113.9")

    def test_single_entry(self):
        self.assertEqual(extract_client_ip("203.0.113.9", "10.0.0.1"), "203.0.113.9")

    def test_fallback_to_remote(self):
        self.assertEqual(extract_client_ip("", "10.0.0.1"), "10.0.0.1")
        self.assertEqual(extract_client_ip(None, "10.0.0.1"), "10.0.0.1")


class PersistentCounterTests(unittest.TestCase):
    """Database-backed limiter/lockout counters must survive a reopen."""

    def setUp(self):
        fd, self.db_path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        self.db = Database(self.db_path)

    def tearDown(self):
        self.db.close()
        if os.path.exists(self.db_path):
            os.remove(self.db_path)

    def test_rate_limit_persists_across_reopen(self):
        self.assertTrue(self.db.rate_limit_allow("k", 2, 60.0))
        self.assertTrue(self.db.rate_limit_allow("k", 2, 60.0))
        self.assertFalse(self.db.rate_limit_allow("k", 2, 60.0))
        self.db.close()
        reopened = Database(self.db_path)
        try:
            self.assertFalse(reopened.rate_limit_allow("k", 2, 60.0))
        finally:
            reopened.close()
        self.db = Database(self.db_path)  # for tearDown

    def test_login_lockout_persists_across_reopen(self):
        for _ in range(3):
            self.db.record_login_failure("k")
        self.db.close()
        reopened = Database(self.db_path)
        try:
            self.assertTrue(reopened.login_is_locked("k", 3, 60.0))
            reopened.reset_login_failures("k")
            self.assertFalse(reopened.login_is_locked("k", 3, 60.0))
        finally:
            reopened.close()
        self.db = Database(self.db_path)

    def test_atomic_record_login_attempt_sqlite(self):
        for _ in range(3):
            self.assertFalse(self.db.record_login_attempt("k", 3, 60.0))
        # Locked: blocked and nothing further recorded.
        self.assertTrue(self.db.record_login_attempt("k", 3, 60.0))
        self.assertTrue(self.db.login_is_locked("k", 3, 60.0))
        self.db.reset_login_failures("k")
        self.assertFalse(self.db.login_is_locked("k", 3, 60.0))

    def test_concurrent_rate_limit_burst_capped_at_limit(self):
        barrier = threading.Barrier(16)

        def hit():
            barrier.wait()
            return self.db.rate_limit_allow("burst", 5, 60.0)

        with ThreadPoolExecutor(max_workers=16) as pool:
            results = list(pool.map(lambda _: hit(), range(16)))
        self.assertEqual(sum(results), 5)  # exactly 5 allowed, 11 blocked

    def test_concurrent_login_attempts_capped_at_max(self):
        barrier = threading.Barrier(12)

        def attempt():
            barrier.wait()
            return self.db.record_login_attempt("owner:9.9.9.9", 5, 900.0)

        with ThreadPoolExecutor(max_workers=12) as pool:
            blocked = list(pool.map(lambda _: attempt(), range(12)))
        self.assertEqual(blocked.count(False), 5)   # exactly 5 recorded
        self.assertEqual(blocked.count(True), 7)    # rest locked out

    def test_delete_submission_and_activity_log(self):
        mid = self.db.add_membership("Del", "del-me@example.com", "Staff", "Beginner")
        self.assertTrue(self.db.delete_membership(mid))
        self.assertFalse(self.db.delete_membership(mid))
        msg_id = self.db.add_message("Del", "del2@example.com", "Other", "bye")
        self.assertTrue(self.db.delete_message(msg_id))
        self.assertFalse(self.db.delete_message(msg_id))
        self.db.log_admin_activity("owner", "submission.delete", f"memberships/{mid}")
        entries = self.db.list_admin_activity()
        self.assertEqual(entries[0]["action"], "submission.delete")
        self.assertEqual(entries[0]["target"], f"memberships/{mid}")


# ---------------------------------------------------------------------------
# Unit tests - Supabase hardening (deletion, revocation, persistent limits)
# ---------------------------------------------------------------------------

class SupabaseHardeningUnitTests(unittest.TestCase):
    def setUp(self):
        self.fake = FakePostgrest(expected_key="test-secret")
        self.db = SupabaseDatabase(
            "https://example.supabase.co", "test-secret", opener=self.fake)

    def test_delete_submissions(self):
        mid = self.db.add_membership("Del", "del@example.com", "Staff", "Beginner")
        self.assertTrue(self.db.delete_membership(mid))
        self.assertFalse(self.db.delete_membership(mid))
        msg_id = self.db.add_message("Del", "d2@example.com", "Other", "bye")
        self.assertTrue(self.db.delete_message(msg_id))
        self.assertFalse(self.db.delete_message(msg_id))

    def test_password_change_revokes_sessions(self):
        admin_id = self.db.create_admin("owner", "first-password-123")
        token = self.db.create_session(admin_id)
        self.assertEqual(self.db.validate_session(token), admin_id)
        self.assertTrue(self.db.update_admin_password("owner", "second-password-456"))
        self.assertIsNone(self.db.validate_session(token))
        self.assertEqual(self.fake.tables["sessions"], [])

    def test_persistent_rate_limit_and_lockout(self):
        self.assertTrue(self.db.rate_limit_allow("k", 2, 60.0))
        self.assertTrue(self.db.rate_limit_allow("k", 2, 60.0))
        self.assertFalse(self.db.rate_limit_allow("k", 2, 60.0))
        # A new client over the same backend still sees the counters.
        restarted = SupabaseDatabase("https://example.supabase.co", "test-secret",
                                     opener=self.fake)
        self.assertFalse(restarted.rate_limit_allow("k", 2, 60.0))
        for _ in range(3):
            restarted.record_login_failure("u:1.2.3.4")
        self.assertTrue(restarted.login_is_locked("u:1.2.3.4", 3, 60.0))
        restarted.reset_login_failures("u:1.2.3.4")
        self.assertFalse(restarted.login_is_locked("u:1.2.3.4", 3, 60.0))

    def test_atomic_rate_limit_rpc(self):
        self.assertTrue(self.db.rate_limit_allow("k", 2, 60.0))
        self.assertTrue(self.db.rate_limit_allow("k", 2, 60.0))
        self.assertFalse(self.db.rate_limit_allow("k", 2, 60.0))
        # Only the two allowed hits were recorded in the backing table.
        self.assertEqual(len(self.fake.tables["rate_limit_hits"]), 2)

    def test_atomic_record_login_attempt_rpc(self):
        for _ in range(3):
            self.assertFalse(self.db.record_login_attempt("u:ip", 3, 60.0))
        # Fourth attempt is locked out and records nothing further.
        self.assertTrue(self.db.record_login_attempt("u:ip", 3, 60.0))
        self.assertEqual(len(self.fake.tables["login_attempts"]), 3)

    def test_atomic_rpc_concurrent_burst_respects_limit(self):
        barrier = threading.Barrier(8)

        def hit():
            barrier.wait()
            return self.db.rate_limit_allow("burst", 5, 60.0)

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(lambda _: hit(), range(8)))
        self.assertEqual(sorted(results), [False, False, False,
                                           True, True, True, True, True])
        self.assertEqual(len(self.fake.tables["rate_limit_hits"]), 5)

    def test_missing_atomic_rpc_functions_fail_loudly(self):
        # Simulate a live project where the migration has not been run:
        # the client must refuse to serve (503 upstream) rather than fall
        # back to a non-atomic count-then-insert.
        self.fake.rpc_missing = True
        try:
            with self.assertRaises(DatabaseUnavailableError):
                self.db.rate_limit_allow("k", 2, 60.0)
            with self.assertRaises(DatabaseUnavailableError):
                self.db.record_login_attempt("k", 3, 60.0)
        finally:
            self.fake.rpc_missing = False

    def test_record_login_attempt_used_by_login_flow(self):
        # The handler prefers record_login_attempt when available; verify the
        # fake's RPC path is what gets exercised (not table read+insert).
        self.assertFalse(self.db.record_login_attempt("owner:9.9.9.9", 5, 900.0))
        self.assertEqual(len(self.fake.tables["login_attempts"]), 1)

    def test_activity_log(self):
        self.db.log_admin_activity("owner", "event.create", "events/1")
        entries = self.db.list_admin_activity()
        self.assertEqual(entries[0]["action"], "event.create")
        self.assertEqual(entries[0]["target"], "events/1")


# ---------------------------------------------------------------------------
# Integration tests - hardening (headers, cookies/CSRF, delete/export/audit)
# ---------------------------------------------------------------------------

class HardeningApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fd, cls.db_path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        cls.db = Database(cls.db_path)
        cls.db.create_admin("owner", "test-password-123")
        cls.server = create_server(cls.db, "127.0.0.1", 0, demo_mode=False)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.db.close()
        if os.path.exists(cls.db_path):
            os.remove(cls.db_path)

    def setUp(self):
        self.server.rate_limiter.clear()
        self.server.login_guard.clear()
        self.db.clear_rate_limits()
        self.db.clear_login_failures()

    def _request(self, method, path, payload=None, token=None):
        url = f"http://127.0.0.1:{self.port}{path}"
        data = json.dumps(payload).encode() if payload is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("Content-Type", "application/json")
        if token:
            req.add_header("Authorization", f"Bearer {token}")
        try:
            with urllib.request.urlopen(req) as resp:
                return resp.status, self._parse_body(resp.read())
        except urllib.error.HTTPError as exc:
            with exc:
                return exc.code, self._parse_body(exc.read())

    def _raw(self, method, path, payload=None, headers=None):
        url = f"http://127.0.0.1:{self.port}{path}"
        data = json.dumps(payload).encode() if payload is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        if payload is not None:
            req.add_header("Content-Type", "application/json")
        for key, value in (headers or {}).items():
            req.add_header(key, value)
        try:
            with urllib.request.urlopen(req) as resp:
                hdrs = {k.lower(): v for k, v in resp.headers.items()}
                return resp.status, hdrs, resp.read()
        except urllib.error.HTTPError as exc:
            with exc:
                hdrs = {k.lower(): v for k, v in exc.headers.items()}
                return exc.code, hdrs, exc.read()

    @staticmethod
    def _parse_body(body):
        if not body:
            return {}
        try:
            return json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return {}

    def _login(self):
        status, body = self._request("POST", "/api/admin/login", {
            "username": "owner", "password": "test-password-123",
        })
        self.assertEqual(status, 200, body)
        return body["token"]

    def _login_cookie(self):
        status, headers, _body = self._raw("POST", "/api/admin/login", {
            "username": "owner", "password": "test-password-123",
        })
        self.assertEqual(status, 200)
        set_cookie = headers.get("set-cookie", "")
        self.assertIn("admin_session=", set_cookie)
        return set_cookie.split(";", 1)[0], set_cookie

    def test_security_headers_present(self):
        status, headers, _ = self._raw("GET", "/api/health")
        self.assertEqual(status, 200)
        self.assertIn("default-src 'self'", headers.get("content-security-policy", ""))
        self.assertEqual(headers.get("x-content-type-options"), "nosniff")
        self.assertEqual(headers.get("x-frame-options"), "DENY")
        status, headers, _ = self._raw("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn("content-security-policy", headers)

    def test_head_home_matches_get_without_body(self):
        get_status, get_headers, get_body = self._raw("GET", "/")
        head_status, head_headers, head_body = self._raw("HEAD", "/")
        self.assertEqual(get_status, 200)
        self.assertEqual(head_status, 200)
        self.assertEqual(head_body, b"")
        # Metadata identical to GET so caches/monitors can rely on it.
        self.assertEqual(head_headers.get("content-type"),
                         get_headers.get("content-type"))
        self.assertEqual(head_headers.get("content-length"),
                         get_headers.get("content-length"))
        self.assertEqual(int(head_headers.get("content-length")), len(get_body))
        self.assertIn("content-security-policy", head_headers)

    def test_head_api_status_has_no_body(self):
        status, headers, body = self._raw("HEAD", "/api/status")
        self.assertEqual(status, 200)
        self.assertEqual(body, b"")
        self.assertGreater(int(headers.get("content-length", "0")), 0)

    def test_head_does_not_bypass_admin_auth(self):
        # Unauthenticated HEAD on a protected endpoint: 401, empty body.
        status, _headers, body = self._raw("HEAD", "/api/admin/submissions")
        self.assertEqual(status, 401)
        self.assertEqual(body, b"")
        # Authenticated HEAD: 200 with headers but still no body.
        token = self._login()
        status, _headers, body = self._raw(
            "HEAD", "/api/admin/submissions",
            headers={"Authorization": f"Bearer {token}"})
        self.assertEqual(status, 200)
        self.assertEqual(body, b"")

    def test_head_legacy_redirect_and_404_have_no_body(self):
        # http.client (not urllib) so the 301 is observed directly.
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.request("HEAD", "/events.html")
            resp = conn.getresponse()
            body = resp.read()
            self.assertEqual(resp.status, 301)
            self.assertEqual(body, b"")
            self.assertTrue(resp.getheader("Location", "").endswith("/events"))
            conn.request("HEAD", "/definitely-missing")
            resp = conn.getresponse()
            body = resp.read()
            self.assertEqual(resp.status, 404)
            self.assertEqual(body, b"")
        finally:
            conn.close()

    def test_cookie_login_and_authenticated_get(self):
        cookie, set_cookie = self._login_cookie()
        self.assertIn("httponly", set_cookie.lower())
        self.assertIn("samesite=lax", set_cookie.lower())
        # Cookie-only request (no Authorization header) must succeed.
        status, _hdrs, raw = self._raw("GET", "/api/admin/submissions",
                                       headers={"Cookie": cookie})
        self.assertEqual(status, 200)
        self.assertIn("submissions", json.loads(raw.decode()))

    def test_cookie_mutation_requires_csrf_header(self):
        cookie, _ = self._login_cookie()
        payload = {"name": "CSRF Test", "event_date": "2027-04-01",
                   "start_time": "5:00 PM"}
        status, _h, _b = self._raw("POST", "/api/admin/events", payload,
                                   headers={"Cookie": cookie})
        self.assertEqual(status, 403)
        status, _h, _b = self._raw(
            "POST", "/api/admin/events", payload,
            headers={"Cookie": cookie, "X-Requested-With": "XMLHttpRequest"})
        self.assertEqual(status, 201)

    def test_bearer_mutation_without_csrf_header_still_works(self):
        token = self._login()
        status, _ = self._request("POST", "/api/admin/events", {
            "name": "Bearer Event", "event_date": "2027-04-02",
            "start_time": "5:00 PM",
        }, token=token)
        self.assertEqual(status, 201)

    def test_delete_submission_flow(self):
        status, _ = self._request("POST", "/api/membership", {
            "mName": "Delete Me", "mEmail": "delete-me@example.com",
            "mRole": "Staff", "mLevel": "Beginner",
        })
        self.assertEqual(status, 201)
        token = self._login()
        status, body = self._request("GET", "/api/admin/submissions", token=token)
        entry = [s for s in body["submissions"]
                 if s["email"] == "delete-me@example.com"][0]
        # Unauthenticated deletion is rejected before anything happens.
        status, _ = self._request(
            "DELETE", f"/api/admin/submissions/memberships/{entry['id']}")
        self.assertEqual(status, 401)
        status, _ = self._request(
            "DELETE", f"/api/admin/submissions/memberships/{entry['id']}", token=token)
        self.assertEqual(status, 200)
        status, body = self._request("GET", "/api/admin/submissions", token=token)
        self.assertNotIn("delete-me@example.com",
                         [s["email"] for s in body["submissions"]])
        status, _ = self._request(
            "DELETE", f"/api/admin/submissions/memberships/{entry['id']}", token=token)
        self.assertEqual(status, 404)

    def test_csv_export(self):
        self._request("POST", "/api/membership", {
            "mName": "Export Me", "mEmail": "export-me@example.com",
            "mRole": "UWO Student", "mLevel": "Advanced",
        })
        token = self._login()
        status, headers, raw = self._raw(
            "GET", "/api/admin/export/submissions.csv",
            headers={"Authorization": f"Bearer {token}"})
        self.assertEqual(status, 200)
        self.assertIn("text/csv", headers.get("content-type", ""))
        text = raw.decode("utf-8")
        self.assertIn("type,id,name,email,created_at", text)
        self.assertIn("export-me@example.com", text)
        status, _h, _b = self._raw("GET", "/api/admin/export/submissions.csv")
        self.assertEqual(status, 401)

    def test_activity_log_records_actions(self):
        token = self._login()
        self._request("POST", "/api/admin/events", {
            "name": "Logged Event", "event_date": "2027-04-03",
            "start_time": "5:00 PM",
        }, token=token)
        status, body = self._request("GET", "/api/admin/activity", token=token)
        self.assertEqual(status, 200)
        actions = [a["action"] for a in body["activity"]]
        self.assertIn("login", actions)
        self.assertIn("event.create", actions)
        status, _ = self._request("GET", "/api/admin/activity")
        self.assertEqual(status, 401)


# ---------------------------------------------------------------------------
# Integration tests - clean URLs, legacy redirects, production mode
# ---------------------------------------------------------------------------

class CleanUrlTests(unittest.TestCase):
    """Clean URLs (/events, /privacy, /admin) and legacy .html redirects."""

    @classmethod
    def setUpClass(cls):
        fd, cls.db_path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        cls.db = Database(cls.db_path)
        cls.server = create_server(cls.db, "127.0.0.1", 0, demo_mode=False)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.db.close()
        if os.path.exists(cls.db_path):
            os.remove(cls.db_path)

    def _raw_get(self, path):
        """GET without following redirects. Returns (status, headers, body)."""
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.request("GET", path)
            resp = conn.getresponse()
            body = resp.read()
            headers = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, headers, body
        finally:
            conn.close()

    def test_root_serves_homepage(self):
        status, _h, body = self._raw_get("/")
        self.assertEqual(status, 200)
        self.assertIn(b"Badminton Club", body)

    def test_clean_events_route(self):
        status, _h, body = self._raw_get("/events")
        self.assertEqual(status, 200)
        self.assertIn(b"Badminton Schedule", body)

    def test_clean_privacy_route(self):
        status, _h, body = self._raw_get("/privacy")
        self.assertEqual(status, 200)
        self.assertIn(b"Privacy Policy", body)

    def test_clean_admin_route(self):
        status, _h, body = self._raw_get("/admin")
        self.assertEqual(status, 200)
        self.assertIn(b"Owner Access", body)

    def test_legacy_html_redirects(self):
        expected = {
            "/index.html": "/",
            "/events.html": "/events",
            "/privacy.html": "/privacy",
            "/submissions.html": "/admin",
        }
        for old, new in expected.items():
            with self.subTest(old=old):
                status, headers, _b = self._raw_get(old)
                self.assertEqual(status, 301)
                self.assertEqual(headers.get("location"), new)

    def test_trailing_slash_redirects_to_clean_url(self):
        status, headers, _b = self._raw_get("/events/")
        self.assertEqual(status, 301)
        self.assertEqual(headers.get("location"), "/events")

    def test_no_html_hrefs_in_pages(self):
        base = Path(__file__).resolve().parent
        for name in ("index.html", "events.html", "privacy.html", "submissions.html"):
            text = (base / name).read_text(encoding="utf-8")
            for href in re.findall(r'href="([^"]+)"', text):
                target = href.split("#", 1)[0].split("?", 1)[0]
                self.assertFalse(
                    target.endswith(".html"),
                    f"{name} still links to {href!r}",
                )


class ProdModeTests(unittest.TestCase):
    """With DEMO_MODE off, real submissions are accepted (validation kept)."""

    @classmethod
    def setUpClass(cls):
        fd, cls.db_path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        cls.db = Database(cls.db_path)
        cls.server = create_server(cls.db, "127.0.0.1", 0, demo_mode=False)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.db.close()
        if os.path.exists(cls.db_path):
            os.remove(cls.db_path)

    def setUp(self):
        self.db.clear_rate_limits()
        self.db.clear_login_failures()

    def _request(self, method, path, payload=None, token=None):
        url = f"http://127.0.0.1:{self.port}{path}"
        data = json.dumps(payload).encode() if payload is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("Content-Type", "application/json")
        if token:
            req.add_header("Authorization", f"Bearer {token}")
        try:
            with urllib.request.urlopen(req) as resp:
                return resp.status, self._parse_body(resp.read())
        except urllib.error.HTTPError as exc:
            with exc:
                return exc.code, self._parse_body(exc.read())

    @staticmethod
    def _parse_body(body):
        if not body:
            return {}
        try:
            return json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return {}

    def test_status_reports_production_mode(self):
        status, body = self._request("GET", "/api/status")
        self.assertEqual(status, 200)
        self.assertFalse(body["demo_mode"])

    def test_membership_accepted_without_test_flag(self):
        status, body = self._request("POST", "/api/membership", {
            "mName": "Real Person", "mEmail": "prod-member@example.com",
            "mRole": "UWO Student", "mLevel": "Beginner",
        })
        self.assertEqual(status, 201, body)

    def test_contact_accepted_without_test_flag(self):
        status, body = self._request("POST", "/api/contact", {
            "cName": "Real Person", "cEmail": "prod-contact@example.com",
            "cSubject": "General Inquiry", "cMessage": "When do you play?",
        })
        self.assertEqual(status, 201, body)


# ---------------------------------------------------------------------------
# Tests - production launch content & optimized images
# ---------------------------------------------------------------------------

class LaunchReadinessTests(unittest.TestCase):
    BASE = Path(__file__).resolve().parent

    def _page(self, name):
        return (self.BASE / name).read_text(encoding="utf-8")

    def test_homepage_scheduling_wording(self):
        text = self._page("index.html")
        self.assertIn(
            "Check our Events calendar for upcoming badminton sessions, "
            "dates, and times.", text)
        self.assertIn('href="/events">View Events', text)
        lowered = text.lower()
        self.assertNotIn("instagram poll", lowered)
        self.assertNotIn("members vote", lowered)

    def test_events_page_scheduling_wording(self):
        text = self._page("events.html")
        self.assertIn(
            "Check the calendar below for upcoming badminton sessions and "
            "the latest schedule updates.", text)
        lowered = text.lower()
        self.assertNotIn("how we schedule", lowered)
        self.assertNotIn("poll", lowered)

    def test_no_outdated_poll_scheduling_anywhere(self):
        for name in ("index.html", "events.html", "privacy.html",
                     "submissions.html"):
            lowered = self._page(name).lower()
            self.assertNotIn("instagram poll", lowered, name)
            self.assertNotIn("members vote", lowered, name)

    def test_optimized_images_exist_and_are_smaller(self):
        pairs = [
            ("club-logo.png", "images/club-logo.png"),
            ("group-photo.JPG", "images/group-photo.jpg"),
            ("Morepicture.jpeg", "images/Morepicture.jpeg"),
            ("Morepicture (2).jpeg", "images/Morepicture (2).jpeg"),
            ("Morepicture (3).jpeg", "images/Morepicture (3).jpeg"),
            ("Morepicture4.jpeg", "images/Morepicture4.jpeg"),
            ("Morepicture5.jpg", "images/Morepicture5.jpg"),
            ("dana.jpeg", "images/dana.jpeg"),
            ("evan.jpeg", "images/evan.jpeg"),
            ("fan.jpeg", "images/fan.jpeg"),
            ("khang.jpeg", "images/khang.jpeg"),
            ("Taolixia.png", "images/Taolixia.png"),
            ("hope schaefer kemps.jpg", "images/hope-schaefer-kemps.jpg"),
        ]
        for original, optimized in pairs:
            with self.subTest(image=original):
                orig = self.BASE / original
                opt = self.BASE / optimized
                self.assertTrue(orig.is_file(), f"original preserved: {original}")
                self.assertTrue(opt.is_file(), f"optimized copy: {optimized}")
                self.assertLess(opt.stat().st_size, orig.stat().st_size)

    def test_pages_reference_optimized_images(self):
        index = self._page("index.html")
        self.assertIn("images/group-photo.jpg", index)
        self.assertIn("images/club-logo.png", index)
        self.assertIn("images/Morepicture (2).jpeg", index)
        self.assertIn("images/dana.jpeg", index)

    def test_advisor_profile_present_and_separate_from_board(self):
        index = self._page("index.html")
        self.assertIn("images/hope-schaefer-kemps.jpg", index)
        self.assertIn("Hope Schaefer Kemps", index)
        self.assertIn("TRIO SSS/SSS STEM Success Coach", index)
        # The advisor card is static markup outside the JS-injected board grid.
        board_open = index.index('id="boardGrid"')
        board_close = index.index("</div>", board_open)
        advisor = index.index('class="board-card advisor-card"', board_close)
        self.assertGreater(advisor, board_close)
        self.assertIn("advisor-wrap", index)


# ---------------------------------------------------------------------------
# Integration tests - WSGI application (the Gunicorn entry point)
# ---------------------------------------------------------------------------

class WsgiApiTests(unittest.TestCase):
    """Exercise the production WSGI callable directly (no socket server)."""

    @classmethod
    def setUpClass(cls):
        fd, cls.db_path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        cls.db = Database(cls.db_path)
        cls.db.create_admin("owner", "test-password-123")
        # staticmethod prevents function-descriptor binding via instance access.
        cls.app = staticmethod(create_app(db=cls.db, demo_mode=False))

    @classmethod
    def tearDownClass(cls):
        cls.db.close()
        if os.path.exists(cls.db_path):
            os.remove(cls.db_path)

    def setUp(self):
        self.db.clear_rate_limits()
        self.db.clear_login_failures()

    def _call(self, method, path, payload=None, headers=None, remote="127.0.0.1"):
        body = json.dumps(payload).encode() if payload is not None else b""
        environ = {}
        setup_testing_defaults(environ)
        environ["REQUEST_METHOD"] = method
        environ["PATH_INFO"] = path
        environ["QUERY_STRING"] = ""
        environ["CONTENT_LENGTH"] = str(len(body))
        environ["wsgi.input"] = io.BytesIO(body)
        environ["REMOTE_ADDR"] = remote
        if payload is not None:
            environ["CONTENT_TYPE"] = "application/json"
        for key, value in (headers or {}).items():
            environ["HTTP_" + key.upper().replace("-", "_")] = value
        captured = {}

        def start_response(status, response_headers, exc_info=None):
            captured["status"] = status
            captured["headers"] = {k.lower(): v for k, v in response_headers}

        chunks = self.app(environ, start_response)
        raw = b"".join(chunks)
        status_code = int(captured["status"].split(" ", 1)[0])
        return status_code, captured["headers"], raw

    @staticmethod
    def _json(raw):
        try:
            return json.loads(raw.decode("utf-8"))
        except Exception:
            return {}

    def test_health_and_status(self):
        status, _h, raw = self._call("GET", "/api/health")
        self.assertEqual(status, 200)
        self.assertEqual(self._json(raw)["status"], "ok")
        status, _h, raw = self._call("GET", "/api/status")
        self.assertEqual(status, 200)
        body = self._json(raw)
        self.assertEqual(body["database"], "sqlite")
        self.assertFalse(body["demo_mode"])

    def test_create_app_initializes_admin_from_env(self):
        fd, path = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        try:
            env = {"DATABASE_PATH": path,
                   "ADMIN_PASSWORD": "factory-created-pass",
                   "SUPABASE_URL": "", "SUPABASE_SECRET_KEY": ""}
            with mock.patch.dict(os.environ, env):
                app = create_app()  # internally creates DB + initial admin
            check = Database(path)
            try:
                self.assertIsNotNone(
                    check.authenticate("owner", "factory-created-pass"))
            finally:
                check.close()
                app.db.close()
        finally:
            if os.path.exists(path):
                os.remove(path)

    def test_static_clean_url_and_redirect(self):
        status, _h, raw = self._call("GET", "/events")
        self.assertEqual(status, 200)
        self.assertIn(b"Badminton Schedule", raw)
        status, headers, _b = self._call("GET", "/events.html")
        self.assertEqual(status, 301)
        self.assertEqual(headers.get("location"), "/events")
        status, headers, _b = self._call("GET", "/images/club-logo.png")
        self.assertEqual(status, 200)
        self.assertIn("image/png", headers.get("content-type", ""))

    def test_membership_flow(self):
        payload = {"mName": "WSGI User", "mEmail": "wsgi@example.com",
                   "mRole": "UWO Student", "mLevel": "Beginner"}
        status, _h, _b = self._call("POST", "/api/membership", payload)
        self.assertEqual(status, 201)
        status, _h, _b = self._call("POST", "/api/membership", payload)
        self.assertEqual(status, 409)

    def test_cookie_auth_and_csrf(self):
        status, headers, raw = self._call("POST", "/api/admin/login", {
            "username": "owner", "password": "test-password-123",
        })
        self.assertEqual(status, 200)
        set_cookie = headers.get("set-cookie", "")
        self.assertIn("admin_session=", set_cookie)
        self.assertIn("httponly", set_cookie.lower())
        cookie = set_cookie.split(";", 1)[0]
        status, _h, _b = self._call("GET", "/api/admin/submissions",
                                    headers={"Cookie": cookie})
        self.assertEqual(status, 200)
        event = {"name": "WSGI Event", "event_date": "2027-05-01",
                 "start_time": "5:00 PM"}
        status, _h, _b = self._call("POST", "/api/admin/events", event,
                                    headers={"Cookie": cookie})
        self.assertEqual(status, 403)  # missing CSRF header
        status, _h, _b = self._call(
            "POST", "/api/admin/events", event,
            headers={"Cookie": cookie, "X-Requested-With": "XMLHttpRequest"})
        self.assertEqual(status, 201)

    def test_oversized_body_rejected_413(self):
        status, _h, raw = self._call("POST", "/api/contact", {
            "cName": "Big", "cEmail": "big-wsgi@example.com",
            "cSubject": "Other", "cMessage": "x" * 70000,
        })
        self.assertEqual(status, 413)

    def test_secure_cookie_uses_trusted_last_proto_hop(self):
        payload = {"username": "owner", "password": "test-password-123"}
        # Trusted (last) hop says https -> Secure cookie set.
        _s, headers, _b = self._call(
            "POST", "/api/admin/login", payload,
            headers={"X-Forwarded-Proto": "http, https"})
        self.assertIn("secure", headers.get("set-cookie", "").lower())
        # Client-spoofed first entry must not force Secure off/on: last hop wins.
        _s, headers, _b = self._call(
            "POST", "/api/admin/login", payload,
            headers={"X-Forwarded-Proto": "https, http"})
        self.assertNotIn("secure", headers.get("set-cookie", "").lower())

    def test_bearer_auth_still_works(self):
        status, _h, raw = self._call("POST", "/api/admin/login", {
            "username": "owner", "password": "test-password-123",
        })
        token = self._json(raw)["token"]
        status, _h, _b = self._call(
            "GET", "/api/admin/submissions",
            headers={"Authorization": f"Bearer {token}"})
        self.assertEqual(status, 200)

    def test_concurrent_reads(self):
        def fetch(i):
            path = "/api/events" if i % 2 == 0 else "/api/health"
            status, _h, _b = self._call("GET", path)
            return status
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(fetch, range(24)))
        self.assertTrue(all(s == 200 for s in results))

    def test_concurrent_memberships_distinct_ips(self):
        def register(i):
            payload = {"mName": f"User {i}", "mEmail": f"conc{i}@example.com",
                       "mRole": "UWO Student", "mLevel": "Beginner"}
            status, _h, _b = self._call("POST", "/api/membership", payload,
                                        remote=f"203.0.113.{i + 1}")
            return status
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(register, range(8)))
        self.assertTrue(all(s == 201 for s in results))


class WsgiSupabaseTests(unittest.TestCase):
    """WSGI app over (fake) Supabase: demo gate, persistence, 503 handling."""

    def setUp(self):
        self.fake = FakePostgrest(expected_key="test-secret")
        self.db = SupabaseDatabase("https://example.supabase.co", "test-secret",
                                   opener=self.fake)
        self.db.create_admin("owner", "test-password-123")
        self.app = create_app(db=self.db, demo_mode=True)

    def _call(self, method, path, payload=None, headers=None):
        body = json.dumps(payload).encode() if payload is not None else b""
        environ = {}
        setup_testing_defaults(environ)
        environ["REQUEST_METHOD"] = method
        environ["PATH_INFO"] = path
        environ["QUERY_STRING"] = ""
        environ["CONTENT_LENGTH"] = str(len(body))
        environ["wsgi.input"] = io.BytesIO(body)
        environ["REMOTE_ADDR"] = "127.0.0.1"
        if payload is not None:
            environ["CONTENT_TYPE"] = "application/json"
        for key, value in (headers or {}).items():
            environ["HTTP_" + key.upper().replace("-", "_")] = value
        captured = {}

        def start_response(status, response_headers, exc_info=None):
            captured["status"] = status
            captured["headers"] = {k.lower(): v for k, v in response_headers}

        raw = b"".join(self.app(environ, start_response))
        return int(captured["status"].split(" ", 1)[0]), captured["headers"], raw

    def test_demo_gate_and_status_on_supabase(self):
        status, _h, raw = self._call("GET", "/api/status")
        self.assertEqual(status, 200)
        body = json.loads(raw.decode())
        self.assertEqual(body["database"], "supabase")
        self.assertTrue(body["demo_mode"])
        status, _h, _b = self._call("POST", "/api/membership", {
            "mName": "Real", "mEmail": "real-wsgi@example.com",
            "mRole": "UWO Student", "mLevel": "Beginner",
        })
        self.assertEqual(status, 403)
        status, _h, _b = self._call("POST", "/api/membership", {
            "mName": "Test", "mEmail": "test-wsgi@example.com",
            "mRole": "UWO Student", "mLevel": "Beginner", "test_submission": "yes",
        })
        self.assertEqual(status, 201)

    def test_database_unavailable_returns_503_json(self):
        self.fake.fail = True
        try:
            status, _h, raw = self._call("GET", "/api/events")
            self.assertEqual(status, 503)
            self.assertIn(b"unavailable", raw.lower())
            self.assertNotIn(b"test-secret", raw)
        finally:
            self.fake.fail = False

    def test_head_via_wsgi_returns_headers_without_body(self):
        _gs, _gh, get_body = self._call("GET", "/api/status")
        status, headers, raw = self._call("HEAD", "/api/status")
        self.assertEqual(status, 200)
        self.assertEqual(raw, b"")
        self.assertEqual(headers.get("content-length"), str(len(get_body)))

    def test_head_home_via_wsgi_no_body(self):
        status, headers, raw = self._call("HEAD", "/")
        self.assertEqual(status, 200)
        self.assertEqual(raw, b"")
        self.assertGreater(int(headers.get("content-length", "0")), 0)
        self.assertIn("content-security-policy", headers)

    def test_head_admin_requires_auth_via_wsgi(self):
        status, _h, raw = self._call("HEAD", "/api/admin/submissions")
        self.assertEqual(status, 401)
        self.assertEqual(raw, b"")

    def test_login_lockout_is_atomic_via_rpc(self):
        # Five wrong passwords -> 401 each, recorded via the atomic RPC.
        for _ in range(5):
            status, _h, raw = self._call("POST", "/api/admin/login", {
                "username": "owner", "password": "wrong-password-123"})
            self.assertEqual(status, 401, raw)
        self.assertEqual(len(self.fake.tables["login_attempts"]), 5)
        # Sixth attempt is locked out (429) even with the CORRECT password,
        # and nothing further is recorded.
        status, _h, _raw = self._call("POST", "/api/admin/login", {
            "username": "owner", "password": "test-password-123"})
        self.assertEqual(status, 429)
        self.assertEqual(len(self.fake.tables["login_attempts"]), 5)

    def test_login_success_resets_atomic_counter(self):
        for _ in range(3):
            status, _h, _raw = self._call("POST", "/api/admin/login", {
                "username": "owner", "password": "wrong-password-123"})
            self.assertEqual(status, 401)
        status, _h, raw = self._call("POST", "/api/admin/login", {
            "username": "owner", "password": "test-password-123"})
        self.assertEqual(status, 200, raw)
        self.assertIn("token", json.loads(raw.decode()))
        # reset_login_failures cleared the recorded attempts.
        self.assertEqual(self.fake.tables["login_attempts"], [])

    def test_missing_rpc_migration_surfaces_as_503(self):
        # If the atomic-limit functions were never created in the live
        # project, limiter calls fail loudly as 503 (never silently
        # non-atomic).
        self.fake.rpc_missing = True
        try:
            status, _h, raw = self._call("POST", "/api/admin/login", {
                "username": "owner", "password": "wrong-password-123"})
            self.assertEqual(status, 503)
            self.assertNotIn(b"test-secret", raw)
        finally:
            self.fake.rpc_missing = False


class GunicornAvailabilityTests(unittest.TestCase):
    def test_gunicorn_wsgi_loader_importable(self):
        try:
            from gunicorn.app.wsgiapp import WSGIApplication
        except Exception as exc:  # e.g. Windows: no fcntl/POSIX
            self.skipTest(f"gunicorn unavailable on this platform: {exc}")
        self.assertTrue(callable(WSGIApplication))


if __name__ == "__main__":
    unittest.main(verbosity=2)
