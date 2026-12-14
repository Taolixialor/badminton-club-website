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

import json
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request

from app import BadmintonHandler, create_server
from database import (ALLOWED_ROLES, ALLOWED_SKILL_LEVELS, Database,
                      hash_password, seed_database, validate_choice,
                      validate_email, validate_event_date, validate_name,
                      verify_password)
from security import LoginGuard, RateLimiter, message_looks_like_spam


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
        self.db.create_admin("owner", "topsecret")
        self.assertIsNotNone(self.db.authenticate("owner", "topsecret"))
        self.assertIsNone(self.db.authenticate("owner", "wrong"))

    def test_session_flow(self):
        admin_id = self.db.create_admin("owner", "topsecret")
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


if __name__ == "__main__":
    unittest.main(verbosity=2)
