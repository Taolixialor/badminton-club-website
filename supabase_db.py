"""
supabase_db.py
==============

Supabase (PostgreSQL) database layer for the Badminton Club UW-Oshkosh
application, accessed through Supabase's PostgREST REST API using only the
Python standard library (``urllib.request``). No third-party packages are
required.

``SupabaseDatabase`` implements exactly the same interface as the SQLite
``Database`` class in ``database.py``, so the HTTP layer in ``app.py`` does
not care which backend is active:

    * local development / automated tests -> SQLite (``Database``)
    * Render deployment                   -> Supabase (this module)

Configuration (server-side environment variables only, never sent to the
browser):

    SUPABASE_URL           e.g. https://<project-ref>.supabase.co
    SUPABASE_SECRET_KEY    the secret/service-role key (preferred name)
    SUPABASE_SERVICE_ROLE_KEY  accepted as an alias for the secret key

Security model:

    * All tables have Row Level Security enabled with **no** permissive
      policies, so the public ``anon``/``authenticated`` roles can never read
      or write through the API directly.
    * This server authenticates with the secret key, which bypasses RLS.
      That key exists only in this process's environment variables -- it is
      never logged, returned in an API response, or sent to the frontend.
    * If Supabase is configured but unreachable/misconfigured, a
      ``DatabaseUnavailableError`` is raised so the app fails loudly
      (HTTP 503 / non-zero exit) instead of silently falling back to a
      temporary SQLite file that would lose data on Render's ephemeral
      filesystem.
"""

from __future__ import annotations

import hashlib
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

from database import (DB_FILENAME, SESSION_LIFETIME_HOURS, Database,
                      DatabaseUnavailableError, hash_password,
                      new_session_token, utcnow_iso, validate_admin_password,
                      verify_password)

# Rows fetched per PostgREST page (Range pagination).
PAGE_SIZE = 1000

# Default HTTP timeout (seconds) for Supabase requests.
DEFAULT_TIMEOUT = 10.0


class SupabaseError(RuntimeError):
    """A non-network error returned by the PostgREST API.

    Carries the HTTP ``status`` and the PostgREST ``code`` (e.g. ``23505``
    for a unique-violation) so callers can map specific cases. The
    ``message`` is sanitized and never contains the secret key.
    """

    def __init__(self, message: str, status: int | None = None, code: str | None = None):
        super().__init__(message)
        self.status = status
        self.code = code


class SupabaseDatabase:
    """Database with the same interface as ``database.Database``, via REST."""

    backend = "supabase"

    def __init__(self, supabase_url: str, secret_key: str, opener=None,
                 timeout: float = DEFAULT_TIMEOUT):
        supabase_url = (supabase_url or "").strip()
        secret_key = (secret_key or "").strip()
        if not supabase_url or not secret_key:
            raise DatabaseUnavailableError(
                "Supabase is misconfigured: both SUPABASE_URL and "
                "SUPABASE_SECRET_KEY must be set."
            )
        if not (supabase_url.startswith("http://") or supabase_url.startswith("https://")):
            raise DatabaseUnavailableError(
                "Supabase is misconfigured: SUPABASE_URL must start with "
                "http:// or https://."
            )
        self._base_url = supabase_url.rstrip("/")
        self._secret_key = secret_key
        self._opener = opener or urllib.request.urlopen
        self.timeout = timeout
        # Exposed for tests/diagnostics only -- never serialized to clients.
        self.path = None

    def __repr__(self) -> str:  # never include URL host path or credentials
        return "SupabaseDatabase(backend='supabase')"

    def close(self) -> None:
        """No persistent connection to close (REST is stateless)."""

    def ping(self) -> bool:
        """Return True if Supabase answers; raise if it is unavailable."""
        self._request("GET", "admins", params={"select": "id", "limit": "1"})
        return True

    # -- low-level REST helpers -------------------------------------------
    def _sanitize(self, text) -> str:
        text = str(text or "")
        if self._secret_key and self._secret_key in text:
            text = text.replace(self._secret_key, "***")
        return text[:300]

    def _table_url(self, table: str, params: dict | None = None) -> str:
        url = f"{self._base_url}/rest/v1/{table}"
        if params:
            url += "?" + urllib.parse.urlencode(params, doseq=True)
        return url

    def _request_full(self, method, table, params=None, payload=None,
                      prefer=None, extra_headers=None):
        """Perform a PostgREST request. Returns (parsed_json, headers)."""
        url = self._table_url(table, params)
        data = json.dumps(payload).encode("utf-8") if payload is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("apikey", self._secret_key)
        req.add_header("Authorization", f"Bearer {self._secret_key}")
        if data is not None:
            req.add_header("Content-Type", "application/json")
        if prefer:
            req.add_header("Prefer", prefer)
        for key, value in (extra_headers or {}).items():
            req.add_header(key, value)

        try:
            with self._opener(req, timeout=self.timeout) as resp:
                body = resp.read()
                headers = resp.headers
        except urllib.error.HTTPError as exc:
            self._raise_for_http_error(exc)
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise DatabaseUnavailableError(
                "Supabase database is unreachable: " + self._sanitize(getattr(exc, "reason", exc))
            ) from exc

        if not body:
            return [], headers
        try:
            return json.loads(body.decode("utf-8")), headers
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise SupabaseError("Supabase returned an unreadable response.") from exc

    def _raise_for_http_error(self, exc: urllib.error.HTTPError):
        code = None
        message = "Supabase request failed."
        try:
            with exc:
                raw = exc.read()
            parsed = json.loads(raw.decode("utf-8")) if raw else {}
            if isinstance(parsed, dict):
                code = parsed.get("code")
                message = parsed.get("message") or message
        except Exception:
            pass
        raise SupabaseError(self._sanitize(message), status=exc.code, code=code) from exc

    def _request(self, method, table, params=None, payload=None, prefer=None,
                 extra_headers=None):
        data, _headers = self._request_full(
            method, table, params=params, payload=payload,
            prefer=prefer, extra_headers=extra_headers,
        )
        return data

    def _fetch_all(self, table, select="*", order=None, filters=None):
        """Fetch every row of *table* using Range pagination."""
        params = {"select": select}
        if order:
            params["order"] = order
        if filters:
            params.update(filters)
        rows = []
        start = 0
        while True:
            batch = self._request(
                "GET", table, params=params,
                extra_headers={"Range": f"{start}-{start + PAGE_SIZE - 1}"},
            )
            if not isinstance(batch, list):
                batch = [batch] if batch else []
            rows.extend(batch)
            if len(batch) < PAGE_SIZE:
                break
            start += PAGE_SIZE
        return rows

    def _count(self, table, filters=None) -> int:
        """Return the exact row count of *table* (optionally filtered)."""
        params = {"select": "id", "limit": "0"}
        if filters:
            params.update(filters)
        _data, headers = self._request_full(
            "GET", table, params=params,
            prefer="count=exact",
        )
        content_range = None
        if headers is not None:
            try:
                content_range = headers.get("Content-Range") or headers.get("content-range")
            except Exception:
                content_range = None
        if content_range and "/" in content_range:
            tail = content_range.rsplit("/", 1)[1].strip()
            if tail.isdigit():
                return int(tail)
        # Fallback (e.g. a transport without count headers): count the rows.
        return len(self._fetch_all(table, select="id"))

    @staticmethod
    def _parse_dt(value):
        if value is None:
            return None
        text = str(value).strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            return None
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed

    @staticmethod
    def _token_hash(token: str) -> str:
        return hashlib.sha256((token or "").encode("utf-8")).hexdigest()

    # -- memberships -------------------------------------------------------
    def email_registered(self, email: str) -> bool:
        rows = self._request(
            "GET", "memberships",
            params={"select": "id", "email": f"eq.{email.strip().lower()}", "limit": "1"},
        )
        return bool(rows)

    def add_membership(self, name, email, role, skill_level) -> int:
        email = email.strip().lower()
        if self.email_registered(email):
            raise ValueError("This email is already registered as a member.")
        payload = {
            "name": name.strip(),
            "email": email,
            "role": role,
            "skill_level": skill_level,
            "created_at": utcnow_iso(),
        }
        try:
            rows = self._request(
                "POST", "memberships", payload=payload,
                prefer="return=representation",
            )
        except SupabaseError as exc:
            if exc.code == "23505" or exc.status == 409:
                raise ValueError("This email is already registered as a member.") from exc
            raise
        return int(rows[0]["id"])

    # -- messages ----------------------------------------------------------
    def add_message(self, name, email, subject, message) -> int:
        payload = {
            "name": name.strip(),
            "email": email.strip().lower(),
            "subject": subject,
            "message": message.strip(),
            "created_at": utcnow_iso(),
        }
        rows = self._request(
            "POST", "messages", payload=payload, prefer="return=representation",
        )
        return int(rows[0]["id"])

    # -- submissions (combined view for the admin) -------------------------
    def get_submissions(self) -> list[dict]:
        memberships = [
            {
                "id": r.get("id"),
                "type": "Membership Sign-Up",
                "name": r.get("name"),
                "email": r.get("email"),
                "created_at": r.get("created_at"),
                "details": {
                    "role": r.get("role"),
                    "skill_level": r.get("skill_level"),
                },
            }
            for r in self._fetch_all(
                "memberships",
                select="id,name,email,role,skill_level,created_at",
                order="created_at.desc",
            )
        ]
        messages = [
            {
                "id": r.get("id"),
                "type": "Contact Message",
                "name": r.get("name"),
                "email": r.get("email"),
                "created_at": r.get("created_at"),
                "details": {
                    "subject": r.get("subject"),
                    "message": r.get("message"),
                },
            }
            for r in self._fetch_all(
                "messages",
                select="id,name,email,subject,message,created_at",
                order="created_at.desc",
            )
        ]
        combined = memberships + messages
        combined.sort(key=lambda s: str(s["created_at"] or ""), reverse=True)
        return combined

    def submission_totals(self) -> dict:
        m = self._count("memberships")
        c = self._count("messages")
        return {"memberships": m, "messages": c, "total": m + c}

    # -- submission deletion (admin only; enforced by the HTTP layer) -------
    def delete_membership(self, membership_id) -> bool:
        rows = self._request(
            "DELETE", "memberships",
            params={"id": f"eq.{int(membership_id)}"},
            prefer="return=representation",
        )
        return bool(rows)

    def delete_message(self, message_id) -> bool:
        rows = self._request(
            "DELETE", "messages",
            params={"id": f"eq.{int(message_id)}"},
            prefer="return=representation",
        )
        return bool(rows)

    # -- events ------------------------------------------------------------
    @staticmethod
    def _normalize_event(row: dict) -> dict:
        event = dict(row)
        for field in ("end_time", "location", "description"):
            if event.get(field) is None:
                event[field] = ""
        return event

    def list_events(self) -> list[dict]:
        rows = self._fetch_all(
            "events",
            select="id,name,event_date,start_time,end_time,location,description,created_at",
            order="event_date.asc",
        )
        return [self._normalize_event(r) for r in rows]

    def get_event(self, event_id: int) -> dict | None:
        rows = self._request(
            "GET", "events",
            params={
                "select": "id,name,event_date,start_time,end_time,location,description,created_at",
                "id": f"eq.{int(event_id)}",
                "limit": "1",
            },
        )
        return self._normalize_event(rows[0]) if rows else None

    def add_event(self, name, event_date, start_time, end_time, location, description) -> int:
        payload = {
            "name": name.strip(),
            "event_date": event_date,
            "start_time": start_time.strip(),
            "end_time": end_time or "",
            "location": location or "",
            "description": description or "",
            "created_at": utcnow_iso(),
        }
        rows = self._request(
            "POST", "events", payload=payload, prefer="return=representation",
        )
        return int(rows[0]["id"])

    def update_event(self, event_id, name, event_date, start_time, end_time,
                     location, description) -> bool:
        payload = {
            "name": name.strip(),
            "event_date": event_date,
            "start_time": start_time.strip(),
            "end_time": end_time or "",
            "location": location or "",
            "description": description or "",
        }
        rows = self._request(
            "PATCH", "events",
            params={"id": f"eq.{int(event_id)}"},
            payload=payload, prefer="return=representation",
        )
        return bool(rows)

    def delete_event(self, event_id) -> bool:
        rows = self._request(
            "DELETE", "events",
            params={"id": f"eq.{int(event_id)}"},
            prefer="return=representation",
        )
        return bool(rows)

    # -- board members -----------------------------------------------------
    def list_board_members(self) -> list[dict]:
        rows = self._fetch_all(
            "board_members", select="id,name,role,email,bio,photo", order="id.asc",
        )
        return rows

    def replace_board_members(self, members: list[dict]) -> None:
        """Replace the entire executive board with *members*.

        Note: PostgREST performs each call independently, so this is not
        transactional across requests (unlike SQLite). The window where the
        board is empty is brief for this small dataset.
        """
        self._request(
            "DELETE", "board_members",
            params={"id": "gte.1"}, prefer="return=minimal",
        )
        if not members:
            return
        payload = [
            {
                "name": m.get("name", ""),
                "role": m.get("role", ""),
                "email": m.get("email", ""),
                "bio": m.get("bio", ""),
                "photo": m.get("photo", ""),
            }
            for m in members
        ]
        self._request(
            "POST", "board_members", payload=payload, prefer="return=minimal",
        )

    # -- club info ---------------------------------------------------------
    def get_club_info(self) -> dict:
        rows = self._fetch_all("club_info", select="key,value")
        return {r.get("key"): (r.get("value") or "") for r in rows if r.get("key")}

    def set_club_info(self, data: dict) -> None:
        if not data:
            return
        payload = [
            {"key": key, "value": "" if value is None else str(value)}
            for key, value in data.items()
        ]
        self._request(
            "POST", "club_info",
            params={"on_conflict": "key"},
            payload=payload,
            prefer="resolution=merge-duplicates,return=minimal",
        )

    # -- admin authentication ---------------------------------------------
    def get_admin(self, username: str) -> dict | None:
        rows = self._request(
            "GET", "admins",
            params={
                "select": "id,username,password_hash,salt",
                "username": f"eq.{username}",
                "limit": "1",
            },
        )
        return rows[0] if rows else None

    def get_admin_by_id(self, admin_id) -> dict | None:
        rows = self._request(
            "GET", "admins",
            params={
                "select": "id,username,password_hash,salt",
                "id": f"eq.{int(admin_id)}",
                "limit": "1",
            },
        )
        return rows[0] if rows else None

    def create_admin(self, username: str, password: str) -> int:
        ok, msg = validate_admin_password(password)
        if not ok:
            raise ValueError(msg)
        salt, pwd_hash = hash_password(password)
        payload = {
            "username": username,
            "password_hash": pwd_hash,
            "salt": salt,
            "created_at": utcnow_iso(),
        }
        try:
            rows = self._request(
                "POST", "admins", payload=payload, prefer="return=representation",
            )
        except SupabaseError as exc:
            if exc.code == "23505" or exc.status == 409:
                raise ValueError("An administrator with that username already exists.") from exc
            raise
        return int(rows[0]["id"])

    def update_admin_password(self, username: str, password: str) -> bool:
        """Change an admin password and revoke all of their existing sessions."""
        ok, msg = validate_admin_password(password)
        if not ok:
            raise ValueError(msg)
        admin = self.get_admin(username)
        if admin is None:
            return False
        salt, pwd_hash = hash_password(password)
        rows = self._request(
            "PATCH", "admins",
            params={"username": f"eq.{username}"},
            payload={"password_hash": pwd_hash, "salt": salt},
            prefer="return=representation",
        )
        if not rows:
            return False
        # Revoke every existing session for this admin (e.g. after a reset).
        self._request(
            "DELETE", "sessions",
            params={"admin_id": f"eq.{int(admin['id'])}"},
            prefer="return=minimal",
        )
        return True

    def authenticate(self, username: str, password: str) -> dict | None:
        """Return the admin row if credentials are valid, else None."""
        admin = self.get_admin(username)
        if admin is None:
            return None
        if not verify_password(password, admin["salt"], admin["password_hash"]):
            return None
        return admin

    # -- sessions ----------------------------------------------------------
    # Session tokens are stored hashed (token_hash) so a database leak does
    # not reveal usable session tokens. The raw token is returned to the
    # client once, at creation time.
    def create_session(self, admin_id: int) -> str:
        token = new_session_token()
        expires = (datetime.now(timezone.utc)
                   + timedelta(hours=SESSION_LIFETIME_HOURS)).isoformat()
        self._request(
            "POST", "sessions",
            payload={
                "token_hash": self._token_hash(token),
                "admin_id": int(admin_id),
                "expires_at": expires,
            },
            prefer="return=minimal",
        )
        try:
            self._purge_expired_sessions()
        except (SupabaseError, DatabaseUnavailableError):
            pass  # best-effort; expired sessions are rejected on validation
        return token

    def validate_session(self, token: str) -> int | None:
        """Return the admin id for a valid, non-expired token, else None."""
        if not token:
            return None
        token_hash = self._token_hash(token)
        rows = self._request(
            "GET", "sessions",
            params={
                "select": "admin_id,expires_at",
                "token_hash": f"eq.{token_hash}",
                "limit": "1",
            },
        )
        if not rows:
            return None
        expires = self._parse_dt(rows[0].get("expires_at"))
        if expires is None or datetime.now(timezone.utc) >= expires:
            try:
                self.delete_session(token)
            except (SupabaseError, DatabaseUnavailableError):
                pass
            return None
        return int(rows[0]["admin_id"])

    def delete_session(self, token: str) -> None:
        if not token:
            return
        self._request(
            "DELETE", "sessions",
            params={"token_hash": f"eq.{self._token_hash(token)}"},
            prefer="return=minimal",
        )

    def _purge_expired_sessions(self) -> None:
        now = datetime.now(timezone.utc).isoformat()
        self._request(
            "DELETE", "sessions",
            params={"expires_at": f"lt.{now}"},
            prefer="return=minimal",
        )

    # -- persistent rate limiting & login-attempt tracking -----------------
    # Counters live in Supabase (not process memory), so limits and lockouts
    # survive application/server restarts.
    @staticmethod
    def _cutoff_iso(window_seconds: float) -> str:
        return (datetime.now(timezone.utc)
                - timedelta(seconds=window_seconds)).isoformat()

    def _call_rpc(self, name: str, payload: dict) -> bool:
        """Call a Postgres function via PostgREST RPC and return its boolean.

        The functions (see supabase_migration_atomic_limits.sql) serialize
        per-key with an advisory lock, making check-and-record atomic across
        concurrent requests/workers. A missing function fails loudly with a
        migration hint -- there is deliberately no non-atomic fallback.
        """
        try:
            data = self._request(
                "POST", f"rpc/{name}", payload=payload,
                prefer="return=representation",
            )
        except SupabaseError as exc:
            if exc.code == "PGRST202" or exc.status == 404:
                raise DatabaseUnavailableError(
                    f"Supabase RPC {name}() is missing; run "
                    "supabase_migration_atomic_limits.sql in the Supabase "
                    "SQL Editor before deploying this code."
                ) from exc
            raise
        if isinstance(data, bool):
            return data
        if isinstance(data, list):
            return bool(data[0]) if data else False
        return bool(data)

    def rate_limit_allow(self, key: str, max_requests: int,
                         window_seconds: float) -> bool:
        """Atomically record a hit; return False if the limit is exceeded."""
        return self._call_rpc("rate_limit_allow", {
            "p_key": key,
            "p_max": int(max_requests),
            "p_window_seconds": int(window_seconds),
        })

    def record_login_attempt(self, key: str, max_attempts: int,
                             lockout_seconds: float) -> bool:
        """Atomically check-and-record a login attempt.

        Returns True if already locked (blocked, nothing recorded);
        otherwise records the attempt and returns False.
        """
        return self._call_rpc("record_login_attempt", {
            "p_key": key,
            "p_max": int(max_attempts),
            "p_lockout_seconds": int(lockout_seconds),
        })

    def record_login_failure(self, key: str) -> None:
        self._request(
            "POST", "login_attempts",
            payload={"limiter_key": key, "attempted_at": utcnow_iso()},
            prefer="return=minimal",
        )

    def login_is_locked(self, key: str, max_attempts: int,
                        lockout_seconds: float) -> bool:
        cutoff = self._cutoff_iso(lockout_seconds)
        self._request(
            "DELETE", "login_attempts",
            params={"attempted_at": f"lte.{cutoff}"},
            prefer="return=minimal",
        )
        count = self._count("login_attempts", filters={
            "limiter_key": f"eq.{key}",
            "attempted_at": f"gt.{cutoff}",
        })
        return count >= max_attempts

    def reset_login_failures(self, key: str) -> None:
        self._request(
            "DELETE", "login_attempts",
            params={"limiter_key": f"eq.{key}"},
            prefer="return=minimal",
        )

    def clear_rate_limits(self) -> None:
        """Remove all rate-limit hits (used by tests)."""
        self._request(
            "DELETE", "rate_limit_hits",
            params={"id": "gte.1"}, prefer="return=minimal",
        )

    def clear_login_failures(self) -> None:
        """Remove all recorded login failures (used by tests)."""
        self._request(
            "DELETE", "login_attempts",
            params={"id": "gte.1"}, prefer="return=minimal",
        )

    # -- admin activity log --------------------------------------------------
    def log_admin_activity(self, admin_username: str, action: str,
                           target: str = "") -> None:
        """Record an admin action (never includes submission contents)."""
        self._request(
            "POST", "admin_activity_log",
            payload={
                "admin_username": admin_username,
                "action": action,
                "target": target or "",
                "created_at": utcnow_iso(),
            },
            prefer="return=minimal",
        )

    def list_admin_activity(self, limit: int = 100) -> list[dict]:
        rows = self._fetch_all(
            "admin_activity_log",
            select="id,admin_username,action,target,created_at",
            order="created_at.desc",
        )
        return rows[:int(limit)]


# ---------------------------------------------------------------------------
# Backend selection
# ---------------------------------------------------------------------------

def supabase_configured(environ=None) -> bool:
    """Return True if either Supabase environment variable is set."""
    env = os.environ if environ is None else environ
    return bool((env.get("SUPABASE_URL") or "").strip()
                or (env.get("SUPABASE_SECRET_KEY") or "").strip()
                or (env.get("SUPABASE_SERVICE_ROLE_KEY") or "").strip())


def create_database(db_path: str = DB_FILENAME, environ=None):
    """Create the configured database backend.

    Selection rules (no silent fallback):

    * If **both** ``SUPABASE_URL`` and a secret key are set -> Supabase.
    * If **only one** of them is set -> ``DatabaseUnavailableError``
      (misconfiguration is reported, never masked by switching to SQLite).
    * If ``REQUIRE_SUPABASE`` is truthy, Supabase is mandatory: unless both
      variables are set this raises ``DatabaseUnavailableError`` -- a
      production safety switch so a service with deleted/missing Supabase
      env vars refuses to start instead of silently using ephemeral SQLite.
    * If neither is set (and not required) -> local SQLite at *db_path*
      (development/tests).
    """
    env = os.environ if environ is None else environ
    url = (env.get("SUPABASE_URL") or "").strip()
    key = (env.get("SUPABASE_SECRET_KEY") or "").strip()
    if not key:
        key = (env.get("SUPABASE_SERVICE_ROLE_KEY") or "").strip()

    require = (env.get("REQUIRE_SUPABASE") or "").strip().lower() in (
        "1", "true", "yes", "on")
    if require and not (url and key):
        raise DatabaseUnavailableError(
            "REQUIRE_SUPABASE is set but SUPABASE_URL / SUPABASE_SECRET_KEY "
            "are not both configured. Refusing to fall back to temporary "
            "SQLite storage."
        )

    if url or key:
        if not url or not key:
            raise DatabaseUnavailableError(
                "Supabase is misconfigured: both SUPABASE_URL and "
                "SUPABASE_SECRET_KEY must be set. Refusing to fall back to "
                "temporary SQLite storage."
            )
        return SupabaseDatabase(url, key)
    return Database(db_path)
