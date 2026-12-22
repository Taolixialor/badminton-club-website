"""
wsgi.py
=======

Production WSGI entry point for the Badminton Club UW-Oshkosh application.

Render (Linux) serves the site with Gunicorn::

    gunicorn wsgi:application --bind 0.0.0.0:$PORT --workers 1 --threads 8

The WSGI application reuses the exact request-handling code in ``app.py``
(the ``BadmintonHandler`` used by the standard-library ``http.server`` for
local Windows development and by the test-suite). For each WSGI request we
build a handler instance backed by in-memory streams, capture its
status/headers/body, and return them through the WSGI interface. This keeps
one implementation of routing, authentication, rate limiting, CSRF checks,
security headers, clean URLs/redirects, and static-file rules -- there is no
duplicated logic to drift apart.

Database selection is identical to ``app.py``: Supabase when
``SUPABASE_URL`` + ``SUPABASE_SECRET_KEY`` are configured (with a hard failure
-- HTTP 503 / startup error -- and never a silent SQLite fallback), otherwise
SQLite for local development/testing.

Local Windows testing does not need Gunicorn: ``python app.py`` still runs
the ``http.server`` version, and ``python wsgi.py`` runs this WSGI app with
the standard library's ``wsgiref`` server for parity checks. Management
commands (``--seed``, ``--reset-admin-password``) remain on ``app.py``.
"""

from __future__ import annotations

import http.client
import io
import json
import os
from types import SimpleNamespace

from app import (LOGIN_LOCKOUT_SECONDS, LOGIN_MAX_ATTEMPTS, MAX_BODY_BYTES,
                 PUBLIC_RATE_LIMIT, PUBLIC_RATE_WINDOW, BadmintonHandler,
                 env_flag, initialize_admin)
from database import DB_FILENAME, DatabaseUnavailableError
from security import LoginGuard, RateLimiter
from supabase_db import SupabaseError, create_database

# Combined header mapping used to build the handler's header collection.
def _normalize_header_name(environ_key: str) -> str:
    return "-".join(part.capitalize() for part in environ_key.split("_"))


class _CaseInsensitiveHeaders(dict):
    """Minimal case-insensitive header mapping (``.get()`` ignores case)."""

    def __init__(self, items):
        super().__init__()
        for key, value in items:
            self[key.lower()] = value

    def get(self, key, default=None):  # noqa: D102
        return super().get(str(key).lower(), default)


class _CapturedHandler(BadmintonHandler):
    """BadmintonHandler that captures its response instead of using a socket."""

    def log_message(self, fmt, *args):  # Gunicorn provides access logging.
        pass

    def log_request(self, code="-", size="-"):  # no requestline on a fake socket
        pass

    def send_response_only(self, code, message=None):
        self._status_code = int(code)

    def send_header(self, keyword, value):
        self._response_headers.append((keyword, value))

    def end_headers(self):
        pass


def _build_handler(state, environ, body: bytes) -> _CapturedHandler:
    handler = object.__new__(_CapturedHandler)
    handler._status_code = 200
    handler._response_headers = []
    handler.server = state
    handler.command = environ.get("REQUEST_METHOD", "GET")
    handler.path = environ.get("PATH_INFO") or "/"
    query = environ.get("QUERY_STRING", "")
    if query:
        handler.path += "?" + query
    handler.requestline = f"{handler.command} {handler.path} HTTP/1.1"
    handler.request_version = environ.get("HTTP_VERSION", "HTTP/1.1")
    handler.rfile = io.BytesIO(body)
    handler.wfile = io.BytesIO()
    remote = environ.get("REMOTE_ADDR") or "127.0.0.1"
    try:
        port = int(environ.get("REMOTE_PORT") or 0)
    except ValueError:
        port = 0
    handler.client_address = (remote, port)

    items = []
    for key, value in environ.items():
        if key.startswith("HTTP_"):
            items.append((_normalize_header_name(key[5:]), value))
        elif key == "CONTENT_TYPE":
            items.append(("Content-Type", value))
        elif key == "CONTENT_LENGTH":
            items.append(("Content-Length", value))
    handler.headers = _CaseInsensitiveHeaders(items)
    handler._current_admin_username = "admin"
    return handler


def _dispatch(state, environ, start_response):
    method = (environ.get("REQUEST_METHOD") or "GET").upper()
    try:
        length = int(environ.get("CONTENT_LENGTH") or 0)
    except (TypeError, ValueError):
        length = 0
    stream = environ.get("wsgi.input")
    # Cap how much is read into memory: oversized requests are rejected with
    # 413 by the handler (based on Content-Length) without ever buffering a
    # huge body. A missing/invalid length is treated as empty (handlers
    # already reject oversized declared lengths).
    to_read = min(length, MAX_BODY_BYTES + 1) if length > 0 else 0
    body = stream.read(to_read) if (stream is not None and to_read > 0) else b""

    handler = _build_handler(state, environ, body)
    routes = {
        "GET": handler.do_GET,
        # HEAD runs the identical GET logic (auth included); the handler
        # suppresses body writes, so only status/headers are returned.
        "HEAD": handler.do_HEAD,
        "POST": handler.do_POST,
        "PUT": handler.do_PUT,
        "DELETE": handler.do_DELETE,
    }
    action = routes.get(method)
    if action is None:
        from app import json_response
        json_response(handler, 405, {"error": "Method not allowed."})
    else:
        action()

    status_code = getattr(handler, "_status_code", 200)
    reason = http.client.responses.get(status_code, "Unknown")
    start_response(f"{status_code} {reason}", list(handler._response_headers))
    return [handler.wfile.getvalue()]


def _database_unavailable_response(start_response):
    body = json.dumps({
        "error": "Database temporarily unavailable. Please try again later."
    }).encode("utf-8")
    headers = [
        ("Content-Type", "application/json; charset=utf-8"),
        ("Content-Length", str(len(body))),
        ("Cache-Control", "no-store"),
    ]
    # Same browser-hardening headers as the http.server path.
    from app import CSP_POLICY
    headers.append(("Content-Security-Policy", CSP_POLICY))
    headers.append(("X-Content-Type-Options", "nosniff"))
    headers.append(("X-Frame-Options", "DENY"))
    headers.append(("Referrer-Policy", "no-referrer"))
    start_response("503 Service Unavailable", headers)
    return [body]


def create_app(db=None, demo_mode=None):
    """Create the WSGI application.

    ``db`` may be injected (tests, embeddings); otherwise the configured
    backend is created here and pinged -- a configured-but-unreachable
    database raises ``DatabaseUnavailableError``/``SupabaseError`` instead
    of falling back to SQLite.
    """
    if db is None:
        db = create_database(os.environ.get("DATABASE_PATH", DB_FILENAME))
        db.ping()
        # Mirror `python app.py` startup: create the initial administrator
        # from ADMIN_PASSWORD on first use (no-op when one already exists,
        # so existing credentials/sessions are never disturbed).
        initialize_admin(db, False)
    if demo_mode is None:
        demo_mode = env_flag("DEMO_MODE", default=False)

    state = SimpleNamespace(
        db=db,
        rate_limiter=RateLimiter(PUBLIC_RATE_LIMIT, PUBLIC_RATE_WINDOW),
        login_guard=LoginGuard(LOGIN_MAX_ATTEMPTS, LOGIN_LOCKOUT_SECONDS),
        demo_mode=demo_mode,
    )

    def application(environ, start_response):
        try:
            return _dispatch(state, environ, start_response)
        except (DatabaseUnavailableError, SupabaseError):
            return _database_unavailable_response(start_response)

    application.db = db  # exposed for tests/shutdown; never serialized
    return application


_default_app = None


def application(environ, start_response):
    """Module-level WSGI callable used by Gunicorn (``wsgi:application``).

    Lazily creates the configured app on first use (and retries creation on
    later requests if the database was unavailable, rather than caching the
    failure). A configured-but-unreachable database yields a clear 503.
    """
    global _default_app
    if _default_app is None:
        try:
            _default_app = create_app()
        except (DatabaseUnavailableError, SupabaseError):
            return _database_unavailable_response(start_response)
    return _default_app(environ, start_response)


if __name__ == "__main__":
    # Local parity server (standard library only). Production uses Gunicorn.
    import argparse
    from wsgiref.simple_server import make_server

    parser = argparse.ArgumentParser(description="Badminton Club UW-Oshkosh (WSGI, local)")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()

    print(f"Serving (wsgiref, local only) at http://{args.host}:{args.port}")
    with make_server(args.host, args.port, application) as httpd:
        httpd.serve_forever()
