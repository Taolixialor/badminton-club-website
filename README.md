# Badminton Club UW-Oshkosh

A website and Python web application for the Badminton Club at UW-Oshkosh. The
site presents club information, an executive board, a photo gallery, and an
interactive events calendar, and it collects membership registrations and
contact messages through forms backed by a database — Supabase PostgreSQL in
production (via its REST API) and SQLite for local development and tests.

## Organizational Problem

Before this project, the Badminton Club UW-Oshkosh relied on ad-hoc
spreadsheets and email chains to manage its members and schedule sessions. There was no central place for prospective members to
register, for visitors to send questions, or for the club president to review
registrations and manage the club calendar from a single dashboard.

This application solves that problem by providing:

* A public website where anyone can learn about the club and register.
* A persistent database for registrations and messages (no more lost emails).
* A private administrator dashboard for reviewing submissions and managing
  the club's schedule.

## Intended Users

* **Prospective and current members** — register for the club and view the
  schedule and gallery.
* **Club president / administrator** — review registrations and messages,
  create and edit events, and maintain the calendar.
* **The public** — learn about the club and find contact information.

## Main Features

* Professional, responsive public website (homepage, about, leadership,
  gallery, membership, contact).
* Interactive events calendar (month/year navigation, clickable events).
* Membership registration form with server-side validation and duplicate
  email prevention.
* Contact message form with server-side validation.
* Database storage for memberships, messages, events, board members, and
  club information — **Supabase PostgreSQL** in production (permanent across
  restarts), SQLite locally.
* Secure administrator authentication (hashed passwords, session tokens,
  HttpOnly cookies with CSRF protection).
* Basic spam protection: persistent (database-backed) rate limiting, login
  lockout, request-size limits, and a honeypot field.
* Privacy Policy page, form privacy notices, submission deletion, CSV
  export, and an administrator activity log in the dashboard.
* Optional demonstration mode that only accepts fictional test submissions.
* Automated tests covering the database and HTTP API.

## Technologies Used

The application uses the Python standard library plus Gunicorn (production
server only) and plain HTML/CSS/JavaScript — no web frameworks:

* `http.server` — local development server; Gunicorn serves the same handler via WSGI (`wsgi.py`) in production
* `sqlite3` — local development/test database
* `urllib.request` — Supabase PostgREST REST API client (no `supabase-py`)
* `json` — API request/response encoding
* `datetime` — automatic timestamps and session expiry
* `pathlib` — safe static-file resolution
* `secrets` — salts and session tokens
* `hashlib` / `hmac` — password hashing (PBKDF2-HMAC-SHA256) and comparison
* `threading` / `time` — rate limiting and login-attempt protection
* `re` — email validation and spam detection

## How to Download and Run

Requirements: **Python 3.9 or newer** (uses only the standard library).

```bash
# 1. Clone or download the project, then change into its directory
cd badminton-club-website

# 2. Run the application server
python app.py
```

The server starts at <http://127.0.0.1:8000> by default.

Optional command-line flags:

```bash
python app.py --port 8080              # use a different port
python app.py --seed                   # load fictional sample data on first run
python app.py --reset-admin-password   # change the admin password (keeps data)
python app.py --help                   # show all options
```

Configuration environment variables:

| Variable | Purpose |
|----------|---------|
| `ADMIN_PASSWORD` | Initial administrator password (first run only). |
| `SUPABASE_URL` | Supabase project URL. When set (with the secret key), Supabase is the permanent database. |
| `SUPABASE_SECRET_KEY` | Supabase secret/service-role key. **Server-side only** — never commit or expose it. (`SUPABASE_SERVICE_ROLE_KEY` is also accepted.) |
| `DATABASE_PATH` | SQLite file for local development (default `badminton_club.db`). Ignored when Supabase is configured. |
| `DEMO_MODE` | When `"true"`/`"1"`/`"yes"`/`"on"`, only fictional test submissions are accepted. |

## How to Access the Website Locally

Open a browser and visit:

* <http://127.0.0.1:8000/> — public homepage
* <http://127.0.0.1:8000/events> — events calendar
* <http://127.0.0.1:8000/admin> — administrator dashboard (login required)

## How to Initialize Administrator Access Securely

The administrator account is created the first time the server starts.

* **Username:** `owner`
* **Password:** set the `ADMIN_PASSWORD` environment variable *before* the
  first run to choose it. If it is not set, a random password is generated and
  printed to the console once.

**Windows (PowerShell):**

```powershell
$env:ADMIN_PASSWORD = "your-strong-password"
python app.py
```

**macOS / Linux (Bash):**

```bash
ADMIN_PASSWORD="your-strong-password" python app.py
```

Passwords are stored as PBKDF2-HMAC-SHA256 hashes with a random salt — the
plaintext password is never written to disk or included in source files.

### Changing the Administrator Password (without losing data)

To change the password without deleting saved submissions, events, or board
data, run:

```bash
python app.py --reset-admin-password
```

You will be prompted to enter a new password. Alternatively, set it via the
environment variable first:

**Windows (PowerShell):**

```powershell
$env:ADMIN_PASSWORD = "your-new-password"
python app.py --reset-admin-password
```

**macOS / Linux (Bash):**

```bash
ADMIN_PASSWORD="your-new-password" python app.py --reset-admin-password
```

> Do **not** delete `badminton_club.db` unless you want to erase all saved
> submissions. Use `--reset-admin-password` to keep your data intact.
> In production (Supabase), the same flag updates the password in Supabase;
> alternatively, delete the admin row in Supabase Table Editor and restart
> the service so it is recreated from `ADMIN_PASSWORD`.

## How to Test the Application

Run the automated test suite:

```bash
python test_app.py
# or
python -m unittest test_app -v
```

The tests cover:

* Successful membership registration and contact message submission.
* Invalid/incomplete form submission and duplicate membership rejection.
* Data persistence after reopening the database.
* Unauthorized administrator access (401 responses).
* Login/logout and session validation.
* Event creation and calendar display.
* Rate limiting, login lockout, request-size limits, and spam protection.
* Demonstration-mode behavior.
* Security hardening: trusted-proxy client IP, password policy + session
  revocation, security headers/CSP, cookie auth + CSRF, submission
  deletion, CSV export, and the activity log.
* Supabase integration (against an in-memory fake PostgREST transport: CRUD,
  duplicate handling, hashed sessions, unavailable-database errors, and
  backend selection — no network or Supabase account needed).
* WSGI/Gunicorn entry point: same flows over the WSGI callable, concurrent
  requests, cookie/CSRF auth, clean URLs/redirects, and 503 handling
  (Gunicorn itself is tested on Linux/Render — it requires POSIX).

To test manually from a second browser or device on the same machine, run the
server with `--host 0.0.0.0`, then visit `http://<your-local-ip>:8000`.

## Deploying to Render

The application includes a `render.yaml` Blueprint and can be deployed on
Render's free Python Web Service plan, with **Supabase** providing permanent
database storage (Render's free filesystem is ephemeral, so SQLite alone
would lose data on every restart).

### Step 1 — Create the Supabase database

1. Create a free project at [supabase.com](https://supabase.com).
2. Open **SQL Editor → New query**, paste the entire contents of
   [`supabase_setup.sql`](supabase_setup.sql), and click **Run**.
   This creates `memberships`, `messages`, `events`, `board_members`,
   `club_info`, `admins`, `sessions`, `rate_limit_hits`, `login_attempts`,
   and `admin_activity_log` with constraints, indexes, and Row Level
   Security enabled. Re-running it is safe (idempotent).
3. Verify in **Table Editor** that all ten tables exist.

> **Upgrading an existing project?** Run
> [`supabase_migration_security.sql`](supabase_migration_security.sql)
> **before** deploying the version of the code that uses the new tables, and
> [`supabase_migration_atomic_limits.sql`](supabase_migration_atomic_limits.sql)
> **before** deploying the version with atomic rate limits/login lockouts.
> Both migrations are idempotent and do not alter or delete existing rows.
> Deploying the new code first would make form/login endpoints return 503
> until the migrations have been applied (by design — no silent fallback,
> and never a non-atomic downgrade).

**Security model:** RLS is enabled on every table with **no** permissive
policies, and table privileges are revoked from the `anon`/`authenticated`
roles. Direct public API access is therefore denied. The Python server
authenticates with the secret/service-role key, which bypasses RLS — that
key is the only credential that can reach the data and must stay server-side.

### Step 2 — Configure Render environment variables

In Render's **Environment** tab (or via `render.yaml`), set:

* `SUPABASE_URL` — from Supabase **Settings → API → Project URL**.
* `SUPABASE_SECRET_KEY` — from Supabase **Settings → API → secret/service-role
  key**. **Never commit this value, paste it into frontend code, or log it.**
* `ADMIN_PASSWORD` — your chosen administrator password (required; used to
  create the admin account on first run in Supabase).
* `REQUIRE_SUPABASE` — set to `true` in production (already in
  `render.yaml`). With this switch on, the service **refuses to start**
  unless both Supabase variables are configured, so a Render deploy can
  never silently fall back to the ephemeral SQLite file. Leave it unset
  for local Windows development/testing.
* `DEMO_MODE` — `true` for the public demonstration.

`DATABASE_PATH` is then unnecessary in production: when both Supabase
variables are set, Supabase takes precedence and SQLite is not used. If only
one Supabase variable is set — or `REQUIRE_SUPABASE=true` and either is
missing — the app reports a clear misconfiguration error and refuses to
start rather than silently falling back to temporary storage.

**Python version:** `runtime.txt` pins **`python-3.14.10`** (a patched
3.14 release), matching Render's live runtime, the `PYTHON_VERSION`
environment variable in `render.yaml`, and the GitHub Actions workflow
(`.github/workflows/gunicorn-smoke.yml`) — build, production, and CI all run
the same interpreter version.

### Step 3 — Deploy

1. Push the project to a Git repository.
2. In Render, create a new **Web Service** and connect the repository, or use
   the `render.yaml` Blueprint.
3. Deploy. The configured commands are:
   * **Build:** `pip install -r requirements.txt && python -m compileall app.py database.py security.py supabase_db.py wsgi.py`
   * **Start:** `gunicorn wsgi:application --bind 0.0.0.0:$PORT --workers 1 --threads 8 --timeout 120 --graceful-timeout 30 --access-logfile - --error-logfile -`

The site will then be available at your `*.onrender.com` URL (Render provides
HTTPS automatically). Confirm the backend with `GET /api/status`, which
returns `{"database": "supabase", "demo_mode": true}` — it never includes
any secret.

### Testing persistence after a Render restart

1. With `DEMO_MODE=true`, submit a fictional membership (tick **"This is
   fictional test data"**) using a unique email such as
   `persistence-check-<today>@example.com`.
2. Open `<site>/admin`, sign in, and confirm the submission is
   listed. Note the totals.
3. In Render, restart the web service (**Manual Deploy → Restart**, or a new
   deploy). The free instance may also spin down and wake on request.
4. Sign in again and confirm the same submission is still listed with the
   same totals. Also check the row in Supabase **Table Editor → memberships**.
5. (Optional failure check) Temporarily break `SUPABASE_URL` in Render,
   restart, and confirm the app reports an unavailable-database error
   instead of accepting submissions into temporary storage. Restore the
   correct value and restart; your data reappears unchanged.

### Free Plan Limitations (important)

* **Ephemeral web filesystem** — irrelevant to data now that Supabase is the
  database, but any local file written by the app is still lost on restart.
* **Cold starts / startup screen** — free web services sleep after ~15
  minutes of inactivity, and the next visitor sees Render's "waking up"
  screen while the instance starts. This is a function of the free plan, not
  the application, and there is no code setting that removes it. Options, in
  order of effort: (1) accept it — first visit after idle is slow, then fast;
  (2) keep the service awake with an external uptime pinger hitting
  `/api/health` every few minutes (consumes the free instance-hours budget,
  so it may still sleep once that is exhausted); (3) move to a paid
  always-on instance (not configured — no purchase made).
* **Supabase free projects pause** after 7 days without database activity;
  restore the project from the Supabase dashboard if the app ever reports
  that its database is unavailable.
* **No external process** — the app formerly used Python's `http.server`;
  production now runs under **Gunicorn** (see below), while `http.server`
  remains only for local Windows development via `python app.py`.

### Clean URLs

Public pages use extension-free URLs (old `.html` URLs 301-redirect):

| URL | Page |
|-----|------|
| `/` | Homepage (`index.html`) |
| `/events` | Events calendar (`events.html`) |
| `/privacy` | Privacy Policy (`privacy.html`) |
| `/admin` | Administrator dashboard (`submissions.html`, login required) |

`/index.html`, `/events.html`, `/privacy.html`, and `/submissions.html` each
permanently redirect to the clean equivalents above, and trailing-slash
variants (e.g. `/events/`) redirect to the canonical URL.

### Going live with real registrations

`DEMO_MODE` controls demonstration mode. While it is on, a banner is shown
and membership/contact forms require ticking *"This is fictional test data"*;
when it is off, the banner and checkbox disappear and real submissions are
accepted (all validation, rate limiting, and spam protections still apply).

To launch publicly:

1. Club-approved Privacy Policy retention terms (see `privacy.html`).
2. Run `supabase_migration_security.sql` and
   `supabase_migration_atomic_limits.sql` if you have not already.
3. Commit, push, and let Render deploy.
4. In Render, set `DEMO_MODE=false` (and mirror the change in `render.yaml`
   so a future Blueprint sync doesn't revert it), then restart/redeploy.
5. Verify `GET /api/status` returns `"demo_mode": false`, submit one real
   test registration, confirm it in the dashboard, then delete it.
6. Hand over using `HANDOVER.md` (rotate credentials at transfer time).

Until step 4, keep `DEMO_MODE=true`.

### Performance notes

The HTML pages are small (~100 KB combined). The original photographs in the
project root are large (~14.3 MB total), so the pages display **optimized
copies** from `images/` instead (2.0 MB total, same proportions/appearance,
no cropping): the club logo at 256 px, the hero group photo at 1600 px,
gallery pictures at 1400 px, and leadership portraits at 480 px. Gallery and
board photos also load lazily; the hero image loads eagerly as the main
visual. The full-resolution originals remain in the project root, untouched,
so re-optimizing at different sizes later is always possible.

### Production server (Gunicorn / WSGI)

Production runs **Gunicorn** (Linux) serving `wsgi:application`. The WSGI
layer (`wsgi.py`) reuses the exact request-handling code in `app.py` — one
implementation of routing, auth, CSRF, rate limiting, clean URLs, and static
files serves both stacks, so behavior is identical. `app.py` remains the
local-development server (`python app.py`, Windows-friendly) and hosts the
management commands (`--seed`, `--reset-admin-password`); `python wsgi.py`
also runs the same WSGI app locally via `wsgiref` for parity checks. The
only added dependency is Gunicorn itself (`requirements.txt`); the
application logic remains standard-library only.

**Python version:** production (`runtime.txt` + `PYTHON_VERSION` in
`render.yaml`) and CI (`.github/workflows/gunicorn-smoke.yml`) are all
pinned to **Python 3.14.10** — the patched release Render actually runs —
so what is tested is what is deployed.

**HEAD requests** are fully supported: `HEAD` runs the identical GET logic
(routing, authentication, security headers, `Content-Length`) but suppresses
the response body, satisfying uptime monitors and caches without bypassing
any protection (unauthenticated `HEAD` on admin endpoints still returns
`401` with an empty body).

**Atomic rate limits / login lockout:** check-and-record is a single atomic
operation on both backends. SQLite performs purge/count/insert under the
database lock; Supabase calls the Postgres functions `rate_limit_allow()`
and `record_login_attempt()` (see
`supabase_migration_atomic_limits.sql`), which serialize per key with
`pg_advisory_xact_lock`. Login attempts are recorded **before** the password
is verified, so parallel guesses cannot slip past the lockout check. If the
RPC functions are missing in the live project, limiter endpoints fail loudly
with `503` and a migration hint — never a silent non-atomic fallback.

**Preview before switching production (two safe options):**

1. **GitHub Actions (recommended first step):** push the
   `production-server-upgrade` branch — the workflow in
   `.github/workflows/gunicorn-smoke.yml` boots Gunicorn on an Ubuntu runner,
   runs the full test suite, and smoke-tests health/status/clean-URL/redirect/
   cookie-login against an isolated temporary SQLite database. Green Actions
   = the Linux stack works.
2. **Separate Render preview service:** create a *second* free web service
   from the same branch with the Gunicorn start command, `DEMO_MODE=true`, a
   **preview-only** `ADMIN_PASSWORD`, and **no `SUPABASE_URL` /
   `SUPABASE_SECRET_KEY` variables at all** — it will use its own ephemeral
   SQLite database, fully isolated from the live Supabase project and live
   credentials. Verify `/api/status`, `/events`, login, and events there,
   then delete the preview service. Never point a preview at the production
   database.

**Rollback (tested procedure):** in Render, redeploy the previous commit
(Deploys tab → rollback), or simply change the service start command back to
`python app.py --host 0.0.0.0 --port $PORT` and redeploy — `app.py` is
unchanged and fully functional. Database changes from the WSGI migration are
additive tables only, which the old code ignores, so rollback needs no
database changes and loses no records.

**Full backup & restore (beyond CSV):** CSV exports (dashboard button)
cover memberships/messages for quick recovery. For a complete database
backup, use `pg_dump` from a trusted machine with PostgreSQL tools installed:

```bash
pg_dump "<SUPABASE_CONNECTION_URI>" --no-owner --no-privileges -f badminton-backup.sql
```

Get the connection URI (pooler) from Supabase **Settings → Database**, treat
it as a secret, and store the dump encrypted/private — **never commit it**
(`*.sql` dumps and `*.csv` are gitignored; keep them out of GitHub). To
restore: create/select the target project, run `supabase_setup.sql`, then
`psql "<TARGET_URI>" < badminton-backup.sql`, point Render's env vars at the
target, redeploy, and verify `/api/status` plus row counts in Table Editor.
Do a backup before migrations, credential rotations, and leadership
transfers.

## Known Limitations

* Locally the app can run on Python's demonstration-grade `http.server`
  (`python app.py`); production runs under **Gunicorn** serving the same
  handler code through `wsgi.py` (1 worker × 8 threads — sized for Render's
  free memory; raise `--workers` only on larger instances). Render adds
  TLS/HTTPS in front of it.
* Rate limiting and login lockout counters are stored in the database, so
  they survive restarts, but they are still coarse per-IP controls (the
  trusted client IP is the **last** `X-Forwarded-For` hop appended by
  Render's proxy).
* The SQLite database is a single local file used only for development;
  production uses Supabase. Neither supports concurrent multi-server
  deployment, and replacing the whole executive board via Supabase REST is
  not transactional across requests.
* The dashboard authenticates with an HttpOnly, SameSite=Lax session cookie
  (CSRF-protected via a required custom header on mutations). Bearer-token
  auth remains enabled for API clients/tests; a production system would
  typically drop the Bearer path and use cookie-only sessions.
* The executive board and club-info editing are exposed through the API and
  database but are not yet wired to an editor in the public dashboard.

## Privacy

The site's [Privacy Policy](privacy.html) (linked in the footer) explains
what the membership/contact forms collect, why, who can access it
(authorized officers only), retention (contact messages deleted once
resolved and within 12 months; memberships kept while active plus the
following semester — **proposed terms for club approval**), and how to
request correction or deletion via `uwobc@outlook.com`. Short privacy
notices appear under both forms. Future presidents: see
[HANDOVER.md](HANDOVER.md) before disabling `DEMO_MODE`.

## Security Notes

* The server refuses to serve private files through direct URLs: hidden
  entries (`.git`, `.env`), SQLite databases (`*.db`, `*.sqlite`), and Python
  source (`*.py`) all return `404 Not Found`.
* Only files with known web-asset extensions (`.html`, `.css`, `.js`, and
  image/font formats) are served as static content.
* Admin passwords are never hardcoded; they are salted PBKDF2 hashes
  (minimum 12 characters), and session tokens are random, expiring values
  validated on every request. Changing the password revokes all sessions.
* Public form endpoints are rate limited (5 requests per minute per client;
  counters persist in the database and are checked-and-recorded atomically),
  and repeated failed logins trigger a temporary, database-backed lockout
  recorded atomically **before** password verification, so concurrent
  requests cannot bypass either limit.
* Every response carries security headers (`Content-Security-Policy` —
  same-origin scripts/styles with inline allowances for this single-file
  site, Google Fonts, and the avatar fallback host; `X-Content-Type-Options`,
  `X-Frame-Options: DENY`, `Referrer-Policy`).
* The dashboard can delete individual submissions (with confirmation),
  export all submissions as CSV, and records administrator actions in an
  activity log that never contains submission contents.
* Request bodies larger than 64 KB are rejected, a hidden honeypot field
  silently drops bot submissions, and contact messages containing URLs are
  rejected as spam.
* With Supabase, every table has Row Level Security enabled and no public
  policies: only the server's secret key (kept exclusively in Render
  environment variables) can access the data. If Supabase is configured but
  unreachable, the API returns a clear `503` and the server refuses to start
  — it never silently falls back to temporary SQLite storage. In production
  `REQUIRE_SUPABASE=true` (set in `render.yaml`) additionally makes Supabase
  mandatory: the service refuses to start unless **both** Supabase variables
  are configured.

## Project Structure

```
badminton-club-website/
├── app.py            # HTTP server (local), API routing, admin initialization
├── wsgi.py           # WSGI entry point (Gunicorn in production)
├── database.py       # SQLite database (local/tests), validation, auth
├── supabase_db.py    # Supabase/PostgREST database (production)
├── supabase_setup.sql# Supabase schema, indexes, RLS setup (fresh installs)
├── supabase_migration_security.sql # incremental migration (existing installs)
├── supabase_migration_atomic_limits.sql # atomic limiter RPCs (existing installs)
├── security.py       # rate limiting, login lockout, spam heuristics
├── test_app.py       # automated tests (unittest)
├── index.html        # public homepage
├── privacy.html      # privacy policy
├── events.html       # events calendar
├── submissions.html  # administrator dashboard
├── HANDOVER.md       # leadership handover & operations guide
├── requirements.txt  # gunicorn (production server; app code is stdlib-only)
├── runtime.txt       # pinned Python version for Render (3.14.10)
├── render.yaml       # Render Blueprint (deployment config)
├── README.md
├── .gitignore
├── *.png / *.jpg     # logos and photographs
```
