# Leadership Handover Guide — Badminton Club UW-Oshkosh Website

This guide is for the incoming club president (and designated officers) taking
over the club website. Read it once, then keep it with the club's other
records. It assumes no prior experience with the systems involved.

> **Golden rules**
> 1. **Never share or commit secrets.** Passwords and API keys live only in
>    Render's Environment settings and password managers — never in GitHub,
>    email, chat, or screenshots.
> 2. **Never delete `supabase_setup.sql` tables or the Supabase project.**
>    That is where all member data lives.
> 3. **Keep `DEMO_MODE=true`** until the club has approved the Privacy Policy
>    (`privacy.html`) retention terms and is ready for real registrations.
> 4. When in doubt, stop and ask the outgoing president or a faculty advisor
>    before deleting anything.

---

## 1. System map — what lives where

| Piece | Where | What it does |
|---|---|---|
| Public website | Render Web Service (`*.onrender.com`) | Serves the pages and API via **Gunicorn** (`wsgi:application`); local Windows testing uses `python app.py` |
| Database | Supabase PostgreSQL | Memberships, messages, events, admin account, sessions, activity log |
| Source code | GitHub repository (`main` branch) | Everything needed to rebuild the site |
| Local development | SQLite (`badminton_club.db`) | Used only on a personal computer / in tests — **not** in production |

The Python server (`app.py`) talks to Supabase using the **secret key**,
which bypasses database Row Level Security. That is why the key must stay
secret: anyone holding it has full database access. Visitors never connect
to Supabase directly — they only talk to your Render server.

**Environment variables (set in Render, never in GitHub):**

| Variable | Purpose |
|---|---|
| `SUPABASE_URL` | Supabase project URL |
| `SUPABASE_SECRET_KEY` | Secret/service-role key (server-only) |
| `ADMIN_PASSWORD` | Password used to create the admin account the first time Supabase is empty |
| `REQUIRE_SUPABASE` | `true` in production (set in `render.yaml`): the service refuses to start unless both Supabase variables exist — no silent SQLite fallback |
| `PYTHON_VERSION` | `3.14.10` — matches `runtime.txt` and CI |
| `DEMO_MODE` | `true` = fictional test submissions only (keep it on until the club approves real ones) |
| `DATABASE_PATH` | Local SQLite file — ignored in production once Supabase is set |

Verify what's live any time at `https://<your-site>/api/status`
(it returns only `{"demo_mode": ..., "database": "supabase"}` — no secrets).

## 2. Day-to-day tasks

### Reviewing registrations and messages
1. Go to `<your-site>/admin` and sign in (username `owner`).
2. **Submissions** tab shows sign-ups and messages, newest first. Totals are
   at the top.
3. **Delete** removes a single record after a confirmation prompt. Use it for
   spam, duplicates, test entries, and privacy deletion requests.
4. **Export CSV** downloads everything (contains personal information —
   save it somewhere private, never commit it to GitHub).
5. **Activity** tab shows who did what (logins, edits, deletions, exports) —
   it never stores message contents.

Privacy requests (access/correction/deletion) come to
`uwobc@outlook.com`. Verify the requester's email matches the record, then
delete/correct the row in the dashboard. Aim to respond within 10 business
days, per the Privacy Policy.

### Managing events
**Events** tab → *Add Event* / *Edit* / *Delete* (with confirmation). Changes
appear on the public calendar immediately. Dates use `YYYY-MM-DD`; times are
free text like `5:00 PM`.

### Changing the admin password
Locally or via Render's shell if available:
`python app.py --reset-admin-password` (minimum 12 characters). This revokes
all existing sessions. If you can't run a shell, delete the admin row in
Supabase **Table Editor → admins**, restart the Render service, and it will
be recreated from `ADMIN_PASSWORD`.

## 3. Backups and recovery

**Regular backup (do this at least once per semester):**
1. Dashboard → **Export CSV** (covers memberships + messages). Save the file
   in the club's private drive/folder — never in GitHub.
2. Optionally, in Supabase **Table Editor**, export `events` and
   `board_members` as CSV the same way.

**Restore after data loss:** re-run `supabase_setup.sql` in the Supabase SQL
Editor (idempotent — recreates anything missing without deleting rows), then
re-import CSVs via Table Editor → *Insert → Import data*. Recreate events
from the dashboard.

**Complete database backup (beyond CSVs):** CSV exports cover memberships
and messages only. For a full backup (all tables incl. events, admins,
sessions, and logs), run `pg_dump` from a trusted machine with PostgreSQL
tools installed:

```bash
pg_dump "<SUPABASE_CONNECTION_URI>" --no-owner --no-privileges -f badminton-backup.sql
```

Get the connection URI from Supabase **Settings → Database** (treat it like a
password), store the dump encrypted in private club storage — **never commit
it to GitHub** — and take one before migrations, credential rotations, and
leadership transfers. To restore: run `supabase_setup.sql` on the target
project, then `psql "<TARGET_URI>" < badminton-backup.sql`, point Render's
env vars at the target, redeploy, and verify `/api/status` plus row counts.

**Rollback (if a deploy misbehaves):** in Render's Deploys tab, redeploy the
previous commit — or simply change the start command back to
`python app.py --host 0.0.0.0 --port $PORT` and redeploy. `app.py` (the
`http.server` path) is unchanged and fully functional, and database changes
from recent work are additive tables the old code ignores, so rollback
needs no database changes and loses no records. Preview future server
changes first on GitHub Actions (`.github/workflows/gunicorn-smoke.yml`) or
on a separate Render service with `DEMO_MODE=true`, a preview-only admin
password, and **no Supabase variables** (isolated ephemeral database) —
never preview against the live database or live credentials (see README).

**If Render is unavailable:** the code is on GitHub; create a new Web Service
from the same repo/`render.yaml`, copy the environment variables across, and
deploy. Data is safe in Supabase.

**If Supabase is unavailable/paused:** free projects pause after ~7 days
without database activity. Restore it from the Supabase dashboard; the site
then recovers on its own. Until then the API returns a clear 503 and the
server refuses to start — by design there is **no** fallback to temporary
storage, so no submissions are silently lost into a throwaway file.

**If a secret key may have leaked:** generate a new secret key in Supabase
(**Settings → API**), update `SUPABASE_SECRET_KEY` in Render, restart the
service, and confirm `/api/status` still reports `supabase`. Do the same
rotation for `ADMIN_PASSWORD` if the admin password may be known.

## 4. Transferring leadership (handover checklist)

Do these steps **together in one sitting** with the outgoing president:

- [ ] **GitHub:** add the new president as owner/admin of the repository (or
      transfer repository ownership); remove personal access that is no
      longer needed. Confirm they can clone it and run
      `python -m unittest test_app` locally (the full suite — currently
      145 tests — should pass, with 1 Gunicorn-only test skipped on
      Windows; it runs on Linux in GitHub Actions).
- [ ] **Render:** invite the new president to the team/service (or transfer
      the service); confirm they can see Environment settings and restart.
- [ ] **Supabase:** invite the new president to the project/organization as
      Owner; remove departed officers.
- [ ] **Rotate every credential** (assume old ones may be shared):
      new `ADMIN_PASSWORD` (≥12 characters, via `--reset-admin-password` or
      the Table Editor method above), new Supabase secret key in Render env,
      and new passwords for the GitHub/Render/Supabase accounts themselves.
      Store them in the new president's password manager — never in email.
- [ ] **Club email:** confirm access to `uwobc@outlook.com` has been handed
      over (this is the address in the Privacy Policy and footer).
- [ ] **Verify:** sign in at `/admin`, submit a flagged fictional
      test (`DEMO_MODE=true`), restart the Render service, and confirm the
      test row survived (see README persistence test). Clean up the test row.
- [ ] **Records:** hand over the latest CSV export and this guide; agree who
      keeps backups going forward.

## 5. Free-tier limitations to plan around

- **Render free web service:** sleeps after ~15 minutes idle (first visit is
  slow); the filesystem is ephemeral — **all real data must stay in
  Supabase**, which is how the app is built. No paid disk is configured.
- **Supabase free project:** pauses after 7 days without activity; restore
  from the dashboard. Database size/egress limits are generous for a club.
- **Production server:** Render runs **Gunicorn** (`wsgi:application`,
  1 worker × 8 threads on the free instance) on **Python 3.14.10** — pinned
  in `runtime.txt`, `render.yaml` (`PYTHON_VERSION`), and GitHub Actions, so
  CI tests the exact production interpreter. `HEAD` requests are fully
  supported (same auth/headers as `GET`, empty body). The standard-library
  `http.server` path (`python app.py`) remains for local Windows testing
  and management commands only. Gunicorn requires Linux — it cannot run on
  Windows, so preview server changes on Render or a Linux machine.
- **Mandatory Supabase in production:** `REQUIRE_SUPABASE=true` (in
  `render.yaml`) makes the service refuse to start unless both
  `SUPABASE_URL` and `SUPABASE_SECRET_KEY` are set — it can never silently
  fall back to the ephemeral SQLite file. Local Windows testing leaves the
  variable unset and keeps using SQLite.
- **In-memory vs database counters:** rate limits and login lockouts are
  stored in Supabase, so they survive restarts, and they are enforced
  **atomically** via the Postgres functions created by
  `supabase_migration_atomic_limits.sql` (advisory-lock serialized;
  concurrent requests cannot slip past a limit). If a future project is
  missing those functions, limiter endpoints return a loud 503 with a
  migration hint — run the SQL file in the Supabase SQL Editor before
  deploying code that uses them.

## 6. Semesterly maintenance checklist

- [ ] Export a fresh CSV backup; store privately.
- [ ] Review submissions: delete resolved messages and inactive members per
      the Privacy Policy retention terms (messages ≤12 months; memberships
      through the following semester after last activity).
- [ ] Confirm events calendar dates for the coming semester.
- [ ] Rotate the admin password if officers changed.
- [ ] Run the test suite after any code change:
      `python -m unittest test_app` (all green before committing).
- [ ] Check `/api/status` after every deploy.

## 7. Who to contact

- **Privacy/deletion requests:** `uwobc@outlook.com`
- **Venue/operations questions:** club president (see Executive Board on the
  site) and the club's faculty advisor.

*Last reviewed: December 2026. Keep this file in the repository — it contains
no secrets.*
