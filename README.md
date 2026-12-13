# Badminton Club UW-Oshkosh

A website and Python web application for the Badminton Club at UW-Oshkosh. The
site presents club information, an executive board, a photo gallery, and an
interactive events calendar, and it collects membership registrations and
contact messages through forms backed by a SQLite database.

## Organizational Problem

Before this project, the Badminton Club UW-Oshkosh relied on ad-hoc
spreadsheets, email chains, and social-media polls to manage its members and
schedule sessions. There was no central place for prospective members to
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
* SQLite database for memberships, messages, events, board members, and club
  information.
* Secure administrator authentication (hashed passwords, session tokens).
* Automated tests covering the database and HTTP API.

## Technologies Used

The application intentionally uses only the **Python standard library** and
plain HTML/CSS/JavaScript — no third-party frameworks or packages:

* `http.server` — HTTP server and request handling
* `sqlite3` — persistent relational database
* `json` — API request/response encoding
* `datetime` — automatic timestamps and session expiry
* `pathlib` — safe static-file resolution
* `secrets` — salts and session tokens
* `hashlib` / `hmac` — password hashing (PBKDF2-HMAC-SHA256) and comparison

## How to Download and Run

Requirements: **Python 3.8 or newer** (uses only the standard library).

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

## How to Access the Website Locally

Open a browser and visit:

* <http://127.0.0.1:8000/> — public homepage
* <http://127.0.0.1:8000/events.html> — events calendar
* <http://127.0.0.1:8000/submissions.html> — administrator dashboard (login required)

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

To test manually from a second browser or device on the same machine, run the
server with `--host 0.0.0.0`, then visit `http://<your-local-ip>:8000`.

## Known Limitations

* The server is a **classroom demonstration server**, not a production-ready
  internet server. It does not provide TLS, rate limiting for public
  endpoints, or hardened request handling.
* The SQLite database is a single local file; it does not support concurrent
  multi-server deployment.
* Session tokens are stored client-side in `sessionStorage` and passed as
  Bearer tokens; this is suitable for a local demo but a production system
  would use secure, HttpOnly cookies.
* Administrator login does not currently enforce account lockout on the
  server for repeated failures (the client shows a friendly error only).
* The executive board and club-info editing are exposed through the API and
  database but are not yet wired to an editor in the public dashboard.

## Security Notes

* The server refuses to serve private files through direct URLs: hidden
  entries (`.git`, `.env`), SQLite databases (`*.db`, `*.sqlite`), and Python
  source (`*.py`) all return `404 Not Found`.
* Only files with known web-asset extensions (`.html`, `.css`, `.js`, and
  image/font formats) are served as static content.
* Admin passwords are never hardcoded; they are salted PBKDF2 hashes, and
  session tokens are random, expiring values validated on every request.

## Project Structure

```
badminton-club-website/
├── app.py            # HTTP server, API routing, admin initialization
├── database.py       # SQLite schema, CRUD, validation, auth
├── test_app.py       # automated tests (unittest)
├── index.html        # public homepage
├── events.html       # events calendar
├── submissions.html  # administrator dashboard
├── README.md
├── .gitignore
├── *.png / *.jpg     # logos and photographs
```
