-- ===========================================================================
-- supabase_setup.sql
-- Badminton Club UW-Oshkosh -- Supabase (PostgreSQL) schema setup
-- ===========================================================================
-- HOW TO RUN
--   1. Open your Supabase project (https://supabase.com/dashboard).
--   2. Go to SQL Editor -> New query.
--   3. Paste this entire file and click Run.
--   4. Verify in Table Editor that all seven tables exist.
--
-- This script is idempotent: tables and indexes are created only if missing,
-- and Row Level Security is (re)enabled. Re-running it is safe and will not
-- delete existing rows. It does NOT create policies, which is intentional
-- (see "Security model" below).
--
-- SECURITY MODEL
--   * Row Level Security (RLS) is ENABLED on every table.
--   * No policies are created for the `anon` or `authenticated` roles, so
--     with RLS enabled they are denied all access (RLS default-deny).
--   * The Python server uses the secret/service-role key (SUPABASE_SECRET_KEY),
--     which bypasses RLS in Supabase. That key exists only in the server's
--     environment variables -- never in frontend code, Git, logs, or API
--     responses. This is the ONLY way the application accesses the database.
--   * Public visitors only ever talk to the Python server; they never query
--     Supabase directly.
-- ===========================================================================

-- ---------------------------------------------------------------------------
-- memberships: club membership registrations (private)
-- ---------------------------------------------------------------------------
create table if not exists public.memberships (
    id          bigint generated always as identity primary key,
    name        text not null check (char_length(name) between 2 and 120),
    email       text not null check (email ~ '^[^@\s]+@[^@\s]+\.[^@\s]+$'),
    role        text not null check (role in (
                    'UWO Student', 'Professor / Faculty', 'Staff', 'Community Member')),
    skill_level text not null check (skill_level in (
                    'Beginner', 'Intermediate', 'Advanced', 'Competitive')),
    created_at  timestamptz not null default now()
);

-- Case-insensitive unique email (app stores emails lower-cased).
create unique index if not exists memberships_email_lower_idx
    on public.memberships (lower(email));
create index if not exists memberships_created_at_idx
    on public.memberships (created_at desc);

-- ---------------------------------------------------------------------------
-- messages: contact-form messages (private)
-- ---------------------------------------------------------------------------
create table if not exists public.messages (
    id         bigint generated always as identity primary key,
    name       text not null check (char_length(name) between 2 and 120),
    email      text not null check (email ~ '^[^@\s]+@[^@\s]+\.[^@\s]+$'),
    subject    text not null check (subject in (
                   'General Inquiry', 'Membership Question', 'Event / Tournament', 'Other')),
    message    text not null check (char_length(message) between 1 and 5000),
    created_at timestamptz not null default now()
);

create index if not exists messages_created_at_idx
    on public.messages (created_at desc);

-- ---------------------------------------------------------------------------
-- events: badminton sessions shown on the public calendar
-- (read publicly ONLY through the Python server; not open to direct API use)
-- ---------------------------------------------------------------------------
create table if not exists public.events (
    id          bigint generated always as identity primary key,
    name        text not null check (char_length(name) > 0),
    event_date  date not null,
    start_time  text not null check (char_length(start_time) > 0),
    end_time    text,
    location    text,
    description text,
    created_at  timestamptz not null default now()
);

create index if not exists events_event_date_idx
    on public.events (event_date asc);

-- ---------------------------------------------------------------------------
-- board_members: executive board displayed on the website
-- ---------------------------------------------------------------------------
create table if not exists public.board_members (
    id    bigint generated always as identity primary key,
    name  text not null,
    role  text not null,
    email text,
    bio   text,
    photo text
);

-- ---------------------------------------------------------------------------
-- club_info: editable key/value club settings
-- ---------------------------------------------------------------------------
create table if not exists public.club_info (
    key   text primary key,
    value text
);

-- ---------------------------------------------------------------------------
-- admins: administrator accounts (password hashes only, never plaintext)
-- ---------------------------------------------------------------------------
create table if not exists public.admins (
    id            bigint generated always as identity primary key,
    username      text not null unique,
    password_hash text not null,
    salt          text not null,
    created_at    timestamptz not null default now()
);

-- ---------------------------------------------------------------------------
-- sessions: administrator login sessions (token stored HASHED, never raw)
-- ---------------------------------------------------------------------------
create table if not exists public.sessions (
    token_hash text primary key,
    admin_id   bigint not null references public.admins (id) on delete cascade,
    expires_at timestamptz not null,
    created_at timestamptz not null default now()
);

create index if not exists sessions_admin_id_idx
    on public.sessions (admin_id);
create index if not exists sessions_expires_at_idx
    on public.sessions (expires_at);

-- ---------------------------------------------------------------------------
-- rate_limit_hits / login_attempts: persistent abuse protection counters
-- (stored in the database so limits and lockouts survive app restarts)
-- ---------------------------------------------------------------------------
create table if not exists public.rate_limit_hits (
    id          bigint generated always as identity primary key,
    limiter_key text not null,
    hit_at      timestamptz not null default now()
);
create index if not exists rate_limit_hits_key_time_idx
    on public.rate_limit_hits (limiter_key, hit_at);

create table if not exists public.login_attempts (
    id           bigint generated always as identity primary key,
    limiter_key  text not null,
    attempted_at timestamptz not null default now()
);
create index if not exists login_attempts_key_time_idx
    on public.login_attempts (limiter_key, attempted_at);

-- ---------------------------------------------------------------------------
-- admin_activity_log: audit trail of administrator actions
-- (actions/targets only -- never submission contents)
-- ---------------------------------------------------------------------------
create table if not exists public.admin_activity_log (
    id             bigint generated always as identity primary key,
    admin_username text not null,
    action         text not null,
    target         text,
    created_at     timestamptz not null default now()
);
create index if not exists admin_activity_log_created_at_idx
    on public.admin_activity_log (created_at desc);

-- ---------------------------------------------------------------------------
-- Row Level Security: enable on every table, create NO permissive policies.
-- With RLS enabled and no policies, the `anon` and `authenticated` roles are
-- denied all access. Only the secret/service-role key used by the Python
-- server (which bypasses RLS) can read or write these tables.
-- ---------------------------------------------------------------------------
alter table public.memberships        enable row level security;
alter table public.messages           enable row level security;
alter table public.events             enable row level security;
alter table public.board_members      enable row level security;
alter table public.club_info          enable row level security;
alter table public.admins             enable row level security;
alter table public.sessions           enable row level security;
alter table public.rate_limit_hits    enable row level security;
alter table public.login_attempts     enable row level security;
alter table public.admin_activity_log enable row level security;

-- Defense in depth: strip any default table privileges from the public API
-- roles, and explicitly grant full access to the server's service role.
revoke all on public.memberships, public.messages, public.events,
             public.board_members, public.club_info, public.admins,
             public.sessions, public.rate_limit_hits, public.login_attempts,
             public.admin_activity_log
    from anon, authenticated;

grant all on public.memberships, public.messages, public.events,
             public.board_members, public.club_info, public.admins,
             public.sessions, public.rate_limit_hits, public.login_attempts,
             public.admin_activity_log
    to service_role;

grant usage, select on all sequences in schema public to service_role;
