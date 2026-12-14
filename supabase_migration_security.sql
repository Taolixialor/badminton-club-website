-- ===========================================================================
-- supabase_migration_security.sql
-- Badminton Club UW-Oshkosh -- incremental migration (existing projects)
-- ===========================================================================
-- WHEN TO RUN
--   Run this ONCE in the Supabase SQL Editor BEFORE deploying the code that
--   adds database-backed rate limiting, persistent login lockout, and the
--   admin activity log. (Fresh projects should just run supabase_setup.sql,
--   which already includes these tables.)
--
-- WHAT IT DOES
--   Adds three tables -- rate_limit_hits, login_attempts, and
--   admin_activity_log -- with indexes, Row Level Security enabled, no
--   public policies, privileges revoked from anon/authenticated, and full
--   access granted only to service_role (used server-side by the app).
--
-- SAFETY
--   Idempotent (IF NOT EXISTS): safe to re-run. It does not modify or delete
--   any existing data in memberships/messages/events/admins/sessions.
-- ===========================================================================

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

create table if not exists public.admin_activity_log (
    id             bigint generated always as identity primary key,
    admin_username text not null,
    action         text not null,
    target         text,
    created_at     timestamptz not null default now()
);
create index if not exists admin_activity_log_created_at_idx
    on public.admin_activity_log (created_at desc);

alter table public.rate_limit_hits    enable row level security;
alter table public.login_attempts     enable row level security;
alter table public.admin_activity_log enable row level security;

revoke all on public.rate_limit_hits, public.login_attempts,
             public.admin_activity_log
    from anon, authenticated;

grant all on public.rate_limit_hits, public.login_attempts,
             public.admin_activity_log
    to service_role;

grant usage, select on all sequences in schema public to service_role;
