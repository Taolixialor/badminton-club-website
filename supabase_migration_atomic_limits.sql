-- ===========================================================================
-- supabase_migration_atomic_limits.sql
-- Badminton Club UW-Oshkosh -- atomic rate-limit / login-lockout functions
-- ===========================================================================
-- WHEN TO RUN
--   Run this ONCE in the Supabase SQL Editor BEFORE deploying the code that
--   calls these RPCs (database-backed atomic limits). Requires the tables
--   from supabase_setup.sql / supabase_migration_security.sql to exist.
--   Fresh projects: supabase_setup.sql already includes these functions.
--
-- WHAT IT DOES
--   Creates two Postgres functions that make check-and-record atomic:
--     * rate_limit_allow(p_key, p_max, p_window_seconds) -> boolean
--         Purges expired hits, returns false if already at/over the limit,
--         otherwise records a hit and returns true.
--     * record_login_attempt(p_key, p_max, p_lockout_seconds) -> boolean
--         Returns true if already locked (records nothing); otherwise
--         records the attempt and returns false. The login handler calls
--         this BEFORE verifying the password, so parallel guesses cannot
--         all pass the lockout check first.
--   Both serialize per key with pg_advisory_xact_lock, so concurrent
--   requests/workers cannot race past the limits.
--
-- SAFETY
--   Idempotent (CREATE OR REPLACE). It does not modify or delete any
--   existing rows. EXECUTE is revoked from PUBLIC/anon/authenticated and
--   granted only to service_role (the Python server).
-- ===========================================================================

create or replace function public.rate_limit_allow(
    p_key text, p_max int, p_window_seconds int
) returns boolean
language plpgsql
set search_path = public, pg_temp
as $$
declare
    v_count int;
    v_cutoff timestamptz := now() - make_interval(secs => p_window_seconds);
begin
    perform pg_advisory_xact_lock(hashtextextended(p_key, 0));
    delete from public.rate_limit_hits where hit_at <= v_cutoff;
    select count(*) into v_count
      from public.rate_limit_hits
     where limiter_key = p_key and hit_at > v_cutoff;
    if v_count >= p_max then
        return false;
    end if;
    insert into public.rate_limit_hits (limiter_key, hit_at) values (p_key, now());
    return true;
end;
$$;

create or replace function public.record_login_attempt(
    p_key text, p_max int, p_lockout_seconds int
) returns boolean
language plpgsql
set search_path = public, pg_temp
as $$
declare
    v_count int;
    v_cutoff timestamptz := now() - make_interval(secs => p_lockout_seconds);
begin
    perform pg_advisory_xact_lock(hashtextextended(p_key, 0));
    delete from public.login_attempts where attempted_at <= v_cutoff;
    select count(*) into v_count
      from public.login_attempts
     where limiter_key = p_key and attempted_at > v_cutoff;
    if v_count >= p_max then
        return true;  -- already locked: block without recording
    end if;
    insert into public.login_attempts (limiter_key, attempted_at) values (p_key, now());
    return false;
end;
$$;

revoke execute on function public.rate_limit_allow(text, int, int)
    from public, anon, authenticated;
revoke execute on function public.record_login_attempt(text, int, int)
    from public, anon, authenticated;

grant execute on function public.rate_limit_allow(text, int, int)
    to service_role;
grant execute on function public.record_login_attempt(text, int, int)
    to service_role;
