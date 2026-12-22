"""CI verification of supabase_migration_atomic_limits.sql on real PostgreSQL.

Runs in GitHub Actions against an isolated postgres service container (never
the live Supabase project). Checks, in order:

  1. the migration applies cleanly and is idempotent (applied twice)
  2. pre-existing rows in rate_limit_hits / login_attempts are preserved
  3. EXECUTE is denied for anon and authenticated, granted to service_role
  4. both functions carry a pinned search_path (public, pg_temp)
  5. a direct call as the anon role is rejected (permission denied)
  6. a 20-way concurrent rate_limit_allow(key, 5) burst allows exactly 5
  7. a 12-way concurrent record_login_attempt(key, 5) burst records exactly 5
  8. a success-triggered reset racing a concurrent failure leaves a
     consistent counter (0 or 1 rows), and the lockout still bites once the
     budget is exhausted (no bypass without a successful login)

Environment: PGHOST/PGPORT/PGUSER/PGPASSWORD/PGDATABASE (set by the workflow).
Exits non-zero on any failed check.
"""
import os
import threading
from pathlib import Path

import pg8000.native

MIGRATION = (Path(__file__).resolve().parent.parent
             / "supabase_migration_atomic_limits.sql").read_text(encoding="utf-8")

failures = []


def check(label, ok, detail=""):
    print(f"{'PASS' if ok else 'FAIL'}  {label}" + (f"  [{detail}]" if detail else ""))
    if not ok:
        failures.append(label)


conn_kwargs = dict(
    user=os.environ["PGUSER"],
    password=os.environ.get("PGPASSWORD", ""),
    host=os.environ.get("PGHOST", "127.0.0.1"),
    port=int(os.environ.get("PGPORT", "5432")),
    database=os.environ["PGDATABASE"],
)
sup = pg8000.native.Connection(**conn_kwargs)

# -- Supabase-like roles (+ login roles) and the two counter tables ---------
sup.run("""
do $$ begin
  if not exists (select 1 from pg_roles where rolname='anon') then
    create role anon nologin; end if;
  if not exists (select 1 from pg_roles where rolname='authenticated') then
    create role authenticated nologin; end if;
  if not exists (select 1 from pg_roles where rolname='service_role') then
    create role service_role nologin; end if;
  if not exists (select 1 from pg_roles where rolname='rl_anon') then
    create role rl_anon login password 'anon-pw' in role anon; end if;
  if not exists (select 1 from pg_roles where rolname='rl_svc') then
    create role rl_svc login password 'svc-pw' in role service_role; end if;
end $$;
""")
sup.run("""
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
revoke all on public.rate_limit_hits, public.login_attempts
    from public, anon, authenticated;
grant all on public.rate_limit_hits, public.login_attempts to service_role;
""")

# -- rows that must survive the migration ------------------------------------
sup.run("insert into public.rate_limit_hits (limiter_key) values ('legacy-a'), ('legacy-b')")
sup.run("insert into public.login_attempts (limiter_key) values ('legacy-owner:1.2.3.4')")

# -- 1+2: idempotency + preservation ------------------------------------------
sup.run(MIGRATION)
sup.run(MIGRATION)
check("migration applies twice (idempotent)", True)
n = sup.run("select count(*) from public.rate_limit_hits where limiter_key like 'legacy-%'")[0][0]
check("existing rate_limit rows preserved", n == 2, str(n))
n = sup.run("select count(*) from public.login_attempts where limiter_key like 'legacy-%'")[0][0]
check("existing login_attempt rows preserved", n == 1, str(n))

# -- 3+4: permissions + pinned search_path ------------------------------------
for role, allowed in (("rl_anon", False), ("rl_svc", True)):
    got = sup.run(
        "select has_function_privilege(:r, 'public.rate_limit_allow(text,int,int)', 'execute'),"
        "       has_function_privilege(:r, 'public.record_login_attempt(text,int,int)', 'execute')",
        r=role)[0]
    check(f"{role} execute={'granted' if allowed else 'denied'} on both functions",
          got[0] is allowed and got[1] is allowed, f"{got[0]}/{got[1]}")
for row in sup.run("""
    select p.proname, p.proconfig from pg_proc p
    join pg_namespace n on n.oid = p.pronamespace
    where n.nspname='public'
      and p.proname in ('rate_limit_allow','record_login_attempt')"""):
    conf = row[1] or []
    check(f"{row[0]} search_path pinned",
          any(c.startswith("search_path=public, pg_temp") for c in conf), str(conf))

# -- 5: anon cannot call the RPC directly --------------------------------------
anon = pg8000.native.Connection(user="rl_anon", password="anon-pw",
                                host=conn_kwargs["host"], port=conn_kwargs["port"],
                                database=conn_kwargs["database"])
try:
    anon.run("select public.rate_limit_allow('x', 1, 60)")
    check("anon direct RPC call rejected", False, "call succeeded!")
except Exception as exc:
    check("anon direct RPC call rejected",
          "permission denied" in str(exc).lower(), "42501")
anon.close()

# -- 6+7: concurrent bursts honour the limits exactly --------------------------
svc_kwargs = dict(conn_kwargs)
svc_kwargs.update(user="rl_svc", password="svc-pw")
svc = [pg8000.native.Connection(**svc_kwargs) for _ in range(20)]
barrier = threading.Barrier(20)
results = [None] * 20


def burst(i):
    barrier.wait()
    results[i] = svc[i].run(
        "select public.rate_limit_allow('burst-key', 5, 60)")[0][0]


threads = [threading.Thread(target=burst, args=(i,)) for i in range(20)]
for t in threads:
    t.start()
for t in threads:
    t.join()
check("20-way concurrent rate burst: exactly 5 allowed",
      sum(1 for r in results if r) == 5, f"allowed={sum(1 for r in results if r)}")

barrier2 = threading.Barrier(12)
locked = [None] * 12


def attempt(i):
    barrier2.wait()
    locked[i] = svc[i].run(
        "select public.record_login_attempt('owner:9.9.9.9', 5, 900)")[0][0]


threads = [threading.Thread(target=attempt, args=(i,)) for i in range(12)]
for t in threads:
    t.start()
for t in threads:
    t.join()
check("12-way concurrent login burst: exactly 5 recorded, 7 locked",
      sum(1 for l in locked if not l) == 5 and sum(1 for l in locked if l) == 7,
      f"recorded={sum(1 for l in locked if not l)}")

# -- 8: reset race + no lockout bypass ------------------------------------------
c, c2 = svc[0], svc[1]
for _ in range(4):
    assert c.run("select public.record_login_attempt('race:1.1.1.1', 5, 900)")[0][0] is False
rb = threading.Barrier(2)
outcome = {}


def do_reset():
    rb.wait()
    c.run("delete from public.login_attempts where limiter_key='race:1.1.1.1'")
    outcome["reset"] = True


def do_fail():
    rb.wait()
    outcome["fail_locked"] = c2.run(
        "select public.record_login_attempt('race:1.1.1.1', 5, 900)")[0][0]


t1, t2 = threading.Thread(target=do_reset), threading.Thread(target=do_fail)
t1.start(); t2.start(); t1.join(); t2.join()
n = c.run("select count(*) from public.login_attempts where limiter_key='race:1.1.1.1'")[0][0]
check("reset+concurrent failure leaves consistent state (0 or 1 rows)",
      n in (0, 1), f"rows={n}")
while c.run("select count(*) from public.login_attempts where limiter_key='race:1.1.1.1'")[0][0] < 5:
    c.run("select public.record_login_attempt('race:1.1.1.1', 5, 900)")
still = c.run("select public.record_login_attempt('race:1.1.1.1', 5, 900)")[0][0]
check("lockout enforced after budget exhausted (no bypass)", still is True)

for conn in svc:
    conn.close()
sup.close()

if failures:
    raise SystemExit(f"FAILED CHECKS: {failures}")
print("ALL REAL-POSTGRES CHECKS PASSED")
