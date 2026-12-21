-- Supabase RLS audit: read-only. It reads the system catalogs and changes nothing.
-- Paste it into the Supabase SQL editor (or run it with psql) and read the rows it returns.
-- No rows means none of the checks found a problem in the schemas listed below.
-- https://github.com/devinium-dev/supabase-rls-audit

with exposed(schema_name) as (
  -- The schemas your Data API exposes. Supabase exposes public by default;
  -- add any others listed under Settings > API > Exposed schemas.
  values ('public')
),
tables as (
  select c.oid, n.nspname as schema_name, c.relname as table_name,
         c.relrowsecurity as rls_on
  from pg_class c
  join pg_namespace n on n.oid = c.relnamespace
  join exposed e on e.schema_name = n.nspname
  where c.relkind in ('r', 'p')
),
findings as (
  -- 1. RLS off on a table the anon or authenticated role can reach.
  select 'high' as severity,
         'RLS off, readable or writable through the API' as finding,
         t.schema_name || '.' || t.table_name as object,
         concat_ws(', ',
           case when has_table_privilege('anon', t.oid, 'SELECT') then 'anon can SELECT' end,
           case when has_table_privilege('anon', t.oid, 'INSERT,UPDATE,DELETE') then 'anon can write' end,
           case when has_table_privilege('authenticated', t.oid, 'SELECT') then 'authenticated can SELECT' end,
           case when has_table_privilege('authenticated', t.oid, 'INSERT,UPDATE,DELETE') then 'authenticated can write' end
         ) as detail
  from tables t
  where not t.rls_on
    and (has_table_privilege('anon', t.oid, 'SELECT,INSERT,UPDATE,DELETE')
      or has_table_privilege('authenticated', t.oid, 'SELECT,INSERT,UPDATE,DELETE'))

  union all
  -- 2. A policy that lets anyone through: USING (true) or WITH CHECK (true) for anon or public.
  select 'high',
         'Policy allows every row to anon or public',
         p.schemaname || '.' || p.tablename,
         'policy "' || p.policyname || '" for ' || p.cmd || ' to ' || array_to_string(p.roles, ', ')
  from pg_policies p
  join exposed e on e.schema_name = p.schemaname
  where p.permissive = 'PERMISSIVE'
    and (p.roles && array['anon', 'public']::name[])
    and (btrim(coalesce(p.qual, '')) in ('true', '(true)')
      or btrim(coalesce(p.with_check, '')) in ('true', '(true)'))

  union all
  -- 3. A view that runs as its owner, so it skips the RLS on the tables under it.
  select 'high',
         'View bypasses RLS (no security_invoker)',
         n.nspname || '.' || c.relname,
         case when has_table_privilege('anon', c.oid, 'SELECT') then 'anon can SELECT'
              when has_table_privilege('authenticated', c.oid, 'SELECT') then 'authenticated can SELECT'
              else 'not granted to anon or authenticated' end
  from pg_class c
  join pg_namespace n on n.oid = c.relnamespace
  join exposed e on e.schema_name = n.nspname
  where c.relkind in ('v', 'm')
    and not exists (
      select 1 from unnest(coalesce(c.reloptions, '{}')) o
      where o ~* '^security_invoker=(true|on|yes|1)$')
    and (has_table_privilege('anon', c.oid, 'SELECT')
      or has_table_privilege('authenticated', c.oid, 'SELECT'))

  union all
  -- 4. A SECURITY DEFINER function anon can call through RPC; it runs with its owner's rights.
  select 'medium',
         'SECURITY DEFINER function callable by anon',
         n.nspname || '.' || p.proname || '(' || pg_get_function_identity_arguments(p.oid) || ')',
         'runs as ' || pg_get_userbyid(p.proowner) || '; check it filters by auth.uid() itself'
  from pg_proc p
  join pg_namespace n on n.oid = p.pronamespace
  join exposed e on e.schema_name = n.nspname
  where p.prosecdef
    and p.prokind = 'f'
    and has_function_privilege('anon', p.oid, 'EXECUTE')

  union all
  -- 5. RLS on but no policy at all: nobody but the service role sees anything. Often a bug, never a leak.
  select 'low',
         'RLS on with no policies (table is closed to the API)',
         t.schema_name || '.' || t.table_name,
         'add a policy, or ignore if only the service role should use it'
  from tables t
  where t.rls_on
    and not exists (select 1 from pg_policy pol where pol.polrelid = t.oid)
)
select severity, finding, object, detail
from findings
order by case severity when 'high' then 1 when 'medium' then 2 else 3 end, finding, object;
