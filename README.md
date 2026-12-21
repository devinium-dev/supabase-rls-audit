# Supabase RLS audit

One read-only SQL query that lists the row level security gaps in a Supabase project. Paste it into the SQL editor, run it, and read the rows. No rows means it found nothing.

It reads the system catalogs only. It changes nothing, needs no extension and sends nothing anywhere.

## What it checks

| Severity | Finding | Why it matters |
|---|---|---|
| high | RLS off on a table `anon` or `authenticated` can reach | Anyone holding your anon key can read or write the whole table through the API |
| high | A policy with `USING (true)` or `WITH CHECK (true)` for `anon` or `public` | RLS is on, but the policy lets every row through |
| high | A view without `security_invoker` | The view runs as its owner and skips the RLS on the tables under it |
| medium | A `SECURITY DEFINER` function `anon` can call | It runs with its owner's rights through RPC, so it has to check `auth.uid()` itself |
| low | RLS on with no policies | Nothing reaches the table through the API. Often a forgotten policy, never a leak |

## How to run it

1. Open your project in Supabase, then SQL Editor, then New query.
2. Paste in [`rls-audit.sql`](rls-audit.sql) and press Run.
3. Fix the high rows first.

It checks the `public` schema. If you expose more schemas (Settings, API, Exposed schemas), add them to the `exposed` list at the top of the file.

From a terminal it works the same way: `psql "$DATABASE_URL" -f rls-audit.sql`.

## What it does not do

It cannot tell whether a policy is right, only whether one is missing or wide open. A policy such as `owner_id = owner_id` passes this audit and still lets everyone through. Read each policy against who should see the row.

## Tested

Against Postgres 16 with planted cases for each check: every planted problem was reported, and the safe cases (a table with a proper policy, a `security_invoker` view, an ordinary function, a table with no grants) were not.

## Part of a bigger checklist

This covers items 3 and 5 of the [Prototype-to-Production Readiness Checklist](https://github.com/devinium-dev/prototype-to-production-checklist). The web version is at [devinium.com](https://devinium.com/resources/prototype-to-production-checklist/?utm_source=github&utm_medium=referral&utm_campaign=reach-rls-audit).

## Who maintains this

[Devinium](https://devinium.com/?utm_source=github&utm_medium=referral&utm_campaign=reach-rls-audit), a Melbourne team that takes AI-built prototypes to production and keeps them running.

## Licence

MIT. Use it, change it, put it in your CI.
