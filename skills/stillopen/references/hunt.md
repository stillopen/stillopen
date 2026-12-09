# Hunting the logs

The audit finds holes. The hunt asks whether anyone has already used them. It runs Sigma rules over the app's own logs and builds a timeline:
- the rule of every check;
- a pack of 148 hunt rules, a folder for each log source (Supabase's seven, web requests, Vercel activity, Stripe events and activity, GitHub, and chains);
- any rules the user adds.

It reads local files only. The full guide is `docs/hunt.md` in the stillopen repository; this page is what you need to run it.

## When to offer it

After the audit's own steps, offer the hunt when the user has logs:
- Supabase auth, auth audit, API gateway, database, pooler, storage and edge function logs;
- Vercel request logs and the Vercel activity log;
- Stripe events and the Stripe activity log;
- a GitHub repository's events, deploy keys, webhooks, Actions secrets and workflow runs;
- nginx or Apache access logs;
- the app's JSON logs.

Logs hold personal data, so ask before reading them, and keep them out of the repository.

## Getting the logs

**The user's own exports.** Put the files under one folder. A subfolder named after its source is read as that source: `supabase-auth/`, `supabase-auth-audit/`, `supabase-api/`, `supabase-postgres/`, `supabase-pooler/`, `supabase-storage/`, `supabase-functions/`, `vercel-requests/`, `vercel-activity/`, `stripe-events/`, `stripe-activity/`, `github-events/`, `webserver/` or `app/`. Other files are recognised from their first records. `.gz` files are read as they are.

**Or collect.py.** It drives the vendors' own CLIs with read-only commands. It prints every command, the time window and where the files go, then asks. Show the user that plan and run it only after a yes:

```
python3 "SKILL_DIR/scripts/collect.py" --out .stillopen/logs --days 7 --supabase-ref <ref> --vercel-project <name> --vercel-activity --stripe --stripe-activity --stripe-live --github-repo <owner>/<repo>
```

- Leave out the providers the user did not agree to. `--supabase-services auth,edge,postgres` reads only the Supabase services named (all eight by default).
- Without a terminal, collect.py needs `--yes`. Pass it only after the user has seen the plan and agreed.
- Credentials stay with each CLI.
- It saves each provider's output as the CLI printed it, secrets included (a password in a logged SQL statement, a signed link's token), in `.stillopen/logs/<source>/`. That is the evidence the hunt reads; `hunt.json`, the timelines, the terminal output and the report are redacted, these files are not. Its plan says so before it asks: tell the user too, before asking.
- The logs folder gets a `.gitignore` of `*`, which keeps it out of git, not out of backups or sync. When the audit is done, offer to delete `.stillopen/logs/`. The hunt's own output in `.stillopen/hunt/` has its secrets hidden but still holds addresses and emails from the logs.

## Running the hunt

```
python3 "SKILL_DIR/scripts/hunt.py" .stillopen/logs --out .stillopen/hunt --quiet
```

- `--config FILE` sets placeholder values (the app's own hosts, for example), exclusions and thresholds.
- `--rules DIR` adds the user's own Sigma rules.
- `--from` and `--to` limit the window.
- Exit codes: 0 done, 1 bad input or config, 2 a hit at or above `--fail-on`.

- `--workers N` reads with several processes (default up to 4); the result is the same.
- `--profile` sets the timeline's columns (`minimal`, `standard`, `verbose`, `all`, `timesketch`).
- `--include-tag`, `--exclude-tag`, `--include-rule`, `--exclude-rule` and `--status` choose the rules;
  `hunt.py rules` lists what they keep.

It writes `hunt.json`, `timeline.csv` and `timeline.jsonl`. Pass `--hunt .stillopen/hunt/hunt.json` to `audit.py`. Each problem whose rule took part then says whether the logs show signs of it, and the hits get their own section in the report. Emails and names become person-1, person-2 unless the user asks for `--raw-report`.

## Reading the result

Start from the results summary at the end of the output: hits by level, the top rules, the busiest days,
the addresses, accounts and user agents seen most, and the ATT&CK tactics. To follow a lead:
- `hunt.py pivot hunt.json --min-level high` lists the values behind the serious hits;
- `hunt.py search LOGS --field client_ip=ADDRESS` (or `--keyword`) shows everything else that value did;
- `hunt.py logins LOGS` shows who signed in from where, and which addresses were refused most;
- `hunt.py metrics LOGS` shows what the logs hold, and which fields a rule needed that no event had.

- A hit is a lead, not proof. Show the user the events it rests on and what would explain them innocently. The rules list their own false positives.
- No hits means none of these rules matched in the window read. It does not mean nobody tried.
- Say which sources were read and the window covered. collect.py records the window it actually got in `collect.json`.
