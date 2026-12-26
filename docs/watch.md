# Watching your logs

`watch.py` keeps reading your own Supabase, Vercel, Stripe and GitHub logs while it runs, every five minutes by default, through the same read-only CLI commands as `collect.py`. It runs the hunt's rules over the last day or more, tells you once about each new hit at or above a level, and shows the hits on a dashboard in your browser, with the hours it read and the hours it could not.

It runs on your own computer, with nothing to host and nothing to pay. It needs Python 3.9 or later, and the CLIs of the providers you read (`supabase`, `vercel`, `stripe`, `gh`), signed in as you; they keep their own logins, and the watcher never reads, prints or stores a token.

## Start it

From a terminal, the first time, so it can show you what it will run and ask:

```
python3 skills/stillopen/scripts/watch.py --dir ~/stillopen-watch \
    --supabase-ref abcdefghijklmnopqrst --supabase-plan pro \
    --vercel-project web --vercel-activity --vercel-plan hobby \
    --stripe --stripe-live --stripe-activity \
    --github-repo acme/web \
    --config hunt.config.json
```

It prints every command it will run and asks once; the answer holds until you change the sources. Then it opens the dashboard and reads every five minutes until you stop it with Ctrl+C. The first read goes back a day (`--first-hours`) and only shows what it finds: alerts start with the next new hit, so a first start does not bring a day of old alerts at once.

On Windows, to run it without a console window once it is approved, start it with `pyw` (Python's windowless launcher) in place of `python3`; what it would print goes to `watch.log` in its folder. To start it when you sign in, put a shortcut to that command in your Startup folder (Win+R, `shell:startup`).

| Option | What it does |
|---|---|
| `--every MIN` | Minutes between reads (5) |
| `--alert LEVEL` | The lowest level that alerts (high) |
| `--first-hours H` | How far back the first read goes (24) |
| `--keep-days D` | Days of raw logs kept, then deleted (7) |
| `--config FILE` | A [hunt.config.json](hunt.md#placeholders-exclusions-and-thresholds), so the rules that need your addresses, origins or prices run |
| `--supabase-plan`, `--vercel-plan` | Your plans, so the dashboard knows how long each provider keeps logs |
| `--port N`, `--no-browser` | The dashboard's port on 127.0.0.1 (any free one) and whether to open it |
| `--once` | Read and hunt once, then stop: for a scheduled task |

## What it reads, and what it cannot

It reads what each provider still keeps when it asks, and nothing else.

| Provider | Kept |
|---|---|
| Supabase | 1 day on Free, 7 on Pro, 28 on Team, 90 on Enterprise |
| Vercel request logs | 1 hour on Hobby, 1 day on Pro, 3 on Enterprise, 30 with Observability Plus |
| Stripe events and activity | 30 days |
| GitHub repository events | 30 days, at most 300 |

While the watcher is stopped, or the computer is asleep or off, nothing is read. When it starts again it asks each provider from where it stopped, five minutes back to overlap, and the dashboard names the hours the provider may already have dropped: on Vercel's Hobby plan, a laptop closed for the night leaves the night's request logs unread, and the dashboard says which hours. Without `--supabase-plan` and `--vercel-plan` it assumes the shortest retention and says so. A quiet dashboard means nothing fired in the hours it could read.

A read that fails (a CLI signed out, a rate limit) is shown with its reason, and the other providers are still read; the failed one asks again from the same place next time. A provider's two logs (Stripe events and activity, Vercel requests and activity) are read apart, so one that fails does not hold up or skip the other. A read that stops early is shown as partial and asks from the same place again for up to an hour, then moves on. Each read is saved beside the earlier ones, never over them. `--once` exits 1 when a read failed, and prints why.

## The dashboard

The dashboard listens on 127.0.0.1 only, at a link with a random secret that the watcher prints when it starts, and refuses any request whose host is not 127.0.0.1 or localhost, so another site open in your browser cannot read it or change it. It shows:

- for each log, when it was last read, the newest record, how long the provider keeps it, and any hours it may have dropped, failed reads and partial reads;
- the hits in the recent window, newest first, each with a button to mute its rule;
- the muted rules, and the recent reads with their events, hits, new hits and failures.

It refreshes every minute. A muted rule still runs and its hits still show; it just stops alerting.

## Alerts

A new hit at or above `--alert` that is not muted brings one desktop notification a read, naming the rules: Windows' own notifications, `osascript` on macOS and `notify-send` on Linux. A hit is known by its rule, its first moment, its group and its first event, so the same hit is never told twice, even as it grows. A notification names rules by their ids and titles, never values from your logs, and its text is never parsed by a shell or a script: on Windows and macOS the script that shows it reads the text from the environment, and `notify-send` takes it as plain arguments.

## What it keeps

In the folder you give it: `logs/` (each read's output, as the CLI printed it, secrets included, deleted after `--keep-days`), `watch.json` (the approval, where each read stopped, every read and what it covered, the hits already told, muted rules and recent reads), `last-hunt.json` (the latest hunt) and, under `pyw`, `watch.log`. A `.gitignore` keeps the folder out of git. Nothing is sent anywhere but to the providers' own CLIs.
