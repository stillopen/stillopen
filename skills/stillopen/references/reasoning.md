# Reasoning notes

Some flaws need judgement rather than a pattern. For those checks (`kinds` includes `reasoning` in `checks/<ID>.md`), you trace the code and write what you found to `.stillopen/notes.json`. `audit.py` validates every note against the source before it joins the report.

Four checks work this way. Read each one's `checks/<ID>.md` for what to look for and the evidence it needs:

- **PW-001**, premium data sent to free users and hidden only in the UI;
- **PW-012**, the client and the server deciding "paid" in two different ways;
- **PRIV-006**, a privacy page that promises what the code does not do;
- **PRIV-007**, an age limit or a legal notice chosen by a display setting.

Each finding cites two ends, and both must be lines you have read. When an app has nothing for a check to look at (no paid plan, no privacy page, no age or notice by country), record the check as checked with no notes: that is a pass.

## How to work through PW-001

1. List every place the client hides content by plan: blur filters, opacity, overlays, classes named locked or blurred, early returns on the plan, and upgrade prompts drawn over data.
2. For each one, find the API route or server function that supplies that data.
3. Read the route. Does it leave out the premium fields for users who have not paid? Look for a plan check before the field is added, a separate query, or a server-side filter.
4. A finding needs both ends: the server line that sends the field to everyone, and the client line that hides it. If you cannot point at both, there is no finding.
5. When the app has no paid content, or every gate is decided on the server, record the check as checked with no notes. That is a pass.

## How to work through PW-012

1. Find the server's answer to "what has this person paid for": a function, a policy or a query that reads the plan together with a subscription status, a period or trial end, or a grace period, and can lower it.
2. Find where the screens decide: components, hooks and stores that set a paid flag, show a paid feature or hide an upgrade prompt.
3. A finding is a screen that decides from the plan column alone while the server's answer can differ. If a webhook keeps the column in step with the subscription, there is one answer, and no finding.
4. Also look, in apps with in-app purchases, for a buy button enabled again while a purchase is being confirmed, and a "restore purchases" helper that returns `false` both for none found and for a store that could not be reached.

## How to work through PRIV-006

1. Find the privacy page or policy in the repository, and list its factual statements: "only", "never", "hashed", "encrypted", "we do not", "deleted after", "you will be asked".
2. For each one, find the code that implements it.
3. A finding quotes the page's line and the line of code that contradicts it. Statements of intent and legal bases are not compared, and the finding never says whether the page meets a law.

## How to work through PRIV-007

1. Find the function, table or map that holds a minimum age, a helpline or a legal notice by country or region.
2. List its callers and what each passes in.
3. A finding is two callers that disagree: one passes a language, a locale, a currency or a format (`navigator.language`, `Accept-Language`, an i18n locale), another a country the app works out (an IP country header, a billing address, a country the person chose).

## The file

```json
{
  "checked": ["PW-001"],
  "notes": [
    {
      "check_id": "PW-001",
      "confidence": "high",
      "files": [
        {"path": "app/api/dashboard/route.ts", "line": 19, "expect": "forecast: latest?.body"},
        {"path": "components/ForecastCard.tsx", "line": 10, "expect": "blur(6px)"}
      ],
      "headline": "Free users can read the Pro forecast",
      "risk": "The weekly Pro forecast is sent to free accounts and only blurred on screen, so anyone signed in can read it.",
      "should": "The dashboard API leaves the forecast out of the response for free users.",
      "actually": "GET /api/dashboard returns the full Pro forecast to every signed-in user, and ForecastCard only blurs it with CSS.",
      "exploit_path": [
        "A free user signs in and opens the dashboard, where the forecast is blurred.",
        "GET /api/dashboard returns the full report body as forecast, whatever the plan.",
        "They read it in the network tab, or call the API with their own token.",
        "They read every week's Pro forecast without paying."
      ],
      "broken_step": 2,
      "impact": "The weekly Pro forecast, the product's main paid content, is free to anyone with an account.",
      "trace": [
        {"kind": "entry", "text": "The dashboard API answers every signed-in user", "path": "app/api/dashboard/route.ts", "line": 7, "expect": "if (!user)"},
        {"kind": "flaw", "text": "It sends the Pro forecast whatever the plan", "path": "app/api/dashboard/route.ts", "line": 19, "expect": "forecast: latest?.body"},
        {"kind": "missing", "text": "No plan check happens before the forecast is added", "searched": ["user.plan === \"pro\"", "requirePro()"]},
        {"kind": "flaw", "text": "The page only blurs it with CSS", "path": "components/ForecastCard.tsx", "line": 10, "expect": "blur(6px)"},
        {"kind": "impact", "text": "Anyone on the free plan can read it in the browser's network tab"}
      ],
      "fix_explanation": "Decide on the server: send the forecast only when the plan is pro, and let the card show the upgrade prompt when it is missing.",
      "fix_prompt": "Fix {check_id}: in {path}, send the forecast only when user.plan is \"pro\", and let ForecastCard show the upgrade prompt when it is missing."
    }
  ]
}
```

## Fields

- `checked`: every reasoning check you worked through, with or without findings.
- `check_id`, `files`, `exploit_path`, `should`, `actually` and `impact` are required.
- `files`: each entry is a path relative to the project root, a line number, and `expect`, a piece of that line's text of 3 characters or more, copied exactly.
- `trace`: ordered steps. `kind` is one of entry, setting, flaw, missing, request, impact or note. A step that points at code has `path`, `line` and `expect`. A `missing` step lists what you `searched` for and did not find.
- `broken_step`: the 1-based step of `exploit_path` where the app should have stopped the attacker.
- `confidence`: high, medium or low. Low findings are hidden unless the user asks for `--all`. Use high only when both ends are certain and nothing else filters the field.
- Optional: `headline` (plain words, under 80 characters), `risk`, `severity` (to override the check's), `title`, `fix_explanation`, `fix_diff` (a unified diff), and `fix_prompt` (`{check_id}`, `{path}` and `{line}` are filled in). No other keys are accepted.
- `severity`: each note otherwise takes the check's own, which is the worst case. Set it lower (high, medium, low or info) when the case is lighter: data that is public elsewhere anyway, a narrow route, a small part of what the plan sells. When the notes report cases of different weight, give each its own, so the report ranks them.

## What validation does

Every cited file must be inside the project, the line must exist, and the line must contain `expect`. This holds for `files` and for every trace step that points at code. One bad note rejects the whole file, and `audit.py` stops with exit code 2. The message names the note and the line.

When that happens, open the file and read the line again. Cite the line that holds the evidence. If the evidence is not there after all, remove the note: never cite a line you have not read.
