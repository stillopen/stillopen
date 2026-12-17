"""Render the README's images into docs/assets.

    python3 tools/readme_assets.py            # everything
    python3 tools/readme_assets.py pipeline shots

Images: pipeline (how an audit runs, as a data-flow diagram, dark and light), measured (the share of each check's
findings that were true on the held-out sets, as ranked bars, dark and light), attack (the Sigma rules by MITRE
ATT&CK tactic, in the matrix's order, dark and light), social (the 1280x640 preview GitHub
shows when the repository is shared), terminal (the log hunt's coloured output on the demo logs) and shots (the demo
app's report). The counts come from the code; the terminal and the screenshots come from a fresh demo run.

Needs Chrome or Edge, found the way the browser tests find it. With ffmpeg on PATH, the PNGs are packed into 256
colours.
"""
import argparse
import html
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKILL = os.path.join(ROOT, "skills", "stillopen")
OUT = os.path.join(ROOT, "docs", "assets")
DEMO_OUT = os.path.join(ROOT, "demo", "out")
for folder in (os.path.join(SKILL, "scripts"), os.path.join(ROOT, "tests"), os.path.join(ROOT, "demo")):
    sys.path.insert(0, folder)

# GitHub's own page colours, so the images sit on the README as part of it.
THEMES = {
    "dark": dict(bg="#0d1117", box="#0d1117", main="#161b22", line="#3d444d", wire="#656c76", ink="#f0f6fc",
                 dim="#9198a1", bar="#338ced"),
    "light": dict(bg="#ffffff", box="#ffffff", main="#f6f8fa", line="#d1d9e0", wire="#818b98", ink="#1f2328",
                  dim="#59636e", bar="#257de0"),
}
SHOWCASE = "PW-001"
# The README's first line, which the social preview draws too.
SUMMARY = ("Security audit for SaaS applications built on Next.js, Express or FastAPI with Supabase, Stripe and "
           "Vercel.")
# How an audit runs, one row per input: the script that reads it and the file it leaves in .stillopen/, or, for a
# row with no script, the words on its arrow. A row marked ask runs only after the user agrees. %(name)d takes a
# count from the code.
PIPELINE = (
    dict(source="Repository", detail="Code, migrations, workflows", via="read in place, never changed",
         ask=False),
    dict(source="Claude Code", detail="Traces the code for PW-001", via="cites file, line and text",
         writes="notes.json", ask=False),
    dict(source="Provider settings", detail="Supabase, Stripe, Vercel, GitHub", script="snapshot.py",
         does="keeps checked fields", writes="snapshots/", ask=True),
    dict(source="DNS records", detail="One DNS-over-HTTPS resolver", script="dnslookup.py",
         does="SPF, DMARC, CNAME, CAA", writes="snapshots/dns.json", ask=True),
    dict(source="Running app", detail="GET, HEAD and OPTIONS only", script="probe.py",
         does="%(probes)d read-only probes", writes="probe-*.json", ask=True),
    dict(source="Logs", detail="Provider CLIs or log files", script="collect.py, hunt.py",
         does="%(rules)d Sigma rules", writes="hunt/hunt.json", ask=True),
)
AUDIT = ("audit.py", ("maps the project", "%(checks)d checks", "validates notes", "merges results",
                      "renders report"))
OUTPUTS = ("report.html", "findings.json")
HEADERS = ("INPUT", "READ BY", "SAVED IN .stillopen/", "AUDIT", "OUTPUT")
LEGEND = "Dashed: runs only after the user agrees. Provider commands and probes are read-only."


def file_url(path):
    return "file:///" + os.path.abspath(path).replace(os.sep, "/").lstrip("/")


def fonts_css():
    fonts = os.path.join(SKILL, "report", "fonts")
    return ("@font-face{font-family:Geist;src:url('%s') format('woff2');font-weight:100 900;}"
            "@font-face{font-family:'Geist Mono';src:url('%s') format('woff2');font-weight:100 900;}"
            % (file_url(os.path.join(fonts, "Geist-latin.woff2")),
               file_url(os.path.join(fonts, "GeistMono-latin.woff2"))))


def theme_css(name):
    return ":root{%s}" % "".join("--%s:%s;" % item for item in THEMES[name].items())


def browser_path():
    import browser
    if not browser.BROWSER:
        raise SystemExit("Chrome or Edge is needed to render the images")
    return browser.BROWSER


def shoot(url, out, width, height, scale=2, dark=True):
    """Screenshot a page in headless Chrome at width x height CSS pixels and `scale` device pixels per pixel."""
    work = tempfile.mkdtemp(prefix="so-assets-")
    try:
        flags = ["--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
                 "--hide-scrollbars", "--allow-file-access-from-files", "--lang=en-US", "--user-data-dir=" + os.path.join(work, "p"),
                 "--window-size=%d,%d" % (width, height), "--force-device-scale-factor=%s" % scale,
                 "--virtual-time-budget=4000", "--blink-settings=preferredColorScheme=%d" % (0 if dark else 1),
                 "--screenshot=" + out]
        subprocess.run([browser_path()] + flags + [url], capture_output=True, timeout=180)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    if not os.path.isfile(out):
        raise SystemExit("no screenshot for " + url)
    return out


def shoot_html(text, out, width, height, scale=2, dark=True):
    work = tempfile.mkdtemp(prefix="so-page-")
    try:
        page = os.path.join(work, "page.html")
        with open(page, "w", encoding="utf-8") as handle:
            handle.write(text)
        return shoot(file_url(page), out, width, height, scale, dark)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def pack_png(path):
    """Re-encode a PNG with a 256-colour palette: the images are greys and a few colours, so text keeps its edges
    and the file shrinks several times."""
    ffmpeg = shutil.which("ffmpeg")
    if not ffmpeg:
        return path
    packed = path + ".packed.png"
    subprocess.run([ffmpeg, "-y", "-loglevel", "error", "-i", path, "-vf",
                    "split[a][b];[a]palettegen=max_colors=256:stats_mode=full:reserve_transparent=0[p];"
                    "[b][p]paletteuse=dither=none", "-compression_level", "9", packed], check=True)
    if os.path.getsize(packed) < os.path.getsize(path):
        os.replace(packed, path)
    else:
        os.remove(packed)
    return path


# The demo run ---------------------------------------------------------------------------------------------------

def demo():
    """The vulnerable demo's findings and report, rendered fresh."""
    report = os.path.join(DEMO_OUT, "vulnerable", "report.html")
    subprocess.run([sys.executable, os.path.join(ROOT, "demo", "render_demo.py")], cwd=ROOT, check=True,
                   capture_output=True)
    with open(os.path.join(DEMO_OUT, "vulnerable", "findings.json"), encoding="utf-8") as handle:
        return json.load(handle), report


def counts():
    """The numbers the images show, from the code: checks, live probes (P-01 and the scan's) and Sigma rules."""
    from lib import hunt_rules, scan, spec, paths
    specs = spec.load_all(paths.CHECKS_DIR)
    return dict(checks=len(specs), probes=1 + len(scan.PROBES),
                rules=len(hunt_rules.load_rules(specs=specs).reported()))


# The pipeline diagram -------------------------------------------------------------------------------------------

# Columns (x, width) in CSS pixels on an 880-wide canvas, and the rows' top, height and gap.
COLUMNS = ((24, 210), (262, 146), (436, 140), (606, 116), (750, 106))
TOP, ROW, GAP = 60, 44, 10
PIPELINE_SIZE = (880, 420)

PIPELINE_CSS = """
*{margin:0;padding:0}
html,body{background:var(--bg)}
svg{display:block}
.h{font:500 8.5px 'Geist Mono',monospace;letter-spacing:.1em;fill:var(--dim)}
.t{font:600 12px Geist,sans-serif;fill:var(--ink)}
.d{font:400 10px Geist,sans-serif;fill:var(--dim)}
.m{font:500 10.5px 'Geist Mono',monospace;fill:var(--ink)}
.b{font-weight:600;font-size:11.5px}
.ask{font:500 8px 'Geist Mono',monospace;letter-spacing:.08em;fill:var(--dim)}
.box{fill:var(--box);stroke:var(--line)}
.main{fill:var(--main);stroke:var(--wire)}
.wire{fill:none;stroke:var(--wire)}
.dash{stroke-dasharray:3 3}
"""


def _row_top(index):
    return TOP + index * (ROW + GAP)


def _text(x, y, words, cls, anchor="start"):
    return '<text x="%g" y="%g" class="%s" text-anchor="%s">%s</text>' % (x, y, cls, anchor, html.escape(words))


def _box(x, y, width, height, cls="box"):
    return '<rect x="%g" y="%g" width="%g" height="%g" class="%s"/>' % (x + .5, y + .5, width - 1, height - 1, cls)


def _arrow(start, end, y, dashed=False):
    """A line from start to end at height y, with an open head at the end."""
    return ('<path d="M%g %g H%g" class="wire%s"/><path d="M%g %g L%g %g L%g %g" class="wire"/>'
            % (start, y + .5, end - 1, " dash" if dashed else "", end - 5, y - 3, end - 1, y + .5, end - 5, y + 4))


def pipeline_html(theme, data):
    """How an audit runs: each input, what reads it and the file it writes, all feeding audit.py and its output."""
    width, height = PIPELINE_SIZE
    (ax, aw), (bx, bw), (cx, cw), (dx, dw), (ex, ew) = COLUMNS
    parts = [_text(x, 40, words, "h") for (x, _w), words in zip(COLUMNS, HEADERS)]
    for index, row in enumerate(PIPELINE):
        y = _row_top(index)
        mid = y + ROW / 2
        parts += [_box(ax, y, aw, ROW), _text(ax + 10, y + 19, row["source"], "t"),
                  _text(ax + 10, y + 34, row["detail"], "d")]
        if row["ask"]:
            parts.append(_text(ax + aw - 10, y + 18, "ASKS FIRST", "ask", "end"))
        if row.get("script"):
            parts += [_box(bx, y, bw, ROW), _text(bx + 10, y + 19, row["script"], "m"),
                      _text(bx + 10, y + 34, row["does"] % data, "d"), _arrow(ax + aw, bx, mid, row["ask"]),
                      _arrow(bx + bw, cx, mid)]
        else:
            parts += [_text(bx + 10, mid - 5, row["via"], "d"),
                      _arrow(ax + aw, cx if row.get("writes") else dx, mid, row["ask"])]
        if row.get("writes"):
            parts += [_box(cx, y, cw, ROW), _text(cx + 10, mid + 4, row["writes"], "m"), _arrow(cx + cw, dx, mid)]
    bottom = _row_top(len(PIPELINE) - 1) + ROW
    name, lines = AUDIT
    centre = (TOP + bottom) / 2
    first = centre - (len(lines) * 16 + 20) / 2 + 12
    parts += [_box(dx, TOP, dw, bottom - TOP, "main"), _text(dx + 12, first, name, "m b")]
    parts += [_text(dx + 12, first + 22 + index * 16, line % data, "d") for index, line in enumerate(lines)]
    for index, output in enumerate(OUTPUTS):
        y = _row_top(2 + index)
        parts += [_box(ex, y, ew, ROW), _text(ex + 10, y + ROW / 2 + 4, output, "m b"),
                  _arrow(dx + dw, ex, y + ROW / 2)]
    legend = bottom + 30
    parts += ['<path d="M24 %g H52" class="wire dash"/>' % (legend - 3.5), _text(60, legend, LEGEND, "d")]
    return """<!doctype html><html><head><meta charset="utf-8"><style>%s%s%s</style></head><body>
<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d">%s</svg>
</body></html>""" % (fonts_css(), theme_css(theme), PIPELINE_CSS, width, height, width, height, "\n".join(parts))


def pipeline_alt(data):
    """The README's alt text for the pipeline: every box and line of it, in words."""
    rows = []
    for row in PIPELINE:
        said = [row["script"], row["does"] % data] if row.get("script") else [row["via"]]
        if row.get("writes"):
            said.append("saved as %s" % row["writes"])
        if row["ask"]:
            said.append("only after the user agrees")
        rows.append("%s (%s): %s." % (row["source"], row["detail"], ", ".join(said)))
    name, lines = AUDIT
    return "How an audit runs. %s All of it feeds %s: %s. It writes %s." % (
        " ".join(rows), name, ", ".join(line % data for line in lines), " and ".join(OUTPUTS))


# The measurements -----------------------------------------------------------------------------------------------

# The five held-out sets added up (stillopen.github.io): each check with 40 findings or more, as (check, what it
# looks for, findings, true, false). Findings the labels do not cover count in neither true nor false.
MEASURED = (
    ("AUTH-003", "Redirects to a target taken from the request", 61, 58, 3),
    ("PAY-002", "Access granted on checkout completion without a paid status", 48, 45, 3),
    ("CI-003", "Third-party actions not pinned to a commit", 113, 103, 10),
    ("WH-003", "Webhook events processed again when repeated", 50, 42, 8),
    ("SEC-004", "Secrets in URLs or log lines", 168, 124, 43),
    ("CFG-004", "Raw error messages sent to callers", 451, 258, 193),
    ("AB-003", "Costly routes with no rate limit", 57, 29, 28),
    ("PW-011", "Records fetched by id with no owner check", 57, 12, 45),
    ("AUTH-008", "Writing routes with no check of who is calling", 213, 16, 197),
    ("DB-005", "Privileged database functions anyone can call", 91, 6, 85),
    ("DB-001", "Tables without row-level security, or policies always true", 81, 4, 77),
    ("APP-003", "GET routes that change data", 336, 10, 326),
)
MEASURED_ALL = (1927, 773, 1154)     # every check: findings, true, false
MEASURED_SETS, MEASURED_REPOS = 5, 72
MEASURED_SIZE = (880, 492)
PLOT = (468, 740)                      # where 0% and 100% fall, in CSS pixels
ROWS_TOP, ROW_STEP, BAR = 64, 30, 14

MEASURED_CSS = PIPELINE_CSS + """
.grid{stroke:var(--line);stroke-width:1}
.bar{fill:var(--bar)}
.ref{stroke:var(--dim);stroke-width:1.5;stroke-dasharray:6 4;fill:none}
.v{font:600 11.5px Geist,sans-serif;fill:var(--ink)}
.n{font:400 10px Geist,sans-serif;fill:var(--dim)}
.halo{paint-order:stroke;stroke:var(--bg);stroke-width:5px;stroke-linejoin:round}
"""


def share(true, false):
    return true / float(true + false)


def _x(fraction):
    start, end = PLOT
    return start + (end - start) * fraction


def _bar(y, fraction):
    """A bar from the baseline to fraction, square at the baseline and rounded (4px) at its end."""
    start, end, top, bottom, r = PLOT[0], _x(fraction), y, y + BAR, 4
    if end - start <= r:
        return '<rect x="%g" y="%g" width="%g" height="%g" class="bar"/>' % (start, top, max(end - start, 1), BAR)
    return ('<path d="M%g %g H%g Q%g %g %g %g V%g Q%g %g %g %g H%g Z" class="bar"/>'
            % (start, top, end - r, end, top, end, top + r, bottom - r, end, bottom, end - r, bottom, start))


def measured_html(theme):
    """The share of each check's findings that were true on the held-out sets: ranked bars on one baseline, the all-
    checks figure as a dashed reference line, every bar labelled with its share and its count of findings."""
    width, height = MEASURED_SIZE
    rows = sorted(MEASURED, key=lambda row: -share(row[3], row[4]))
    bottom = ROWS_TOP + len(rows) * ROW_STEP
    parts = [_text(24, 28, "SHARE OF FINDINGS THAT WERE TRUE", "h"),
             _text(width - 24, 28, "%d HELD-OUT SETS, %d PUBLIC REPOSITORIES" % (MEASURED_SETS, MEASURED_REPOS), "h",
                   "end")]
    for tick in (0, .25, .5, .75, 1):
        x = round(_x(tick)) + .5
        parts += ['<path d="M%g %g V%g" class="grid"/>' % (x, ROWS_TOP - 8, bottom), 
                  _text(x, bottom + 18, "%d%%" % (tick * 100), "n", "middle")]
    findings, true, false = MEASURED_ALL
    ref = round(_x(share(true, false))) + .5
    parts += ['<path d="M%g %g V%g" class="ref"/>' % (ref, ROWS_TOP - 8, bottom),
              _text(ref, ROWS_TOP - 14, "every check: %d%%" % round(share(true, false) * 100), "n", "middle"),
              _text(24, bottom + 46, "%s findings labelled true or false at a pinned commit; the checks with 40 or more "
                    "are shown." % format(findings, ","), "d")]
    labels = []
    for index, (check, what, count, true, false) in enumerate(rows):
        y = ROWS_TOP + index * ROW_STEP + (ROW_STEP - BAR) / 2
        fraction = share(true, false)
        parts += [_text(24, y + 11, check, "m"), _text(100, y + 11, what, "d"), _bar(y, fraction)]
        labels.append('<text x="%g" y="%g" class="halo"><tspan class="v">%d%%</tspan><tspan class="n" dx="7">'
                      '%d findings</tspan></text>' % (_x(fraction) + 8, y + 11, round(fraction * 100), count))
    parts += labels         # over the grid and the reference line, each on a halo of the page's colour
    return """<!doctype html><html><head><meta charset="utf-8"><style>%s%s%s</style></head><body>
<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d">%s</svg>
</body></html>""" % (fonts_css(), theme_css(theme), MEASURED_CSS, width, height, width, height, "\n".join(parts))


def measured_alt():
    """The README's alt text for the measurements: every bar, in words."""
    rows = sorted(MEASURED, key=lambda row: -share(row[3], row[4]))
    findings, true, false = MEASURED_ALL
    return ("Share of findings that were true on %d held-out sets of %d public repositories, by check: %s. Every "
            "check: %d%% of %s findings." % (
                MEASURED_SETS, MEASURED_REPOS,
                "; ".join("%s (%s) %d%% of %d findings" % (check, what.lower() if not what[:3].isupper() else what,
                                                            round(share(t, f) * 100), n)
                          for check, what, n, t, f in rows),
                round(share(true, false) * 100), format(findings, ",")))


# ATT&CK coverage -------------------------------------------------------------------------------------------------

# MITRE ATT&CK's enterprise tactics in the matrix's order, as the rules tag them and as ATT&CK names them.
ATTACK_TACTICS = (
    ("reconnaissance", "Reconnaissance"), ("resource-development", "Resource Development"),
    ("initial-access", "Initial Access"), ("execution", "Execution"), ("persistence", "Persistence"),
    ("privilege-escalation", "Privilege Escalation"), ("defense-evasion", "Defense Evasion"),
    ("credential-access", "Credential Access"), ("discovery", "Discovery"), ("lateral-movement", "Lateral Movement"),
    ("collection", "Collection"), ("command-and-control", "Command and Control"), ("exfiltration", "Exfiltration"),
    ("impact", "Impact"),
)
# The techniques a bar may name: ATT&CK's name and the tactics it lists the technique under. A rule tagged with a
# tactic and a technique names the technique on that tactic's bar only when ATT&CK lists it there.
TECHNIQUES = {
    "T1005": ("Data from Local System", ("collection",)),
    "T1020": ("Automated Exfiltration", ("exfiltration",)),
    "T1048": ("Exfiltration Over Alternative Protocol", ("exfiltration",)),
    "T1059": ("Command and Scripting Interpreter", ("execution",)),
    "T1068": ("Exploitation for Privilege Escalation", ("privilege-escalation",)),
    "T1078": ("Valid Accounts", ("defense-evasion", "persistence", "privilege-escalation", "initial-access")),
    "T1083": ("File and Directory Discovery", ("discovery",)),
    "T1098": ("Account Manipulation", ("persistence", "privilege-escalation")),
    "T1110": ("Brute Force", ("credential-access",)),
    "T1136": ("Create Account", ("persistence",)),
    "T1190": ("Exploit Public-Facing Application", ("initial-access",)),
    "T1195": ("Supply Chain Compromise", ("initial-access",)),
    "T1213": ("Data from Information Repositories", ("collection",)),
    "T1526": ("Cloud Service Discovery", ("discovery",)),
    "T1530": ("Data from Cloud Storage", ("collection",)),
    "T1531": ("Account Access Removal", ("impact",)),
    "T1550": ("Use Alternate Authentication Material", ("defense-evasion", "lateral-movement")),
    "T1552": ("Unsecured Credentials", ("credential-access",)),
    "T1556": ("Modify Authentication Process", ("credential-access", "defense-evasion", "persistence")),
    "T1562": ("Impair Defenses", ("defense-evasion",)),
    "T1565": ("Data Manipulation", ("impact",)),
    "T1566": ("Phishing", ("initial-access",)),
    "T1567": ("Exfiltration Over Web Service", ("exfiltration",)),
    "T1584": ("Compromise Infrastructure", ("resource-development",)),
    "T1585": ("Establish Accounts", ("resource-development",)),
    "T1588": ("Obtain Capabilities", ("resource-development",)),
    "T1589": ("Gather Victim Identity Information", ("reconnaissance",)),
    "T1595": ("Active Scanning", ("reconnaissance",)),
    "T1608": ("Stage Capabilities", ("resource-development",)),
    "T1648": ("Serverless Execution", ("execution",)),
    "T1657": ("Financial Theft", ("impact",)),
}
ATTACK_SIZE = (880, 548)
ATTACK_PLOT = (196, 416)                 # where 0 and ATTACK_SCALE rules fall
ATTACK_SCALE, ATTACK_TICKS = 50, (0, 10, 20, 30, 40, 50)
ATTACK_TOP, ATTACK_STEP, ATTACK_BAR = 64, 30, 14
ATTACK_NAMES_AT = 464
ATTACK_NOTE = ("A rule tagged with two tactics counts on both bars. Lateral movement and command and control happen "
               "inside networks these logs do not see.")


def attack_counts():
    """{"rules": n, "techniques": n, "tactics": {tactic: (rules, [(technique, rules)] most first, ATT&CK's own)}} for
    every rule the hunt reports, from its attack.* tags."""
    from lib import hunt_rules, spec, paths
    rules = hunt_rules.load_rules(specs=spec.load_all(paths.CHECKS_DIR)).reported()
    tactics = dict((key, [0, {}]) for key, _name in ATTACK_TACTICS)
    techniques = set()
    for rule in rules:
        tags = [str(tag).lower() for tag in (rule.doc.get("tags") or ())]
        named = sorted({tag[len("attack."):].split(".")[0].upper() for tag in tags if tag.startswith("attack.t")})
        techniques.update(named)
        for tactic in {tag[len("attack."):] for tag in tags if tag[len("attack."):] in tactics}:
            tactics[tactic][0] += 1
            for technique in named:
                if tactic in TECHNIQUES.get(technique, ("", ()))[1]:
                    tactics[tactic][1][technique] = tactics[tactic][1].get(technique, 0) + 1
    return dict(rules=len(rules), techniques=len(techniques),
                tactics={key: (count, sorted(found.items(), key=lambda item: (-item[1], item[0])))
                         for key, (count, found) in tactics.items()})


def _attack_x(count):
    start, end = ATTACK_PLOT
    return start + (end - start) * count / float(ATTACK_SCALE)


def attack_shown(found):
    """The techniques a tactic's bar names: its two with the most rules."""
    return ", ".join("%s %s" % (technique, TECHNIQUES[technique][0]) for technique, _count in found[:2])


def attack_html(theme, data):
    """The rules by ATT&CK tactic: one bar a tactic in the matrix's order, its count, and the techniques it holds most."""
    width, height = ATTACK_SIZE
    bottom = ATTACK_TOP + len(ATTACK_TACTICS) * ATTACK_STEP
    parts = [_text(24, 28, "SIGMA RULES BY MITRE ATT&CK TACTIC", "h"),
             _text(width - 24, 28, "%d RULES, %d TECHNIQUES" % (data["rules"], data["techniques"]), "h", "end"),
             _text(ATTACK_NAMES_AT, ATTACK_TOP - 14, "MOST RULES", "h")]
    for tick in ATTACK_TICKS:
        x = round(_attack_x(tick)) + .5
        parts += ['<path d="M%g %g V%g" class="grid"/>' % (x, ATTACK_TOP - 8, bottom),
                  _text(x, bottom + 18, str(tick), "n", "middle")]
    labels = []
    for index, (key, name) in enumerate(ATTACK_TACTICS):
        y = ATTACK_TOP + index * ATTACK_STEP + (ATTACK_STEP - ATTACK_BAR) / 2
        count, found = data["tactics"][key]
        parts.append(_text(24, y + 11, name, "t" if count else "d"))
        if count:
            end = _attack_x(count)
            r = 4
            parts.append('<path d="M%g %g H%g Q%g %g %g %g V%g Q%g %g %g %g H%g Z" class="bar"/>'
                         % (ATTACK_PLOT[0], y, end - r, end, y, end, y + r, y + ATTACK_BAR - r, end, y + ATTACK_BAR,
                            end - r, y + ATTACK_BAR, ATTACK_PLOT[0]))
            labels.append('<text x="%g" y="%g" class="v halo">%d</text>' % (end + 8, y + 11, count))
            parts.append(_text(ATTACK_NAMES_AT, y + 11, attack_shown(found), "d"))
        else:
            labels.append('<text x="%g" y="%g" class="n halo">no rules</text>' % (ATTACK_PLOT[0] + 8, y + 11))
    parts += labels
    parts.append(_text(24, bottom + 46, ATTACK_NOTE, "d"))
    return """<!doctype html><html><head><meta charset="utf-8"><style>%s%s%s</style></head><body>
<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" viewBox="0 0 %d %d">%s</svg>
</body></html>""" % (fonts_css(), theme_css(theme), MEASURED_CSS, width, height, width, height, "\n".join(parts))


def attack_alt(data):
    """The README's alt text for the ATT&CK chart: every bar, in words."""
    bars = []
    for key, name in ATTACK_TACTICS:
        count, found = data["tactics"][key]
        bars.append("%s %d%s" % (name, count, " (%s)" % attack_shown(found) if count else ""))
    return "%d Sigma rules by MITRE ATT&CK tactic, %d techniques in all: %s. %s" % (
        data["rules"], data["techniques"], "; ".join(bars), ATTACK_NOTE)


# The social preview ---------------------------------------------------------------------------------------------

SOCIAL_CSS = """
*{margin:0;padding:0;box-sizing:border-box}
html,body{background:var(--bg)}
.card{position:relative;width:1280px;height:640px;padding:96px 96px 0}
.name{font:600 76px/1 'Geist Mono',monospace;letter-spacing:-.02em;color:var(--ink)}
.sum{margin-top:40px;max-width:1060px;font:400 34px/1.35 Geist,sans-serif;color:var(--ink)}
.facts{margin-top:44px;font:500 22px 'Geist Mono',monospace;color:var(--dim)}
.foot{position:absolute;left:96px;right:96px;bottom:72px;display:flex;justify-content:space-between;padding-top:26px;
  border-top:1px solid var(--line);font:500 20px 'Geist Mono',monospace;color:var(--dim)}
"""


def social_facts(data):
    return "%(checks)d checks · %(probes)d live probes · %(rules)d Sigma rules" % data


def social_html(data):
    return """<!doctype html><html><head><meta charset="utf-8"><style>%s%s%s</style></head><body><div class="card">
<div class="name">stillopen</div><p class="sum">%s</p><p class="facts">%s</p>
<div class="foot"><span>github.com/stillopen/stillopen</span><span>MIT licence</span></div>
</div></body></html>""" % (fonts_css(), theme_css("dark"), SOCIAL_CSS, html.escape(SUMMARY),
                           html.escape(social_facts(data)))


# Terminal ---------------------------------------------------------------------------------------------------------

ANSI = {"1;31": "hot b", "31": "hot", "33": "amber", "32": "green", "1": "b", "2": "dim"}
TERMINAL_LINES = (
    "Rules ", "Logs ", "Time (UTC)",
    "2026-12-02 14:00:00", "2026-12-02 14:09:00", "2026-12-02 21:33:48", "2026-12-02 21:41:00",
    "2026-12-03 02:14:00", "2026-12-03 02:14:32", "2026-12-03 02:16:08", "2026-12-03 02:18:00",
    "2026-12-03 11:05:00  ", "2026-12-03 11:06:00  ", "2026-12-03 15:00:00", "2026-12-03 18:25:04",
)
SUMMARY_KEYS = ("  critical", "  By level", "  Addresses", "  Tactics")


def hunt_output():
    import make_logs
    from lib import terminal
    import hunt

    class Tty(io.StringIO):
        def isatty(self):
            return True
    terminal.enable_windows_vt = lambda: True
    work = tempfile.mkdtemp(prefix="so-hunt-")
    try:
        logs = os.path.join(work, "logs")
        make_logs.write(logs)
        stream = Tty()
        hunt.main([logs, "--config", os.path.join(ROOT, "demo", "hunt.config.json"), "--out",
                   os.path.join(work, "out")], stdout=stream)
        return stream.getvalue().splitlines()
    finally:
        shutil.rmtree(work, ignore_errors=True)


def ansi_to_html(line):
    out, classes = [], []
    for part in re.split(r"(\x1b\[[0-9;]*m)", line):
        match = re.match(r"\x1b\[([0-9;]*)m", part)
        if match:
            code = match.group(1)
            classes = [] if code in ("", "0") else ANSI.get(code, "").split()
            continue
        if part:
            text = html.escape(part)
            out.append('<span class="%s">%s</span>' % (" ".join(classes), text) if classes else text)
    return "".join(out)


def terminal_html(lines):
    picked, seen = [], set()
    for line in lines:
        plain = re.sub(r"\x1b\[[0-9;]*m", "", line)
        for key in TERMINAL_LINES:
            if plain.startswith(key) and key not in seen:
                seen.add(key)
                if key == "2026-12-03 15:00:00" or key == "2026-12-02 21:33:48":
                    picked.append(None)
                picked.append(line)
                break
    summary = [line for line in lines if re.sub(r"\x1b\[[0-9;]*m", "", line).startswith(SUMMARY_KEYS)]
    rows = []
    for line in picked:
        rows.append('<div class="gap">&#8942;</div>' if line is None else "<div>%s</div>" % ansi_to_html(line))
    body = "".join(rows)
    tail = "".join("<div>%s</div>" % ansi_to_html(line) for line in summary)
    return """<!doctype html><html><head><meta charset="utf-8"><style>%s%s
*{box-sizing:border-box;margin:0;padding:0}
html,body{height:100%%;background:var(--bg)}
.win{width:100%%;height:100vh;border:1px solid var(--line);background:var(--bg);overflow:hidden}
.bar{height:34px;display:flex;align-items:center;padding:0 16px;border-bottom:1px solid var(--line);background:var(--main);
  font:500 11px 'Geist Mono',monospace;color:var(--dim)}
pre{font:400 11.4px/1.6 'Geist Mono',monospace;color:#d1d7e0;padding:16px 18px 18px;white-space:pre;overflow:hidden}
.prompt{color:var(--ink)}.prompt i{font-style:normal;color:var(--dim)}
.hot{color:#ff7b72}.b{font-weight:600}.amber{color:#e3b341}.green{color:#7ee787}.dim{color:#7d8590}
.gap{color:#656c76;padding-left:2px}.h{color:var(--ink);font-weight:600;margin-top:12px}
</style></head><body><div class="win"><div class="bar">hunt.py on the demo logs</div>
<pre><div class="prompt"><i>$</i> python3 skills/stillopen/scripts/hunt.py demo-logs/ --config demo/hunt.config.json</div><div> </div>%s<div class="h">Results summary</div>%s</pre>
</div></body></html>""" % (fonts_css(), theme_css("dark"), body, tail)


# Report screenshots ---------------------------------------------------------------------------------------------

UTC_SHIM = """<script>(function () {
  var P = Date.prototype, pairs = {getHours: "getUTCHours", getMinutes: "getUTCMinutes", getSeconds: "getUTCSeconds",
    getMilliseconds: "getUTCMilliseconds", getDate: "getUTCDate", getDay: "getUTCDay", getMonth: "getUTCMonth",
    getFullYear: "getUTCFullYear"};
  Object.keys(pairs).forEach(function (name) { P[name] = P[pairs[name]]; });
  P.getTimezoneOffset = function () { return 0; };
  function utc(options) { var out = Object.assign({}, options || {}); if (!out.timeZone) out.timeZone = "UTC"; return out; }
  ["toLocaleString", "toLocaleDateString", "toLocaleTimeString"].forEach(function (name) {
    var original = P[name];
    P[name] = function (locale, options) { return original.call(this, locale || "en-US", utc(options)); };
  });
  var Format = Intl.DateTimeFormat;
  Intl.DateTimeFormat = function (locale, options) { return new Format(locale || "en-US", utc(options)); };
  Intl.DateTimeFormat.prototype = Format.prototype;
  Intl.DateTimeFormat.supportedLocalesOf = Format.supportedLocalesOf;
})();</script>"""


def utc_copy(report, work):
    """A copy of the report whose clock reads UTC and en-US whatever the machine's settings, so the images show the
    demo's times as logged and nothing about where they were made. The copy drops its content security policy so
    the shim can run; it is only ever opened here."""
    with open(report, encoding="utf-8") as handle:
        text = handle.read()
    text = re.sub(r'<meta http-equiv="Content-Security-Policy"[^>]*>', "", text, count=1)
    text = re.sub(r"<head[^>]*>", lambda match: match.group(0) + UTC_SHIM, text, count=1)
    path = os.path.join(work, "report.html")
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)
    return path


def report_url(report, fragment):
    return file_url(report) + fragment


def shots(report, findings):
    showcase = next(item for item in findings["findings"] if item["check_id"] == SHOWCASE and item.get("confirmed_live"))
    plan = [
        ("report-overview", "#security", 1280, 800, True),
        ("report-finding", "#security/findings/" + showcase["id"], 1280, 1240, True),
        ("report-logs", "#security/logs", 1280, 860, True),
        ("report-explorer", "#security/explorer", 1280, 800, True),
        ("report-plain", "#plain", 1280, 600, False),
    ]
    made = []
    work = tempfile.mkdtemp(prefix="so-shots-")
    try:
        copy = utc_copy(report, work)
        for name, fragment, width, height, dark in plan:
            out = os.path.join(OUT, name + ".png")
            shoot(report_url(copy, fragment), out, width, height, scale=1.5, dark=dark)
            made.append(pack_png(out))
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return made


# ------------------------------------------------------------------------------------------------------------------

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("names", nargs="*", default=["pipeline", "measured", "attack", "social", "terminal", "shots"])
    args = parser.parse_args(argv)
    os.makedirs(OUT, exist_ok=True)
    data = counts()
    made = []
    if "pipeline" in args.names:
        width, height = PIPELINE_SIZE
        for theme in ("dark", "light"):
            out = os.path.join(OUT, "pipeline-%s.png" % theme)
            made.append(pack_png(shoot_html(pipeline_html(theme, data), out, width, height, 2, theme == "dark")))
    if "measured" in args.names:
        width, height = MEASURED_SIZE
        for theme in ("dark", "light"):
            out = os.path.join(OUT, "measured-%s.png" % theme)
            made.append(pack_png(shoot_html(measured_html(theme), out, width, height, 2, theme == "dark")))
    if "attack" in args.names:
        width, height = ATTACK_SIZE
        coverage = attack_counts()
        for theme in ("dark", "light"):
            out = os.path.join(OUT, "attack-%s.png" % theme)
            made.append(pack_png(shoot_html(attack_html(theme, coverage), out, width, height, 2, theme == "dark")))
    if "social" in args.names:
        out = os.path.join(OUT, "social-preview.png")
        made.append(pack_png(shoot_html(social_html(data), out, 1280, 640, 1)))
    if "terminal" in args.names:
        out = os.path.join(OUT, "terminal-hunt.png")
        made.append(pack_png(shoot_html(terminal_html(hunt_output()), out, 1180, 548, 2)))
    if "shots" in args.names:
        findings, report = demo()
        made += shots(report, findings)
    for path in made:
        print("%-28s %6d KB" % (os.path.relpath(path, ROOT).replace(os.sep, "/"), os.path.getsize(path) // 1024))


if __name__ == "__main__":
    main()
