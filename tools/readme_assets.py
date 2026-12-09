"""Render the README's images into docs/assets from the demo app.

    python3 tools/readme_assets.py            # everything
    python3 tools/readme_assets.py banner shots

Images: banner (dark and light), social (the 1280x640 preview GitHub shows when the repository is shared), flow (the
loop and what feeds each step, dark and light), terminal (the log hunt's coloured output on the demo logs), shots (the demo report)
and tour (an animated walk through the report). Every number and finding shown comes from the demo run.

Needs Chrome or Edge, found the way the browser tests find it, and ffmpeg on PATH for the tour and for packing the
PNGs into 256 colours.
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

THEMES = {
    "dark": dict(bg="#0a0a0a", panel="#0f0f0f", line="#262626", soft="#1c1c1c", cross="#4a4a4a", dim="#8c8c8c",
                 mid="#b8b8b8", ink="#f5f5f5", inv="#0a0a0a", hot="#ff5c5c", dot="#1f1f1f"),
    "light": dict(bg="#fafafa", panel="#ffffff", line="#e3e3e3", soft="#efefef", cross="#bdbdbd", dim="#666666",
                  mid="#3d3d3d", ink="#0a0a0a", inv="#ffffff", hot="#cc2a20", dot="#e6e6e6"),
}
SHOWCASE = "PW-001"
TOUR_FINDING = SHOWCASE
# The words the banner and the social preview draw. The README's alt text for the banner holds each of them.
TAGLINE = "Open-source purple-team toolkit for SaaS apps"
HEADLINE = ("Attack your SaaS.", "Then catch the attack.")
PITCH = ("For apps on Next.js, Express or FastAPI with Supabase, Stripe and Vercel: find the holes scanners miss, "
         "prove them live, then hunt your logs for anyone who already got in.")
# The loop, in order. Scheduled monitoring is not built, so no image shows it.
LOOP = ("Find", "Prove", "Detect", "Hunt", "Respond")
# The banner's card marks its first two steps as the attack and the other three as the catch.
SIDES = (("Attack", 2), ("Catch", 3))
# The flow draws each step of the loop: what feeds it, its count (a key of facts(), or the file it writes), the
# words under the count, and what it adds to the report. The README's alt text for the flow names all of it.
FLOW = (
    dict(step="Find", feeds=("Your code and workflows", "Provider settings and DNS", "Claude's reasoning"),
         figure="checks", label="checks in %(areas)d areas",
         gives="The finding in plain words, with its trace"),
    dict(step="Prove", feeds=("The running app", "Test accounts you sign in"),
         figure="probes", label="read-only probes", gives="Confirmed live, with the request as evidence"),
    dict(step="Detect", feeds=("The check behind each finding", "Its Sigma rule, validated with pySigma"),
         figure="rules", label="Sigma rules", gives="A Sigma rule and log signals for each finding"),
    dict(step="Hunt", feeds=("Supabase, Vercel, Stripe and GitHub logs", "Web server and app logs", "Your own rules"),
         figure="sources", label="log sources", gives="Signs that someone already used it", hot=True),
    dict(step="Respond", feeds=("Every finding", "Every sign in your logs"),
         figure="report.html", label="one offline file", gives="A fix to paste into Claude, and what to do next"),
)
MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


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
    """Re-encode a PNG with a 256-colour palette: the report is black, white, grey and one red, so text keeps its
    edges and the file shrinks several times."""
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


def facts(findings):
    checks = [name for name in os.listdir(os.path.join(SKILL, "checks")) if re.match(r"[A-Z]+-\d{3}\.md$", name)]
    rules = 0
    for folder, _dirs, names in os.walk(os.path.join(SKILL, "hunt", "rules")):
        rules += sum(1 for name in names if name.endswith(".yml") and name.startswith("HUNT-"))
        rules += sum(1 for name in names if name.endswith(".json") and os.path.basename(folder) == "checks")
    probes = (findings.get("run") or {}).get("probes") or []
    showcase = next(item for item in findings["findings"] if item["check_id"] == SHOWCASE and item.get("confirmed_live"))
    from lib import logsources
    return dict(checks=len(checks), rules=rules, probes=len(probes), sources=len(logsources.SOURCES),
                showcase=showcase)


# Banner, social preview and flow --------------------------------------------------------------------------------

BASE_CSS = """
*{box-sizing:border-box;margin:0;padding:0}
html,body{background:var(--bg);color:var(--ink);font-family:Geist,sans-serif;-webkit-font-smoothing:antialiased}
.mono{font-family:'Geist Mono',monospace}
.canvas{position:relative;overflow:hidden;background:var(--bg);
  background-image:radial-gradient(var(--dot) 1px,transparent 1.2px);background-size:16px 16px}
.panel{position:relative;background:var(--panel);border:1px solid var(--line)}
.panel::before,.panel::after,.panel>.x1,.panel>.x2{content:"";position:absolute;width:9px;height:9px;
  border-color:var(--cross);border-style:solid}
.panel::before{left:-5px;top:-5px;border-width:1px 0 0 1px}
.panel::after{right:-5px;top:-5px;border-width:1px 1px 0 0}
.panel>.x1{left:-5px;bottom:-5px;border-width:0 0 1px 1px}
.panel>.x2{right:-5px;bottom:-5px;border-width:0 1px 1px 0}
.brand{display:flex;align-items:center;gap:9px;font:600 12px 'Geist Mono',monospace;letter-spacing:.14em}
.brand i{width:11px;height:11px;background:var(--ink);display:block}
.tag{display:inline-block;font:500 10px 'Geist Mono',monospace;letter-spacing:.08em;padding:3px 6px;
  border:1px solid var(--line);color:var(--mid)}
.tag.sev{border-color:var(--mid);color:var(--ink)}
.tag.live{background:var(--ink);color:var(--inv);border-color:var(--ink)}
.hot{color:var(--hot)}
"""


def clause(text, limit):
    """The text, or its first clauses when it runs past the limit: cut at the last comma that fits."""
    if len(text) <= limit:
        return text
    cut = text.rfind(", ", 0, limit)
    return text[:cut] if cut > 0 else text


def sigma_title(rule):
    match = re.search(r"^title:\s*(.+?)\s*$", rule, re.M)
    return match.group(1) if match else ""


def selection(rule):
    """The rule's first selection as `field: value` pairs on one line, read from its YAML."""
    lines = rule.splitlines()
    start = next((index for index, line in enumerate(lines) if re.match(r"\s+selection\w*:\s*$", line)), None)
    if start is None:
        return ""
    depth = len(lines[start]) - len(lines[start].lstrip())
    pairs = []
    for line in lines[start + 1:]:
        if not line.strip() or len(line) - len(line.lstrip()) <= depth:
            break
        match = re.match(r"\s+([\w.|]+):\s*(\S.*)$", line)
        if match:
            pairs.append("%s: %s" % match.groups())
    return ", ".join(pairs)


def span(first, last):
    """When the hits came: one day with its hours, or the first and last day."""
    def parts(stamp):
        match = re.match(r"(\d{4})-(\d\d)-(\d\d)T(\d\d:\d\d)", stamp or "")
        return (int(match.group(1)), MONTHS[int(match.group(2)) - 1], int(match.group(3)), match.group(4)) if match \
            else None
    a, b = parts(first), parts(last)
    if not a or not b:
        return ""
    if a[:3] == b[:3]:
        return "%d %s %d, %s to %s UTC" % (a[2], a[1], a[0], a[3], b[3])
    return "%d %s to %d %s %d" % (a[2], a[1], b[2], b[1], b[0])


def loop_rows(showcase):
    """The showcase finding taken through the loop, one row per step: (step, text, detail, hot). Each line is the
    demo run's own: the flawed line, the live request and its answer, the Sigma rule and its selection, the hits in
    the logs, and the fix with the report's button for it."""
    trace = showcase.get("trace") or []
    flaw = next(step for step in trace if step.get("kind") == "flaw")
    request = next(step for step in trace if step.get("kind") == "request")
    place = flaw.get("location") or {}
    answer = ((request.get("location") or {}).get("snippet") or "").splitlines()
    rule = (showcase.get("detection") or {}).get("sigma_rule", "")
    hunt = showcase.get("hunt") or {}
    logs = " and ".join(source.lower() for source in hunt.get("sources") or []) or "logs"
    return [
        ("Find", flaw["text"], "%s:%d" % (place.get("path", ""), place.get("line", 0)), False),
        ("Prove", clause(request["text"], 60), ", ".join(answer[:1] + [line.split(":")[0] for line in answer[1:2]]),
         False),
        ("Detect", sigma_title(rule), selection(rule), False),
        ("Hunt", "%d hits in your %s" % (hunt.get("hits", 0), logs), span(hunt.get("first"), hunt.get("last")), True),
        ("Respond", clause((showcase.get("fix") or {}).get("explanation", ""), 70), "Copy fix for Claude", False),
    ]


def card(showcase):
    """The showcase finding through the five steps, with the attack and the catch marked beside them."""
    rows, sides, start = [], [], 1
    for name, count in SIDES:
        sides.append('<div class="side" style="grid-row:%d / span %d"><span>%s</span></div>' % (start, count, name))
        start += count
    for index, (step, text, detail, hot) in enumerate(loop_rows(showcase), start=1):
        rows.append('<li class="step%s%s" style="grid-row:%d"><span class="n mono">%02d</span>'
                    '<span class="k mono">%s</span><span class="t">%s<em class="mono">%s</em></span></li>'
                    % (" hot" if hot else "", " cut" if index == SIDES[0][1] else "", index, index, step,
                       html.escape(text), html.escape(detail)))
    cwe = " ".join("CWE-%d" % number for number in showcase.get("cwe", [])[:1])
    return """
<div class="panel card"><i class="x1"></i><i class="x2"></i>
  <div class="row"><span class="tag sev">%s</span><span class="id mono">%s</span><span class="id mono dim">%s</span>
    <span class="grow"></span><span class="tag live">CONFIRMED LIVE</span></div>
  <div class="title">%s</div>
  <div class="loop">%s<ol>%s</ol></div>
</div>""" % (showcase["severity"].upper(), showcase["check_id"], cwe, html.escape(showcase["title"]),
             "".join(sides), "".join(rows))


CARD_CSS = """
.card{padding:15px 16px 8px}
.card .row{display:flex;align-items:center;gap:10px}
.card .grow{flex:1}
.card .id{font-size:11px;color:var(--ink);letter-spacing:.04em}
.card .dim,.dim{color:var(--dim)}
.card .title{font:600 15px/1.3 Geist,sans-serif;margin:11px 0 8px;letter-spacing:-.01em}
.loop{display:grid;grid-template-columns:19px 1fr;border-top:1px solid var(--soft)}
.loop ol{display:contents;list-style:none}
.loop .side{grid-column:1;position:relative;margin:7px 0;border-left:1px solid var(--cross)}
.loop .side::before,.loop .side::after{content:"";position:absolute;left:0;width:5px;border-top:1px solid var(--cross)}
.loop .side::before{top:0}
.loop .side::after{bottom:0}
.loop .side span{position:absolute;left:5px;top:50%;writing-mode:vertical-rl;transform:translateY(-50%) rotate(180deg);
  font:600 8px 'Geist Mono',monospace;letter-spacing:.24em;text-transform:uppercase;color:var(--dim)}
.loop .step{grid-column:2;display:grid;grid-template-columns:21px 60px 1fr;align-items:baseline;padding:6px 0;
  border-bottom:1px solid var(--soft)}
.loop .step:last-child{border-bottom:0}
.loop .step.cut{border-bottom:1px dashed var(--cross)}
.loop .n{font-size:9.5px;color:var(--dim)}
.loop .k{font-size:9px;font-weight:600;letter-spacing:.12em;text-transform:uppercase;color:var(--ink)}
.loop .t{font-size:11.5px;line-height:1.32;color:var(--mid)}
.loop .t em{display:block;font-style:normal;font-size:9px;line-height:1.4;color:var(--dim);margin-top:2px;
  letter-spacing:.01em}
.loop .step.hot .t{color:var(--hot)}
.loop .step.hot .t::before{content:"\\25A0";font-size:9px;margin-right:6px;vertical-align:1px}
.loop .step:last-child em{display:table;margin-top:5px;padding:2px 6px;border:1px solid var(--mid);
  color:var(--ink);font-size:8px;letter-spacing:.1em;text-transform:uppercase}
"""


def banner_html(theme, data, width, height, social=False):
    stats = [("%d" % data["checks"], "checks"), ("%d" % data["probes"], "live probes"),
             ("%d" % data["rules"], "Sigma rules"), ("0", "dependencies")]
    stat_html = "".join('<div class="stat"><b>%s</b><span>%s</span></div>' % item for item in stats)
    scale = 1.45 if social else 1
    return """<!doctype html><html><head><meta charset="utf-8"><style>%s%s%s%s
.canvas{width:%dpx;height:%dpx;display:grid;grid-template-columns:384px 1fr;gap:24px;align-items:center;
  padding:4px 34px 0 44px}
.zoom{zoom:%s}
.kicker{display:inline-block;margin-top:20px;padding:5px 8px 4px;border:1px solid var(--line);
  font:500 9.5px 'Geist Mono',monospace;letter-spacing:.12em;text-transform:uppercase;color:var(--mid)}
h1{font:600 34px/1.08 Geist,sans-serif;letter-spacing:-.035em;margin:16px 0 14px;white-space:nowrap}
h1 .soft{color:var(--dim)}
.sub{font-size:13.5px;line-height:1.5;color:var(--mid);max-width:380px}
.stats{display:flex;gap:26px;margin-top:22px;border-top:1px solid var(--line)}
.stat{padding:12px 0 0 0}
.stat b{display:block;font:500 21px 'Geist Mono',monospace;letter-spacing:-.02em;margin-bottom:2px}
.stat span{font:500 9px 'Geist Mono',monospace;letter-spacing:.07em;text-transform:uppercase;color:var(--dim);white-space:nowrap}
.url{position:absolute;left:44px;bottom:18px;font:500 10px 'Geist Mono',monospace;letter-spacing:.1em;color:var(--dim)}
.rule{position:absolute;left:0;right:0;top:0;height:3px;background:linear-gradient(90deg,var(--hot) 0 9%%,var(--ink) 9%% 34%%,var(--cross) 34%% 100%%)}
</style></head><body><div class="zoom"><div class="canvas"><div class="rule"></div>
<div><div class="brand"><i></i>STILLOPEN</div>
<div class="kicker">%s</div>
<h1>%s<br><span class="soft">%s</span></h1>
<p class="sub">%s</p>
<div class="stats">%s</div></div>
%s
%s
</div></div></body></html>""" % (
        fonts_css(), theme_css(theme), BASE_CSS, CARD_CSS, width / scale, height / scale, scale,
        html.escape(TAGLINE), html.escape(HEADLINE[0]), html.escape(HEADLINE[1]), html.escape(PITCH), stat_html,
        card(data["showcase"]), '<div class="url">GITHUB.COM/STILLOPEN/STILLOPEN</div>' if social else "")


FLOW_CSS = """
.canvas{width:880px;height:440px;padding:26px 28px 0}
.head{display:flex;justify-content:space-between;align-items:baseline;margin-bottom:18px}
.head .t{font:500 10px 'Geist Mono',monospace;letter-spacing:.14em;color:var(--dim)}
.band{display:grid;grid-template-columns:repeat(5,1fr);column-gap:22px}
.lbl{display:flex;align-items:center;gap:10px;margin-bottom:9px;font:500 9px 'Geist Mono',monospace;
  letter-spacing:.14em;text-transform:uppercase;color:var(--dim)}
.lbl::after{content:"";flex:1;border-top:1px solid var(--line)}
.feeds{height:92px}
.feeds ul{list-style:none;height:100%;display:flex;flex-direction:column;justify-content:flex-end}
.feeds li{position:relative;padding:4px 0 4px 13px;border-top:1px solid var(--soft);font-size:11px;line-height:1.3;
  color:var(--mid)}
.feeds li::before{content:"+";position:absolute;left:0;top:4px;font:500 10px 'Geist Mono',monospace;color:var(--dim)}
.wire{height:24px;position:relative}
.wire svg{position:absolute;left:50%;top:0;width:10px;height:24px;margin-left:-5px;overflow:visible}
.steps .panel{height:132px;padding:12px 13px 0}
.steps .top{display:flex;justify-content:space-between;align-items:baseline}
.steps .n{font:500 10px 'Geist Mono',monospace;color:var(--dim)}
.steps .name{font:600 9.5px 'Geist Mono',monospace;letter-spacing:.16em;text-transform:uppercase}
.steps .big{font:500 34px/1 'Geist Mono',monospace;letter-spacing:-.04em;margin-top:22px}
.steps .big.file{font-size:19px;font-weight:600;letter-spacing:-.02em;line-height:34px}
.steps .cap{margin-top:9px;padding-top:8px;border-top:1px solid var(--soft);font:500 9px 'Geist Mono',monospace;
  letter-spacing:.1em;text-transform:uppercase;color:var(--dim)}
.steps .next{position:absolute;right:-19px;top:50%;width:16px;height:10px;margin-top:-5px;overflow:visible}
.steps .end{background:var(--ink);border-color:var(--ink);color:var(--inv)}
.steps .end .n,.steps .end .cap{color:var(--inv);opacity:.62}
.steps .end .cap{border-top-color:var(--inv);border-top-style:dotted}
.lbl.out{margin-top:24px}
.gives li{list-style:none;padding:6px 0 0;font-size:11.5px;line-height:1.38;color:var(--mid)}
.gives li.hot{color:var(--hot)}
.gives li.hot::before{content:"\\25A0";font-size:9px;margin-right:6px;vertical-align:1px}
"""


def flow_html(theme, data, areas):
    """The loop left to right: what feeds each step above it, its count from the code, what it adds to the report."""
    figures = dict(data, areas=len(areas))
    down = ('<div class="wire"><svg viewBox="0 0 10 24" fill="none" style="stroke:var(--cross);stroke-width:1">'
            '<path d="M5 0 L5 23"/><path d="M1.5 19 L5 23 L8.5 19"/></svg></div>')
    feeds, wires, steps, gives = [], [], [], []
    for index, item in enumerate(FLOW, start=1):
        feeds.append("<ul>%s</ul>" % "".join("<li>%s</li>" % html.escape(text) for text in item["feeds"]))
        wires.append(down)
        figure = ('<div class="big file">%s</div>' % html.escape(item["figure"]) if item["figure"] not in figures
                  else '<div class="big">%d</div>' % figures[item["figure"]])
        arrow = ("" if index == len(FLOW) else
                 '<svg class="next" viewBox="0 0 16 10" fill="none" style="stroke:var(--cross);stroke-width:1">'
                 '<path d="M0 5 L15 5"/><path d="M11 1.5 L15 5 L11 8.5"/></svg>')
        steps.append('<div class="panel%s"><i class="x1"></i><i class="x2"></i><div class="top"><span class="n">%02d'
                     '</span><span class="name">%s</span></div>%s<div class="cap">%s</div>%s</div>'
                     % (" end" if index == len(FLOW) else "", index, item["step"], figure,
                        html.escape(item["label"] % figures), arrow))
        gives.append('<ul><li class="%s">%s</li></ul>' % ("hot" if item.get("hot") else "", html.escape(item["gives"])))
    return """<!doctype html><html><head><meta charset="utf-8"><style>%s%s%s%s</style></head><body>
<div class="canvas"><div class="head"><span class="t">THE LOOP</span><span class="t">ALL READ ONLY</span></div>
<div class="lbl">What feeds each step</div>
<div class="band feeds">%s</div>
<div class="band">%s</div>
<div class="band steps">%s</div>
<div class="lbl out">What each step adds to report.html</div>
<div class="band gives">%s</div>
</div></body></html>""" % (fonts_css(), theme_css(theme), BASE_CSS, FLOW_CSS, "".join(feeds), "".join(wires),
                           "".join(steps), "".join(gives))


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
    return """<!doctype html><html><head><meta charset="utf-8"><style>%s%s%s
.win{width:100%%;height:100vh;margin:0;border:1px solid var(--line);background:#0b0b0b;overflow:hidden}
.bar{height:34px;display:flex;align-items:center;gap:7px;padding:0 13px;border-bottom:1px solid var(--line);background:#111}
.bar i{width:10px;height:10px;border-radius:50%%;border:1px solid #3a3a3a;display:block}
.bar span{flex:1;text-align:center;font:500 11px 'Geist Mono',monospace;color:var(--dim);margin-right:44px}
pre{font:400 11.4px/1.6 'Geist Mono',monospace;color:#cfcfcf;padding:16px 18px 18px;white-space:pre;overflow:hidden}
.prompt{color:var(--ink)}.prompt i{font-style:normal;color:var(--dim)}
.hot{color:#ff5c5c}.b{font-weight:600}.amber{color:#e8b04a}.green{color:#7fc98f}.dim{color:#777}
.gap{color:#555;padding-left:2px}.h{color:var(--ink);font-weight:600;margin-top:12px}
</style></head><body><div class="win"><div class="bar"><i></i><i></i><i></i><span>stillopen hunt, demo logs</span></div>
<pre><div class="prompt"><i>$</i> python3 skills/stillopen/scripts/hunt.py demo-logs/ --config demo/hunt.config.json</div><div> </div>%s<div class="h">Results summary</div>%s</pre>
</div></body></html>""" % (fonts_css(), theme_css("dark"), BASE_CSS.replace("html,body{background:var(--bg);", "html,body{background:#0b0b0b;height:100%;"),
                           body, tail)


# Report screenshots and the tour --------------------------------------------------------------------------------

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


def tour(report, findings):
    ffmpeg = shutil.which("ffmpeg")
    if not ffmpeg:
        raise SystemExit("ffmpeg is needed for the tour")
    showcase = next(item for item in findings["findings"] if item["check_id"] == TOUR_FINDING and item.get("confirmed_live"))
    work = tempfile.mkdtemp(prefix="so-tour-")
    try:
        report = utc_copy(report, work)
        frames = [("#plain", 800, 2.6), ("#security", 800, 2.8), ("#security/findings/" + showcase["id"], 1700, 5.0),
                  ("#security/logs", 800, 2.8), ("#security/explorer", 800, 2.6), ("#security/checks", 800, 2.4)]
        inputs, filters, offset = [], [], 0.0
        fade = 0.45
        for index, (fragment, height, hold) in enumerate(frames):
            still = os.path.join(work, "f%d.png" % index)
            shoot(report_url(report, fragment), still, 1280, height, scale=1, dark=True)
            inputs += ["-loop", "1", "-t", "%.2f" % hold, "-i", still]
            if height > 800:      # a tall page pans down while it holds
                filters.append("[%d:v]crop=1280:800:0:'min(ih-800,max(0,(t-0.8)*(ih-800)/(%.2f-1.6)))',"
                               "setsar=1,fps=12[v%d]" % (index, hold, index))
            else:
                filters.append("[%d:v]crop=1280:800:0:0,setsar=1,fps=12[v%d]" % (index, index))
        chain = "[v0]"
        for index in range(1, len(frames)):
            offset += frames[index - 1][2] - fade
            label = "[x%d]" % index
            filters.append("%s[v%d]xfade=transition=fade:duration=%.2f:offset=%.2f%s"
                           % (chain, index, fade, offset, label))
            chain = label
        filters.append("%sscale=1100:-2:flags=lanczos[out]" % chain)
        out = os.path.join(OUT, "tour.webp")
        subprocess.run([ffmpeg, "-y", "-loglevel", "error"] + inputs +
                       ["-filter_complex", ";".join(filters), "-map", "[out]", "-c:v", "libwebp_anim",
                        "-lossless", "0", "-quality", "78", "-compression_level", "6", "-loop", "0", out], check=True)
        return out
    finally:
        shutil.rmtree(work, ignore_errors=True)


# ------------------------------------------------------------------------------------------------------------------

def area_counts():
    sys.path.insert(0, os.path.join(ROOT, "tools"))
    import checks_table
    labels = checks_table.areas()
    counts = {}
    for name in os.listdir(os.path.join(SKILL, "checks")):
        if not re.match(r"[A-Z]+-\d{3}\.md$", name):
            continue
        with open(os.path.join(SKILL, "checks", name), encoding="utf-8") as handle:
            match = re.search(r"^category:\s*(\S+)", handle.read(), re.M)
        if match:
            counts[match.group(1)] = counts.get(match.group(1), 0) + 1
    return sorted(((labels.get(key, key), count) for key, count in counts.items()), key=lambda item: -item[1])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("names", nargs="*", default=["banner", "social", "flow", "terminal", "shots", "tour"])
    args = parser.parse_args(argv)
    os.makedirs(OUT, exist_ok=True)
    findings, report = demo()
    data = facts(findings)
    made = []
    if "banner" in args.names:
        for theme in ("dark", "light"):
            out = os.path.join(OUT, "banner-%s.png" % theme)
            made.append(pack_png(shoot_html(banner_html(theme, data, 880, 440), out, 880, 440, 2, theme == "dark")))
    if "social" in args.names:
        out = os.path.join(OUT, "social-preview.png")
        made.append(pack_png(shoot_html(banner_html("dark", data, 1280, 640, social=True), out, 1280, 640, 1)))
    if "flow" in args.names:
        areas = area_counts()
        for theme in ("dark", "light"):
            out = os.path.join(OUT, "flow-%s.png" % theme)
            made.append(pack_png(shoot_html(flow_html(theme, data, areas), out, 880, 440, 2, theme == "dark")))
    if "terminal" in args.names:
        out = os.path.join(OUT, "terminal-hunt.png")
        made.append(pack_png(shoot_html(terminal_html(hunt_output()), out, 1180, 548, 2)))
    if "shots" in args.names:
        made += shots(report, findings)
    if "tour" in args.names:
        made.append(tour(report, findings))
    for path in made:
        print("%-28s %6d KB" % (os.path.relpath(path, ROOT).replace(os.sep, "/"), os.path.getsize(path) // 1024))


if __name__ == "__main__":
    main()
