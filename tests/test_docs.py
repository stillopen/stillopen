"""The repository's documents: current, consistent with the catalogue, and in the house style."""
import html
import os
import re
import sys
import unittest

import _path  # noqa: F401
from _path import ROOT
from fixtures import specs
from lib import scan, version

sys.path.insert(0, os.path.join(ROOT, "tools"))
import checks_table  # noqa: E402
import detections_table  # noqa: E402
import readme_assets  # noqa: E402

DOCUMENTS = ("README.md", "SECURITY.md", "CONTRIBUTING.md", "CHANGELOG.md", "docs/checks.md", "docs/hunt.md",
             "docs/detections.md")


def read(rel):
    with open(os.path.join(ROOT, *rel.split("/")), encoding="utf-8") as handle:
        return handle.read()


class DocsTest(unittest.TestCase):
    def test_the_check_list_is_current(self):
        self.assertEqual(read("docs/checks.md"), checks_table.generate(),
                         "docs/checks.md is out of date: run py -3 tools/checks_table.py")

    def test_a_pipe_in_a_title_keeps_the_table_whole(self):
        from unittest import mock
        changed = {key: dict(spec) for key, spec in specs().items()}
        changed["DB-003"]["title"] = "Users can change their own plan | role"
        with mock.patch.object(checks_table.speclib, "load_all", return_value=changed):
            text = checks_table.generate()
        rows = [line for line in text.splitlines() if line.startswith("| [")]
        self.assertEqual(len(rows), len(specs()))
        for row in rows:
            self.assertEqual(len(re.findall(r"(?<!\\)\|", row)), 7, row)

    def test_the_detections_list_is_current(self):
        self.assertEqual(read("docs/detections.md"), detections_table.generate(),
                         "docs/detections.md is out of date: run py -3 tools/detections_table.py")
        self.assertIn("](detections.md)", read("docs/hunt.md"))

    def test_the_detections_list_names_every_rule_once(self):
        from lib import hunt_rules
        text = read("docs/detections.md")
        rules = hunt_rules.load_rules(specs=specs()).reported()
        self.assertEqual(len(rules), len(specs()) + len(hunt_rules.pack_files()), "positive control: all loaded")
        for rule in rules:
            self.assertEqual(text.count("| [%s](" % rule.key), 1, rule.key)
        self.assertIn("%d rules: %d in the hunt pack and %d from the checks" % (
            len(rules), len(hunt_rules.pack_files()), len(specs())), text)
        matrix = text.split("## Tactics by source", 1)[1]
        for name in detections_table.logsources.SOURCES:
            self.assertIn("`%s`" % name, matrix.splitlines()[4])

    def test_the_detections_list_says_what_a_rule_needs(self):
        from unittest import mock
        rules, config = detections_table.load()
        by_key = {rule.key: rule for rule in rules}
        self.assertIn("`server_egress_ips` in hunt.config.json", detections_table.needs(by_key["HUNT-006"], config))
        self.assertIn("(a list ships)", detections_table.needs(by_key["WH-001"], config))
        self.assertIn("your app logging `premium_field_served`", detections_table.needs(by_key["PW-001"], config))
        audit = by_key["HUNT-001"]
        with mock.patch.object(audit, "needs", {"audit_command", "statement"}):
            self.assertEqual(detections_table.needs(audit, config), "`audit_command`, `statement`; pgAudit")
        audit.title = "Failed logins | many"
        with mock.patch.object(detections_table, "load", return_value=(rules, config)):
            rows = [line for line in detections_table.generate().splitlines() if line.startswith("| [HUNT-001]")]
        self.assertEqual(len(re.findall(r"(?<!\\)\|", rows[0])), 7, rows[0])

    def test_links_with_anchors_are_checked(self):
        found = re.findall(r"\]\(([^)#\s]+)(?:#[^)\s]*)?\)", "see [a](docs/hunt.md#rules) and [b](missing.md)")
        self.assertEqual(found, ["docs/hunt.md", "missing.md"])

    def test_the_check_list_names_every_check_once(self):
        text = read("docs/checks.md")
        for check_id in specs():
            self.assertEqual(text.count("[%s](" % check_id), 1, check_id)
            self.assertTrue(os.path.isfile(os.path.join(ROOT, "skills", "stillopen", "checks", check_id + ".md")))

    def test_the_readme_counts_match_the_catalogue(self):
        readme = read("README.md")
        self.assertIn("%d checks" % len(specs()), readme)
        self.assertIn("(docs/checks.md)", readme)
        areas = {}
        for spec in specs().values():
            areas[spec["category"]] = areas.get(spec["category"], 0) + 1
        labels = checks_table.areas()
        self.assertIn("%d checks in %s areas" % (len(specs()), _number(len(areas))), readme)
        for category, count in areas.items():
            self.assertRegex(readme, r"\| %s \| %d \|" % (re.escape(labels[category]), count), category)

    def test_the_snapshot_table_names_every_check_that_reads_one(self):
        """references/snapshots.md and SKILL.md tell the user which checks need provider settings: every check whose
        script reads a snapshot, and how many there are."""
        folder = os.path.join(ROOT, "skills", "stillopen", "scripts", "checks")
        reading = set()
        for name in os.listdir(folder):
            if name.endswith(".py") and name != "__init__.py":
                with open(os.path.join(folder, name), encoding="utf-8") as handle:
                    if "ctx.snapshot(" in handle.read():
                        reading.add(name[:-3].upper().replace("_", "-"))
        reference = read("skills/stillopen/references/snapshots.md")
        table = reference.split("## Rules", 1)[0]
        self.assertEqual(set(re.findall(r"\b[A-Z]+-\d{3}\b", table)), reading)
        words = ("zero one two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen "
                 "sixteen seventeen eighteen nineteen twenty").split()
        count = words[len(reading)].capitalize() if len(reading) < len(words) else str(len(reading))
        self.assertIn("%s checks read how" % count, reference)
        self.assertIn("%s checks read provider settings" % count, read("skills/stillopen/SKILL.md"))

    def test_the_readme_rule_counts_match_the_rules(self):
        from lib import hunt_rules
        readme = read("README.md")
        pack, total = len(hunt_rules.pack_files()), len(hunt_rules.load_rules(specs=specs()).reported())
        self.assertEqual(total, pack + len(specs()), "positive control: all loaded")
        self.assertIn('alt="%d Sigma rules"' % total, readme)
        self.assertIn("sigma%%20rules-%d-" % total, readme)
        self.assertIn("%d Sigma rules run over" % total, readme)
        self.assertIn("a pack of %d hunt rules" % pack, readme)
        self.assertIn("a pack of %d hunt rules" % pack, read("skills/stillopen/references/hunt.md"))
        rows = re.findall(r"\n\| [^|\n]+ \| (\d+) \| [^|\n]+ \|", readme.split("## Hunting your logs", 1)[1])
        self.assertEqual(sum(int(count) for count in rows), pack)

    def test_the_readme_install_commands_match_the_manifests(self):
        import json
        readme = read("README.md")
        marketplace = json.loads(read(".claude-plugin/marketplace.json"))
        plugin = marketplace["plugins"][0]["name"]
        self.assertIn("/plugin install %s@%s" % (plugin, marketplace["name"]), readme)
        self.assertIn("/%s:%s" % (plugin, plugin), readme)
        self.assertIn(version.TOOL_VERSION, readme)

    def test_the_changelog_holds_the_current_version(self):
        changelog = read("CHANGELOG.md")
        self.assertIn("## [Unreleased]", changelog)
        self.assertIn("`%s`" % version.TOOL_VERSION, changelog)
        self.assertIn("%d checks" % len(specs()), changelog)

    def test_contributing_lists_every_file_a_check_ships(self):
        text = read("CONTRIBUTING.md")
        for path in ("skills/stillopen/checks/<ID>.md", "skills/stillopen/scripts/checks/<id>.py",
                     "skills/stillopen/hunt/rules/checks/<ID>.json", "tests/test_check_<id>.py",
                     "demo/PLANTED.md", "tools/checks_table.py"):
            self.assertIn(path, text)
        prefixes = sorted({check_id.split("-")[0] for check_id in specs()})
        for prefix in prefixes:
            self.assertIn("| %s |" % prefix, text)

    def test_links_point_at_files(self):
        for rel in DOCUMENTS:
            folder = os.path.dirname(os.path.join(ROOT, *rel.split("/")))
            for target in re.findall(r"\]\(([^)#\s]+)(?:#[^)\s]*)?\)", read(rel)):
                if target.startswith(("http://", "https://")):
                    continue
                self.assertTrue(os.path.exists(os.path.normpath(os.path.join(folder, target))), (rel, target))

    def test_house_style(self):
        for rel in DOCUMENTS:
            self.assertFalse("AI-powered" in read(rel), "%s says AI-powered" % rel)

    def test_no_em_dash_anywhere(self):
        from test_layout import repo_text_files
        dash = chr(0x2014)
        for path in repo_text_files():
            with open(path, encoding="utf-8", errors="replace") as handle:
                self.assertFalse(dash in handle.read(), "%s has an em dash" % os.path.relpath(path, ROOT))


# A finding shaped as the demo's showcase, with made-up values.
SHOWCASE = {
    "check_id": "PW-001", "severity": "high", "cwe": [201], "title": "Paid report sent to free users",
    "trace": [
        {"kind": "entry", "text": "The API answers every signed-in user", "location": {"path": "api/report.ts", "line": 3}},
        {"kind": "flaw", "text": "It sends the paid report whatever the plan",
         "location": {"path": "api/report.ts", "line": 9}},
        {"kind": "request", "text": "As the free account, /api/report answered with report, the same as the paid account got",
         "location": {"path": "GET /api/report as the free account",
                      "snippet": "HTTP 200\nthe same as the paid account: report"}},
    ],
    "detection": {"sigma_rule": "title: Paid field served to a free account\nlogsource:\n    product: webapp\n"
                                "detection:\n    selection:\n        event: paid_field_served\n        plan: free\n"
                                "    condition: selection\nlevel: high\n"},
    "hunt": {"hits": 3, "sources": ["App logs"], "first": "2026-12-02T09:00:00Z", "last": "2026-12-02T11:30:00Z"},
    "fix": {"explanation": "Decide on the server: send the report only to paid plans, and show the upgrade prompt "
                           "otherwise."},
}


def alt_of(readme, src):
    """The alt text of the README's image with this source."""
    match = re.search(r'<img alt="([^"]*)" src="%s"' % re.escape(src), readme)
    return html.unescape(match.group(1)) if match else ""


def visible(page):
    """The words a rendered page draws: its body without tags, spaces collapsed."""
    body = page.split("<body>", 1)[1]
    return " ".join(html.unescape(re.sub(r"<[^>]+>", " ", body)).split())


def counts():
    """The numbers the images show, from the code: checks, live probes (P-01 and the scan's) and Sigma rules."""
    from lib import hunt_rules
    return dict(checks=len(specs()), probes=1 + len(scan.PROBES),
                rules=len(hunt_rules.load_rules(specs=specs()).reported()))


def in_order(text, words):
    """True when each of the words is in the text, in this order."""
    places = [text.find(word) for word in words]
    return -1 not in places and places == sorted(places)


class ImagesTest(unittest.TestCase):
    """The README's images draw the words their alt texts say, and the loop with no step that is not built."""

    def test_the_banner_draws_its_words_and_the_loop(self):
        data = dict(counts(), showcase=SHOWCASE)
        self.assertEqual(readme_assets.LOOP, ("Find", "Prove", "Detect", "Hunt", "Respond"))
        self.assertEqual(sum(count for _side, count in readme_assets.SIDES), len(readme_assets.LOOP))
        for social, width, height in ((False, 880, 440), (True, 1280, 640)):
            with self.subTest(social=social):
                text = visible(readme_assets.banner_html("light", data, width, height, social))
                for words in (readme_assets.TAGLINE,) + readme_assets.HEADLINE + (readme_assets.PITCH,):
                    self.assertIn(words, text)
                for number, label in ((data["checks"], "checks"), (data["probes"], "live probes"),
                                      (data["rules"], "Sigma rules")):
                    self.assertIn("%d %s" % (number, label), text)
                self.assertTrue(in_order(text, ["%02d %s" % pair for pair in enumerate(readme_assets.LOOP, 1)]), text)
                self.assertIn(" ".join(name for name, _count in readme_assets.SIDES) + " 01 Find", text)
                self.assertNotIn("watch", text.lower())
                self.assertNotIn(chr(0x2014), text)

    def test_the_banner_card_takes_each_line_from_the_finding(self):
        self.assertEqual(readme_assets.loop_rows(SHOWCASE), [
            ("Find", "It sends the paid report whatever the plan", "api/report.ts:9", False),
            ("Prove", "As the free account, /api/report answered with report", "HTTP 200, the same as the paid account",
             False),
            ("Detect", "Paid field served to a free account", "event: paid_field_served, plan: free", False),
            ("Hunt", "3 hits in your app logs", "2 Dec 2026, 09:00 to 11:30 UTC", True),
            ("Respond", "Decide on the server: send the report only to paid plans", "Copy fix for Claude", False),
        ])
        self.assertEqual(readme_assets.span("2026-12-02T23:10:00Z", "2026-12-03T01:00:00Z"), "2 Dec to 3 Dec 2026")

    def test_the_banner_alt_says_what_the_banner_draws(self):
        alt = alt_of(read("README.md"), "docs/assets/banner-light.png")
        self.assertTrue(alt, "positive control: the banner's alt text was found")
        for words in (readme_assets.TAGLINE,) + readme_assets.HEADLINE + (readme_assets.PITCH,):
            self.assertIn(words, alt)
        self.assertIn("%(checks)d checks, %(probes)d live probes, %(rules)d Sigma rules and no dependencies" % counts(),
                      alt)
        self.assertTrue(in_order(alt, list(readme_assets.LOOP)), alt)
        self.assertNotRegex(alt, r"(?i)\bwatch")
        self.assertNotIn(chr(0x2014), alt)

    def figures(self):
        """What the flow counts, from the code: the image's counts, the log sources and the areas."""
        from lib import logsources
        areas = readme_assets.area_counts()
        return dict(counts(), sources=len(logsources.SOURCES), areas=len(areas)), areas

    def figure(self, item, figures):
        """A step's count and the words under it, as the flow draws them."""
        if item["figure"] in figures:
            return "%d %s" % (figures[item["figure"]], item["label"] % figures)
        return "%s %s" % (item["figure"], item["label"])

    def test_the_flow_draws_the_loop_and_what_feeds_each_step(self):
        figures, areas = self.figures()
        self.assertEqual([item["step"] for item in readme_assets.FLOW], list(readme_assets.LOOP))
        for theme in ("dark", "light"):
            with self.subTest(theme=theme):
                text = visible(readme_assets.flow_html(theme, figures, areas))
                self.assertTrue(in_order(text, ["%02d %s" % pair for pair in enumerate(readme_assets.LOOP, 1)]), text)
                for item in readme_assets.FLOW:
                    for words in item["feeds"] + (item["gives"], self.figure(item, figures)):
                        self.assertIn(words, text)
                self.assertIn("%d checks in %d areas" % (len(specs()), len(areas)), text)
                self.assertNotIn("watch", text.lower())
                self.assertNotIn(chr(0x2014), text)

    def test_the_flow_alt_names_each_step_and_what_feeds_it(self):
        figures, _areas = self.figures()
        alt = alt_of(read("README.md"), "docs/assets/flow-light.png")
        self.assertTrue(alt, "positive control: the flow's alt text was found")
        self.assertTrue(in_order(alt, ["%s: " % step for step in readme_assets.LOOP]), alt)
        for item in readme_assets.FLOW:
            with self.subTest(item["step"]):
                drawn = self.figure(item, figures)
                if item["figure"] not in figures:
                    drawn = drawn.replace(" ", ", ", 1)
                self.assertIn("%s: %s" % (item["step"], drawn), alt)
                for words in item["feeds"] + (item["gives"],):
                    self.assertIn(words.lower(), alt.lower())
        self.assertNotRegex(alt, r"(?i)\bwatch")


def top_of(readme):
    """The README above its first section, its alt texts left out: what a reader sees before "What it finds"."""
    return re.sub(r'alt="[^"]*"', 'alt=""', readme.split("\n## ", 1)[0])


class ReadmeTopTest(unittest.TestCase):
    """The README's top says what the tool is, and its loop names only what is built."""

    def setUp(self):
        self.top = top_of(read("README.md"))

    def test_the_headline_and_the_toolkit_line(self):
        prose = [block for block in self.top.split("\n\n") if not block.startswith("<")]
        self.assertEqual(prose[0], "**%s**" % " ".join(readme_assets.HEADLINE), "the headline leads")
        self.assertTrue(prose[1].startswith("stillopen is an %s%s" % (readme_assets.TAGLINE[0].lower(),
                                                                    readme_assets.TAGLINE[1:])), prose[1])
        for name in ("Next.js", "Express", "FastAPI", "Supabase", "Stripe", "Vercel"):
            self.assertIn(name, prose[1])
        for words in ("framework", "modern SaaS", "AI-powered"):
            self.assertNotIn(words, self.top)
        self.assertIn("**Status: pre-release (%s).**" % version.TOOL_VERSION, self.top)
        self.assertIn('<a href="#try-the-demo"><b>Try the demo</b></a>', self.top)

    def test_the_loop_names_the_five_steps_in_order(self):
        from lib import hunt_rules
        steps = re.findall(r"^- \*\*(\w+)\.\*\* (.+)$", self.top, re.M)
        self.assertEqual([name for name, _text in steps], list(readme_assets.LOOP))
        says = dict(steps)
        areas = len({spec["category"] for spec in specs().values()})
        rules = hunt_rules.load_rules(specs=specs()).reported()
        self.assertIn("%d checks in %s areas" % (len(specs()), _number(areas)), says["Find"])
        self.assertIn("marks each finding it reproduces as confirmed live", says["Prove"])
        self.assertIn("log signals and a Sigma rule validated with pySigma", says["Detect"])
        self.assertIn("%d Sigma rules run over" % len(rules), says["Hunt"])
        self.assertIn("a fix ready to paste into Claude", says["Respond"])
        self.assertIn("each rule of the hunt pack that fires says what to do next", says["Respond"])
        self.assertNotRegex(self.top, r"(?i)\bwatch")
        self.assertNotRegex(read("README.md"), r"\bWatch\b")
        # What the lines promise holds: every check has its fix, log signals and Sigma rule, and every rule of the
        # pack says what to do next.
        for check_id, spec in specs().items():
            self.assertTrue(spec["fix_prompt"] and spec["log_signals"] and spec["sigma_rule"].strip(), check_id)
        pack = [rule for rule in rules if rule.origin == "pack"]
        self.assertEqual(len(pack), len(hunt_rules.pack_files()), "positive control: the pack was loaded")
        for rule in pack:
            self.assertTrue((rule.plain or {}).get("next"), rule.key)


def _number(count):
    words = ("zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten", "eleven", "twelve")
    return words[count] if count < len(words) else str(count)


if __name__ == "__main__":
    unittest.main()
