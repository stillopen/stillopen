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
import attack_catalog  # noqa: E402
import attack_layer  # noqa: E402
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

    def test_the_attack_layer_is_current(self):
        self.assertEqual(read("docs/attack-layer.json"), attack_layer.generate(),
                         "docs/attack-layer.json is out of date: run py -3 tools/attack_layer.py")
        self.assertIn("(%s)" % detections_table.NAVIGATOR_URL, read("docs/detections.md"))
        self.assertTrue(detections_table.NAVIGATOR_URL.endswith(
            "%2Fstillopen%2Fstillopen%2Fmain%2Fdocs%2Fattack-layer.json"))

    def test_the_attack_layer_counts_every_tagged_rule(self):
        """Navigator's layer format 4.5: a name, a domain, versions with layer 4.5 and navigator 4.9.0 or later, and
        techniques that each have an id. A technique's score is the number of rules tagged with it or with one of
        its sub-techniques, and its metadata names each of them."""
        import json
        layer = json.loads(read("docs/attack-layer.json"))
        self.assertEqual((layer["domain"], layer["versions"]["layer"]), ("enterprise-attack", "4.5"))
        self.assertTrue(layer["name"])
        rules, _config = detections_table.load()
        expected = {}
        for rule in rules:
            for technique_id, _link in detections_table.techniques(rule):
                for counted in {technique_id.upper(), technique_id.upper().split(".", 1)[0]}:
                    expected.setdefault(counted, set()).add(rule.key)
        found = {item["techniqueID"]: item for item in layer["techniques"]}
        self.assertEqual(set(found), set(expected))
        for technique_id, keys in expected.items():
            item = found[technique_id]
            self.assertRegex(technique_id, r"^T\d{4}(\.\d{3})?$")
            self.assertEqual(item["score"], len(keys), technique_id)
            self.assertEqual({entry["name"] for entry in item["metadata"]}, keys, technique_id)
            self.assertNotIn("tactic", item, "a tactic would hide the technique under its other tactics")
        self.assertTrue(found["T1110"].get("showSubtechniques"), "T1110 has rules on its sub-techniques")
        self.assertEqual(layer["versions"]["attack"], attack_catalog.ATTACK_VERSION.split(".")[0])

    def test_rules_use_the_attack_version_of_the_catalog(self):
        """Every ATT&CK tag a rule carries is in tools/attack_catalog.py (MITRE's data for its version), and the hunt's
        own tactic list is the catalog's, in the matrix's order: a retired tactic or revoked technique (Defense
        Evasion and T1562 before ATT&CK 20) fails here."""
        from lib import hunt_summary
        self.assertEqual(hunt_summary.TACTICS, tuple(key for key, _name in attack_catalog.TACTICS))
        rules, _config = detections_table.load()
        for rule in rules:
            for tag in detections_table.tags(rule):
                if not tag.startswith("attack."):
                    continue
                name = tag[len("attack."):]
                found = hunt_summary.technique(tag)
                with self.subTest(rule=rule.key, tag=tag):
                    if found:
                        self.assertIn(found[0], attack_catalog.TECHNIQUES)
                    else:
                        self.assertIn(name, hunt_summary.TACTICS)
        for technique_id, (name, tactics) in attack_catalog.TECHNIQUES.items():
            self.assertTrue(name and tactics, technique_id)
            self.assertLessEqual(set(tactics), set(hunt_summary.TACTICS), technique_id)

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
        rows = re.findall(r"\n\| [^|\n]+ \| (\d+) \| [^|\n]+ \|", readme.split("## Log hunting", 1)[1])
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
        """Plain statements of what the tool does: no sales words."""
        words = ("AI-powered", "purple-team", "blazing", "seamless", "effortless", "supercharge", "unleash",
                 "game-changing", "cutting-edge", "world-class", "revolutionary", "next-generation", "state-of-the-art",
                 "attack your", "catch the attack")
        for rel in DOCUMENTS:
            text = read(rel).lower()
            for word in words:
                self.assertNotIn(word.lower(), text, "%s says %s" % (rel, word))

    def test_no_em_dash_anywhere(self):
        from test_layout import repo_text_files
        dash = chr(0x2014)
        for path in repo_text_files():
            with open(path, encoding="utf-8", errors="replace") as handle:
                self.assertFalse(dash in handle.read(), "%s has an em dash" % os.path.relpath(path, ROOT))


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


def section(readme, heading):
    """The README's section under this heading, up to the next one."""
    return readme.split("\n## %s\n" % heading, 1)[1].split("\n## ", 1)[0]


class ImagesTest(unittest.TestCase):
    """The README's images draw what their alt texts say, with the counts from the code."""

    def test_the_counts_are_the_code_s(self):
        self.assertEqual(readme_assets.counts(), counts())

    def test_the_pipeline_draws_every_box(self):
        data = counts()
        name, lines = readme_assets.AUDIT
        for theme in ("dark", "light"):
            with self.subTest(theme=theme):
                text = visible(readme_assets.pipeline_html(theme, data))
                self.assertTrue(in_order(text, list(readme_assets.HEADERS)), text)
                for row in readme_assets.PIPELINE:
                    for key in ("source", "detail", "script", "via", "writes"):
                        if row.get(key):
                            self.assertIn(row[key], text)
                    if row.get("does"):
                        self.assertIn(row["does"] % data, text)
                self.assertEqual(text.count("ASKS FIRST"), sum(1 for row in readme_assets.PIPELINE if row["ask"]))
                self.assertTrue(in_order(text, [name] + [line % data for line in lines]), text)
                for output in readme_assets.OUTPUTS:
                    self.assertIn(output, text)
                for words in ("%(checks)d checks", "%(probes)d read-only probes", "%(rules)d Sigma rules"):
                    self.assertIn(words % data, text)
                self.assertIn(readme_assets.LEGEND, text)

    def test_the_pipeline_names_scripts_that_exist(self):
        scripts = os.path.join(ROOT, "skills", "stillopen", "scripts")
        names = [readme_assets.AUDIT[0]]
        for row in readme_assets.PIPELINE:
            names += row["script"].split(", ") if row.get("script") else []
        self.assertGreater(len(names), 4, "positive control: the scripts were read")
        for name in names:
            self.assertTrue(os.path.isfile(os.path.join(scripts, name)), name)

    def test_the_pipeline_alt_is_the_diagram_in_words(self):
        readme = read("README.md")
        self.assertEqual(alt_of(readme, "docs/assets/pipeline-light.png"), readme_assets.pipeline_alt(counts()))
        self.assertIn('srcset="docs/assets/pipeline-dark.png"', readme)

    def test_the_measurements_draw_every_bar(self):
        findings, true, false = readme_assets.MEASURED_ALL
        for theme in ("dark", "light"):
            with self.subTest(theme=theme):
                text = visible(readme_assets.measured_html(theme))
                for check, what, count, t, f in readme_assets.MEASURED:
                    self.assertIn("%s %s" % (check, what), text)
                    self.assertIn("%d%% %d findings" % (round(100.0 * t / (t + f)), count), text)
                self.assertIn("every check: %d%%" % round(100.0 * true / (true + false)), text)
                self.assertIn("%s findings labelled" % format(findings, ","), text)

    def test_the_measurements_alt_and_table_match_the_chart(self):
        readme = read("README.md")
        self.assertEqual(alt_of(readme, "docs/assets/measured-light.png"), readme_assets.measured_alt())
        self.assertIn('srcset="docs/assets/measured-dark.png"', readme)
        measured = section(readme, "Measured on public code")
        for check, what, count, t, f in readme_assets.MEASURED:
            self.assertIn("| %s | %s | %d | %d%% |" % (check, what, count, round(100.0 * t / (t + f))), measured)
        findings, true, false = readme_assets.MEASURED_ALL
        self.assertIn("| Every check | | %s | %d%% |" % (format(findings, ","), round(100.0 * true / (true + false))),
                      measured)
        self.assertIn("%s labelled findings" % format(findings, ","), measured)

    def test_the_attack_chart_counts_the_rules_tactic_by_tactic(self):
        data = readme_assets.attack_counts()
        self.assertEqual(data["rules"], counts()["rules"])
        self.assertGreaterEqual(readme_assets.ATTACK_SCALE, max(count for count, _found in data["tactics"].values()))
        for theme in ("dark", "light"):
            with self.subTest(theme=theme):
                text = visible(readme_assets.attack_html(theme, data))
                names = [name for _key, name in readme_assets.ATTACK_TACTICS]
                self.assertTrue(in_order(text, names), text)
                bars = []          # the counts are drawn last, over the grid, in the tactics' order
                for key, name in readme_assets.ATTACK_TACTICS:
                    count, found = data["tactics"][key]
                    bars.append(str(count) if count else "no rules")
                    for technique, _rules in found[:2]:
                        self.assertIn(key, readme_assets.TECHNIQUES[technique][1])
                    if count:
                        self.assertIn("%s %s" % (name, readme_assets.attack_shown(found)), text)
                self.assertIn(" ".join(bars) + " " + readme_assets.ATTACK_NOTE, text)

    def test_the_attack_alt_is_the_chart_in_words(self):
        readme = read("README.md")
        self.assertEqual(alt_of(readme, "docs/assets/attack-light.png"),
                         readme_assets.attack_alt(readme_assets.attack_counts()))
        self.assertIn('srcset="docs/assets/attack-dark.png"', readme)

    def test_the_social_preview_draws_the_summary_and_the_counts(self):
        text = visible(readme_assets.social_html(counts()))
        self.assertTrue(text.startswith("stillopen " + readme_assets.SUMMARY), text)
        self.assertIn(readme_assets.social_facts(counts()), text)

    def test_every_image_in_assets_is_shown_with_an_alt_text(self):
        readme = read("README.md")
        shown = set(re.findall(r'(?:src|srcset)="docs/assets/([^"]+)"', readme))
        folder = os.path.join(ROOT, "docs", "assets")
        self.assertEqual(shown, set(os.listdir(folder)) - {"social-preview.png"},
                         "an image in docs/assets that the README does not show, or the other way round")
        for alt in re.findall(r'<img alt="([^"]*)" src="docs/assets/', readme):
            self.assertTrue(alt.strip())


def top_of(readme):
    """The README above its first section, its alt texts left out."""
    return re.sub(r'alt="[^"]*"', 'alt=""', readme.split("\n## ", 1)[0])


class ReadmeTopTest(unittest.TestCase):
    """The README says what the tool is, with the counts from the code."""

    def setUp(self):
        self.readme = read("README.md")
        self.top = top_of(self.readme)

    def test_the_title_and_the_summary(self):
        lines = self.readme.splitlines()
        self.assertEqual(lines[0], "# stillopen")
        self.assertEqual(lines[2], readme_assets.SUMMARY)
        for name in ("Next.js", "Express", "FastAPI", "Supabase", "Stripe", "Vercel"):
            self.assertIn(name, lines[2])
        self.assertIn("**Status: pre-release (%s).**" % version.TOOL_VERSION, self.top)

    def test_the_stage_table_holds_the_counts(self):
        stages = dict(re.findall(r"^\| ([A-Z][a-z ]+) \| (.+) \|$", self.top, re.M))
        stages.pop("Stage")
        self.assertEqual(list(stages), ["Static analysis", "Live verification", "Detection", "Log hunting",
                                        "Reporting"])
        data = counts()
        areas = len({spec["category"] for spec in specs().values()})
        self.assertIn("%d checks in %s areas" % (data["checks"], _number(areas)), stages["Static analysis"])
        self.assertIn("%d read-only probes" % data["probes"], stages["Live verification"])
        self.assertIn("log signals and a Sigma rule, validated with pySigma", stages["Detection"])
        self.assertIn("%d Sigma rules run over" % data["rules"], stages["Log hunting"])
        # What the table and the example finding say each check has.
        for check_id, spec in specs().items():
            self.assertTrue(spec["fix_prompt"] and spec["log_signals"] and spec["sigma_rule"].strip(), check_id)

    def test_the_probe_table_names_every_probe_once(self):
        rows = re.findall(r"^\| (P-\d\d) \| .+ \| ([A-Z0-9, -]+) \|$", section(self.readme, "Live verification"),
                          re.M)
        self.assertEqual([probe for probe, _checks in rows],
                         ["P-01"] + sorted("P-" + key[1:] for key in scan.PROBES))
        for probe, checks in rows:
            for check_id in checks.split(", "):
                self.assertIn(check_id, specs(), probe)

    def test_the_example_finding_matches_its_check_and_the_demo(self):
        import json
        block = section(self.readme, "Example finding").split("```json\n", 1)[1].split("```", 1)[0]
        finding = json.loads(block)
        spec = specs()[finding["check_id"]]
        for key in ("title", "severity", "cwe", "asvs"):
            self.assertEqual(finding[key], spec[key], key)
        place = finding["files"][0]
        with open(os.path.join(ROOT, "demo", "vulnerable-app", *place["path"].split("/")), encoding="utf-8") as handle:
            line = handle.read().splitlines()[place["line"] - 1]
        self.assertIn("subscriptions", line)
        self.assertEqual([step["kind"] for step in finding["trace"]],
                         ["entry", "flaw", "missing", "request", "request", "impact"])


def _number(count):
    words = ("zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten", "eleven", "twelve",
             "thirteen", "fourteen", "fifteen")
    return words[count] if count < len(words) else str(count)


if __name__ == "__main__":
    unittest.main()
