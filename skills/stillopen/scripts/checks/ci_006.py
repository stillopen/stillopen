"""CI-006: known vulnerabilities in dependencies, as GitHub reports them.

stillopen does not scan dependencies itself. It reads the open Dependabot alerts in the GitHub snapshot
(GET /repos/{owner}/{repo}/dependabot/alerts?state=open), so that a report never stays silent about one.

One finding for each package, at the most severe of its alerts, naming the advisories and the first version that
fixes them all. A package that only builds or tests the app (the alert's scope is development) is one level lower than
GitHub rates it, since it does not reach users; one that ships with the app keeps GitHub's level. A repository where
GitHub says Dependabot alerts are off is a low finding: nothing tells its owner about a vulnerable dependency.

When the snapshot holds no alerts, because it was not collected or the token could not read them, the result says the
alerts were not read rather than passing.
"""
import re

from lib import finding, trace

CHECK_ID = "CI-006"
_LEVELS = ("low", "medium", "high", "critical")
_OFF = dict(
    severity="low",
    headline="GitHub is not telling you about vulnerable dependencies",
    risk="Dependabot alerts are off for this repository, so nothing warns you when a package you depend on has a known "
         "vulnerability.",
    should="Dependabot alerts are on, and the open ones are fixed or reviewed.",
    actually="Dependabot alerts are off for the repository.",
    fix_prompt="Fix {check_id}: turn on Dependabot alerts in the repository's settings (Advanced Security). They are "
               "free for every repository. Then collect the GitHub snapshot again.")


def run(ctx, spec):
    snapshot = ctx.snapshot("github")
    if snapshot is None:
        return finding.result(CHECK_ID, "could_not_check",
                              "No GitHub snapshot was collected, so Dependabot alerts were not read.")
    items = snapshot.get("items") if isinstance(snapshot.get("items"), dict) else {}
    if items.get("dependabot_alerts_unavailable") == "off":
        where = finding.location("config", "github: dependabot alerts", 1, "Dependabot alerts are disabled", 1)
        return finding.from_findings(CHECK_ID, [finding.make_finding(
            spec, [where], "config", key="off",
            trace_steps=[trace.step("setting", "GitHub says Dependabot alerts are disabled for this repository", where),
                         trace.step("impact", "Nobody is told when a dependency has a known vulnerability")], **_OFF)],
            spec["passed_note"])
    alerts = items.get("dependabot_alerts")
    if not isinstance(alerts, list):
        return finding.result(CHECK_ID, "could_not_check",
                              "The GitHub snapshot does not hold Dependabot alerts, so they were not read. Reading them "
                              "needs a token with the security_events scope, or Dependabot alerts read access.")
    packages = {}
    for alert in alerts:
        if isinstance(alert, dict) and alert.get("package") and alert.get("severity") in _LEVELS:
            packages.setdefault((alert.get("ecosystem") or "", alert["package"]), []).append(alert)
    findings = [_finding(ctx, spec, ecosystem, name, found) for (ecosystem, name), found in sorted(packages.items())]
    return finding.from_findings(CHECK_ID, findings, "GitHub reports no open Dependabot alert for the repository.")


def _finding(ctx, spec, ecosystem, name, alerts):
    worst = max(_LEVELS.index(alert["severity"]) for alert in alerts)
    ships = any(alert.get("scope") != "development" for alert in alerts)
    level = _LEVELS[worst if ships else max(0, worst - 1)]
    advisories = sorted({alert.get("ghsa") or alert.get("cve") for alert in alerts if alert.get("ghsa") or alert.get("cve")})
    fixed = sorted({alert["fixed"] for alert in alerts if alert.get("fixed")}, key=_version)
    manifest = next((alert.get("manifest") for alert in alerts if alert.get("manifest")), None)
    where = _place(ctx, manifest, name) or finding.location("config", "github: dependabot alert %s" % name, 1,
                                                              ", ".join(advisories), 1)
    role = "ships with the app" if ships else "only builds or tests the app"
    steps = [trace.step("setting", "GitHub has %d open %s alert%s for %s (%s): %s" % (
                 len(alerts), _LEVELS[worst], "" if len(alerts) == 1 else "s", name, ecosystem or "a package",
                 ", ".join(advisories) or "no advisory id"), where),
             trace.step("note", "The package %s" % role),
             trace.step("impact", "A known vulnerability stays in the %s until the package is updated" % (
                 "app" if ships else "build"))]
    return finding.make_finding(
        spec, [where], "config", key="%s:%s" % (ecosystem, name), trace_steps=steps, severity=level,
        actually="%s %s has %s open Dependabot alert%s (%s, %s), and %s%s." % (
            ecosystem or "The package", name, len(alerts), "" if len(alerts) == 1 else "s", _LEVELS[worst],
            ", ".join(advisories[:4]) + (" and more" if len(advisories) > 4 else ""), role,
            "; %s fixes %s" % (fixed[-1], "it" if len(alerts) == 1 else "them") if fixed else "; no fixed version yet"))


def _place(ctx, manifest, name):
    """The line of the manifest that names the package, when the repository holds that file."""
    if not manifest or manifest not in ctx.files:
        return None
    lines = ctx.read(manifest).splitlines()
    quoted = re.compile(r"[\"'/]%s[\"'@=<>~^ ]" % re.escape(name))
    line = next((n for n, text in enumerate(lines, 1) if quoted.search(text) or text.strip().startswith(name)), 1)
    return ctx.location(manifest, line)


def _version(text):
    return [int(part) if part.isdigit() else 0 for part in re.split(r"[.\-+]", text)]
