"""NAT-002: an iPhone app whose privacy manifest is missing, or not in the app.

Apple requires an app that uses a "required reason" API to say why in a privacy manifest, PrivacyInfo.xcprivacy, and
refuses uploads without one. Read:

- missing: a Capacitor app with an iOS project (ios/App) that uses the Preferences plugin, which keeps its values in
  UserDefaults, with no PrivacyInfo.xcprivacy in ios/App, or one that does not declare
  NSPrivacyAccessedAPICategoryUserDefaults. Capacitor's own documentation says the app must add the file, with the
  reason CA92.1; the plugin's manifest is separate;
- not shipped: a PrivacyInfo.xcprivacy of any iOS project that its Xcode project does not copy into the app (not in
  the target's Copy Bundle Resources), that git ignores, or that the Xcode project names while the repository does not
  hold it. The next clean build fails, or ships without it. The file holds no secrets.

Low, and about the release rather than an attacker: the source shows whether the file is there; only the built archive
shows what was shipped.
"""
import json
import posixpath
import re

from lib import finding, gitignore, trace

CHECK_ID = "NAT-002"
_NAME = "PrivacyInfo.xcprivacy"
_CONFIGS = ("capacitor.config.ts", "capacitor.config.js", "capacitor.config.json")
_PLAIN = {
    "unshipped": dict(
        headline="Your iPhone app's privacy manifest is not built into it",
        risk="The privacy manifest is in the repository but not in what Xcode builds, or git ignores it, so a clean build "
             "ships without it and Apple refuses the upload.",
        fix_prompt="Fix {check_id}: add {path} to the app target's Copy Bundle Resources in Xcode (it then appears in "
                   "project.pbxproj under PBXResourcesBuildPhase), and commit it if git ignores it. Rebuild from a clean "
                   "checkout and check that the archive holds it."),
}


def run(ctx, spec):
    files = set(ctx.files)
    rules = gitignore.load(ctx)
    findings = []
    for config in sorted(rel for rel in files if posixpath.basename(rel) in _CONFIGS):
        root = posixpath.dirname(config)
        found = _capacitor(ctx, spec, files, root)
        if found:
            findings.append(found)
    for project in sorted(rel for rel in files if rel.endswith(".xcodeproj/project.pbxproj") and not _vendored(rel)):
        findings += _unshipped(ctx, spec, files, rules, project)
    for rel in sorted(rel for rel in files if posixpath.basename(rel) == _NAME and not _vendored(rel)):
        if rules and gitignore.ignored(rules, rel):
            findings.append(_finding(ctx, spec, ctx.location(rel, 1), "ignored:" + rel,
                                     "git ignores %s, so a fresh clone builds without it." % rel, "unshipped"))
    unique = {}
    for item in findings:
        unique.setdefault(item["id"], item)
    return finding.from_findings(CHECK_ID, list(unique.values()), spec["passed_note"])


def _vendored(rel):
    return any(part in ("Pods", "node_modules", "build", "DerivedData") for part in rel.split("/"))


def _join(root, *parts):
    return posixpath.join(root, *parts) if root else posixpath.join(*parts)


def _capacitor(ctx, spec, files, root):
    app = _join(root, "ios", "App")
    project = _join(app, "App.xcodeproj", "project.pbxproj")
    if project not in files or not _uses_preferences(ctx, files, root):
        return None
    manifests = [rel for rel in files if rel.startswith(app + "/") and posixpath.basename(rel) == _NAME and not _vendored(rel)]
    if not manifests:
        where = ctx.location(project, 1)
        return _finding(ctx, spec, where, "missing:" + app,
                        "The iOS app in %s uses Capacitor's Preferences, which keeps its values in UserDefaults, and has no "
                        "%s that says why." % (app, _NAME), None)
    text = ctx.read(manifests[0])
    if "NSPrivacyAccessedAPICategoryUserDefaults" not in text:
        return _finding(ctx, spec, ctx.location(manifests[0], 1), "reason:" + manifests[0],
                        "%s does not declare NSPrivacyAccessedAPICategoryUserDefaults, which Capacitor's Preferences "
                        "uses." % manifests[0], None)
    return None


def _uses_preferences(ctx, files, root):
    manifest = _join(root, "package.json")
    if manifest in files:
        try:
            data = json.loads(ctx.read(manifest))
        except ValueError:
            data = {}
        for key in ("dependencies", "devDependencies"):
            if isinstance(data.get(key), dict) and ("@capacitor/preferences" in data[key] or "@capacitor/storage" in data[key]):
                return True
    return False


def _unshipped(ctx, spec, files, rules, project):
    text = ctx.read(project)
    if _NAME not in text:
        return []
    found = []
    folder = posixpath.dirname(posixpath.dirname(project))
    in_resources = re.search(r"%s in Resources" % re.escape(_NAME), text) is not None
    manifests = [rel for rel in files if rel.startswith(folder + "/" if folder else "") and posixpath.basename(rel) == _NAME
                 and not _vendored(rel)]
    line = next((n for n, row in enumerate(text.splitlines(), 1) if _NAME in row), 1)
    where = ctx.location(project, line)
    if not in_resources:
        found.append(_finding(ctx, spec, where, "resources:" + project,
                              "%s names %s but does not copy it into the app (no Copy Bundle Resources entry)." % (
                                  project, _NAME), "unshipped"))
    if not manifests:
        found.append(_finding(ctx, spec, where, "absent:" + project,
                              "%s names %s, which the repository does not hold, so a fresh clone does not build." % (
                                  project, _NAME), "unshipped"))
    return found


def _finding(ctx, spec, where, key, actually, plain):
    steps = [trace.step("missing" if plain is None else "flaw", actually, where),
             trace.step("note", "The source shows this; only the built archive shows what was shipped"),
             trace.step("impact", "App Store Connect refuses the build, or an update is held until the manifest is added")]
    return finding.make_finding(spec, [where], "code", key=key, trace_steps=steps, actually=actually,
                                **(_PLAIN[plain] if plain else {}))
