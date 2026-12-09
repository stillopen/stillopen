"""CI-004: secret scanning, push protection or default-branch protection off.

Reads the GitHub snapshot: the repository (GET /repos/{owner}/{repo}), its default branch
(GET .../branches/{branch}) and the rules active on it (GET .../rules/branches/{branch}).
Reported when security_and_analysis.secret_scanning or .secret_scanning_push_protection
is disabled, and when the default branch is neither protected nor covered by an active
rule. GitHub returns security_and_analysis only to admins and organisation owners or
security managers, and only for features the plan offers; without it those two parts are
not checked and the result says so. When the rules were not read, the result says that,
apart from the settings.
"""
from lib import finding, trace

CHECK_ID = "CI-004"
_FEATURES = (
    ("secret_scanning", "Secret scanning is off",
     "Keys committed to the repository raise no alert, so nobody knows to revoke them",
     dict(headline="GitHub is not checking your code for leaked keys",
          risk="Secret scanning is off for this repository, so GitHub does not warn you when a key is committed.")),
    ("secret_scanning_push_protection", "Push protection is off",
     "A push that holds a key is accepted instead of blocked, so the key lands in the history",
     dict(headline="GitHub does not stop pushes that contain keys",
          risk="Push protection is off, so a commit holding a key is accepted instead of being blocked before it lands.")),
)
_BRANCH_PLAIN = dict(
    headline="Changes can land on your main branch without review",
    risk="Your main branch has no protection and no rules, so anyone who can push can change it directly or rewrite "
         "its history.")


def run(ctx, spec):
    snapshot = ctx.snapshot("github")
    if snapshot is None:
        return finding.result(CHECK_ID, "could_not_check",
                              "No GitHub snapshot was collected, so repository settings were not read.")
    items = snapshot.get("items") if isinstance(snapshot.get("items"), dict) else {}
    repo = items.get("repository") if isinstance(items.get("repository"), dict) else {}
    findings = []
    unknown = []  # sentences, each naming one thing that was not decided and why
    analysis = repo.get("security_and_analysis")
    hidden = []
    for key, text, impact, plain in _FEATURES:
        label = key.replace("_", " ")
        feature = analysis.get(key) if isinstance(analysis, dict) else None
        status = feature.get("status") if isinstance(feature, dict) else None
        if status == "disabled":
            where = finding.location("config", "github: security_and_analysis." + key, 1, "status: disabled", 1)
            findings.append(finding.make_finding(
                spec, [where], "config", key=key,
                actually="%s for %s." % (text, repo.get("full_name") or "the repository"),
                trace_steps=[trace.step("setting", text, where), trace.step("impact", impact)], **plain))
        elif status == "enabled":
            continue
        elif not isinstance(analysis, dict):
            hidden.append(label)
        elif feature is None:
            unknown.append("GitHub returned the security settings without %s." % label)
        else:
            unknown.append("%s has a status this check does not know (%s)." % (label.capitalize(), status))
    if hidden:
        unknown.insert(0, "The GitHub snapshot does not record %s. %s" % (" or ".join(hidden), HIDDEN))
    branch = items.get("default_branch") if isinstance(items.get("default_branch"), dict) else None
    rules = items.get("branch_rules") if isinstance(items.get("branch_rules"), list) else None
    protected = branch.get("protected") if branch is not None else None
    if protected is True or rules:
        pass  # protected, or an active rule covers it
    elif protected is False and rules is not None:
        name = branch.get("name") or repo.get("default_branch") or "the default branch"
        where = finding.location("config", "github: branches." + name, 1, "protected: false\nactive rules: none", 1)
        steps = [trace.step("setting", "%s is not protected and no ruleset applies to it" % name, where),
                 trace.step("impact", "Changes can be pushed without review, and force pushes can rewrite or "
                                      "delete its history")]
        steps.extend(trace.step("note", "Not checked: " + sentence) for sentence in unknown)
        findings.append(finding.make_finding(
            spec, [where], "config", key="branch",
            actually="The default branch %s has no branch protection and no active rules." % name,
            trace_steps=steps, **_BRANCH_PLAIN))
    elif protected is False:
        unknown.append("The default branch has no branch protection, but its rules were not read, so whether a "
                       "ruleset covers it is not known.")
    elif rules is not None:
        unknown.append("The default branch was not read and no active rule covers it, so whether it is protected is "
                       "not known.")
    else:
        unknown.append("Neither the default branch nor its rules were read.")
    if not findings and unknown:
        return finding.result(CHECK_ID, "could_not_check", " ".join(unknown))
    if findings and unknown:
        return finding.result(CHECK_ID, "failed", "Also not checked: " + " ".join(unknown), findings)
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])


HIDDEN = ("GitHub did not return them: it shows them only to repository admins and to owners and security managers "
          "of the organisation that owns the repository, and not every plan offers them.")
