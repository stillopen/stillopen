"""CI-004: secret scanning, push protection or default-branch protection off.

Reads the GitHub snapshot: the repository (GET /repos/{owner}/{repo}), its default branch
(GET .../branches/{branch}) and the rules active on it (GET .../rules/branches/{branch}).
Reported when security_and_analysis.secret_scanning or .secret_scanning_push_protection
is disabled, and when the default branch is neither protected nor covered by an active
rule. GitHub returns security_and_analysis only to admins and organisation owners or
security managers, and only for features the plan offers; without it those two parts are
not checked and the result says so. When the rules were not read, the result says that,
apart from the settings.

A plan that offers no rules for a private repository is an answer, not a gap: GitHub says so
when asked for them, snapshot.py records it (branch_rules_unavailable: "plan"), and an
unprotected branch is reported, with what can be done without paying. An unprotected branch
that a workflow deploys to production from on every push is medium rather than low.
"""
import fnmatch
import re

from checks import ci_003
from lib import finding, trace, workflows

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
    # Only a private repository can lack rules for its plan: beside a public one the record is stale, and says nothing.
    no_plan = rules is None and items.get("branch_rules_unavailable") == "plan" and repo.get("private") is not False
    if protected is True or rules:
        pass  # protected, or an active rule covers it
    elif protected is False and (rules is not None or no_plan):
        findings.append(_branch_finding(ctx, spec, branch.get("name") or repo.get("default_branch"), no_plan, unknown))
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


def _branch_finding(ctx, spec, name, no_plan, unknown):
    """The default branch is open. no_plan: because the plan has no rules for it; unknown: what else was not read."""
    shown = name or "the default branch"
    where = finding.location("config", "github: branches." + shown, 1, "protected: false\nactive rules: %s" % (
        "not offered on this plan" if no_plan else "none"), 1)
    steps = [trace.step("setting", "%s is not protected and %s" % (
        shown, "GitHub offers no rules for a private repository on this plan" if no_plan
        else "no ruleset applies to it"), where)]
    plain = dict(_BRANCH_PLAIN)
    deploy = _deploys_from(ctx, name) if name else None
    if deploy is not None:
        rel, line, command = deploy
        steps.append(trace.step("setting", "Every push to %s runs %s" % (shown, command), ctx.location(rel, line)))
        plain.update(severity="medium", headline="Changes can go live from your main branch without review",
                     risk="Your main branch has no protection and every push to it deploys to your live site, so one "
                          "mistaken or stolen push is live at once.")
    steps.append(trace.step("impact", "Changes can be pushed without review, and force pushes can rewrite or "
                                      "delete its history"))
    steps.extend(trace.step("note", "Not checked: " + sentence) for sentence in unknown)
    if no_plan:
        plain.update(_NO_PLAN)
    return finding.make_finding(
        spec, [where], "config", key="branch",
        actually="The default branch %s has no branch protection and %s." % (
            shown, "GitHub offers no rules for it on this plan" if no_plan else "no active rules"),
        trace_steps=steps, **plain)


_NO_PLAN = dict(
    fix_explanation="GitHub offers branch protection and rulesets on a private repository only with a paid plan (Pro, "
                    "Team or Enterprise). Without one, make the deploy wait for the checks instead: turn off your "
                    "host's deploy on every push, and deploy from a workflow whose deploy job needs the test job.",
    fix_diff=" jobs:\n   test:\n     runs-on: ubuntu-latest\n     steps:\n       - run: npm test\n   deploy:\n"
             "+    needs: test\n     runs-on: ubuntu-latest\n",
    fix_prompt="Fix {check_id}: this repository's GitHub plan offers no branch protection. Ask me whether to upgrade "
               "the plan and add a ruleset for the default branch, or to keep the plan and make the deploy job need "
               "the test job in the workflow that deploys.")


def _deploys_from(ctx, branch):
    """(workflow, line, command) of a production deploy that a push to this branch runs with nothing in between, else
    None. A job in an environment may wait for a reviewer there, and a condition counts only when it names this branch
    or the push event, so neither is read as a deploy that happens by itself."""
    for rel in ctx.files:
        if not (rel.startswith(".github/workflows/") and rel.endswith((".yml", ".yaml"))):
            continue
        try:
            doc = workflows.load(ctx.read(rel))
        except workflows.WorkflowError:
            continue
        if not _starts_on_push(doc, branch):
            continue
        for _job_id, job in workflows.jobs(doc):
            if job.get("environment") is not None or not _runs_for(job.get("if"), branch):
                continue
            for step in workflows.steps(job):
                if not _runs_for(step.get("if"), branch):
                    continue
                run_ = step.get("run")
                commands = workflows.commands(run_.text()) if run_ is not None else []
                command = next(filter(None, map(ci_003._deploy_command, commands)), None) or ci_003._deploy_action(step)
                if command:
                    return rel, run_.line if run_ is not None else step.line, _short(command)
    return None


def _short(command):
    """The deploy command without what follows its first words: a token passed as an option is not shown."""
    words = command.split()
    return " ".join(words[:next((k for k, word in enumerate(words) if word.startswith("-")), len(words))][:4])


def _starts_on_push(doc, branch):
    events = workflows.triggers(doc)
    if "push" not in events:
        return False
    node = events["push"]
    wanted, ignored = workflows.branches(node)
    if wanted is None and ignored is None:
        return not (node is not None and node.kind == "map" and (
            node.get("tags") is not None or node.get("tags-ignore") is not None))
    if ignored is not None:
        return not any(fnmatch.fnmatchcase(branch, pattern) for pattern in ignored)
    return any(not pattern.startswith("!") and fnmatch.fnmatchcase(branch, pattern) for pattern in wanted) \
        and not any(pattern.startswith("!") and fnmatch.fnmatchcase(branch, pattern[1:]) for pattern in wanted)


def _runs_for(condition, branch):
    """True when an if: is absent, or one test that holds for a push to this branch (github.ref == 'refs/heads/main',
    github.ref_name == 'main', github.event_name == 'push'), or several of them joined by &&."""
    if condition is None:
        return True
    text = condition.text().strip()
    if text.startswith("${{") and text.endswith("}}"):
        text = text[3:-2].strip()
    name = re.escape(branch)
    test = re.compile(r"github\.(?:ref\s*==\s*'refs/heads/%s'|ref_name\s*==\s*'%s'|event_name\s*==\s*'push')" % (
        name, name))
    return all(test.fullmatch(term.strip().replace('"', "'")) for term in text.split("&&"))


HIDDEN = ("GitHub did not return them: it shows them only to repository admins and to owners and security managers "
          "of the organisation that owns the repository, and not every plan offers them.")
