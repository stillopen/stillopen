"""AUTH-002: a redirect allowlist wildcard on a shared hosting suffix (Supabase snapshot)."""
from lib import finding, hosts, trace

CHECK_ID = "AUTH-002"


def allowlist(snapshot):
    """The auth redirect allowlist from a Supabase snapshot, or None when absent."""
    auth = (snapshot.get("items") or {}).get("auth") or {}
    entries = auth.get("uri_allow_list")
    if entries is None:
        return None
    if isinstance(entries, str):
        entries = entries.split(",")
    return [entry.strip() for entry in entries if entry and entry.strip()]


def run(ctx, spec):
    snapshot = ctx.snapshot("supabase")
    if snapshot is None:
        return finding.result(CHECK_ID, "could_not_check",
                              "No Supabase snapshot was collected, so the redirect allowlist was not read.")
    entries = allowlist(snapshot)
    if entries is None:
        return finding.result(CHECK_ID, "could_not_check",
                              "The Supabase snapshot has no auth.uri_allow_list.")
    snippet = "\n".join(entries)
    findings = []
    for index, entry in enumerate(entries):
        scheme = entry.split("://", 1)[0].lower() if "://" in entry else ""
        if scheme and scheme not in ("http", "https", "*"):
            continue    # an app's own scheme (com.acme.app://**, exp://**) opens an installed app, never a website
        suffix = hosts.shared_wildcard_suffix(entry)
        if suffix is None:
            continue
        reach = "any host at all" if suffix == "" else \
            "every site on %s, where anyone can register a subdomain" % suffix
        plain = "any site at all" if suffix == "" else "any site on %s" % suffix
        location = finding.location("config", "supabase: auth.uri_allow_list", index + 1, snippet, 1)
        findings.append(finding.make_finding(
            spec, [location], "config", key=entry,
            actually="The redirect allowlist accepts %s, which matches %s." % (entry, reach),
            trace_steps=[
                trace.step("setting", "Your login settings accept %s" % plain, location),
                trace.step("impact", "A real password-reset or sign-in email can deliver a user's login "
                                     "to a site the attacker controls"),
            ],
        ))
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])
