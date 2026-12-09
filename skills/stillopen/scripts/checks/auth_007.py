"""AUTH-007: Supabase sign-in and sign-up with no bot defence (captcha off).

Reads the Supabase snapshot's auth settings. Reported when security_captcha_enabled is
off while email or phone sign-in is on, since those are the flows bots hammer (sign-up,
password sign-in, one-time codes, password recovery). Without a snapshot, or without the
setting in it, the check could not decide.
"""
from lib import finding, trace

CHECK_ID = "AUTH-007"
SETTING = "security_captcha_enabled"


def run(ctx, spec):
    snapshot = ctx.snapshot("supabase")
    if snapshot is None:
        return finding.result(CHECK_ID, "could_not_check",
                              "No Supabase snapshot was collected, so the captcha setting was not read.")
    auth = (snapshot.get("items") or {}).get("auth") or {}
    if SETTING not in auth:
        return finding.result(CHECK_ID, "could_not_check", "The Supabase snapshot does not record the captcha setting.")
    email = auth.get("external_email_enabled", True) is not False
    phone = auth.get("external_phone_enabled") is True
    if auth[SETTING] is True or not (email or phone):
        return finding.result(CHECK_ID, "passed", spec["passed_note"])
    flows = " and ".join(name for name, on in (("email", email), ("phone", phone)) if on)
    snippet = "\n".join("%s: %s" % (key, _text(auth.get(key))) for key in
                        (SETTING, "external_email_enabled", "external_phone_enabled", "disable_signup"))
    location = finding.location("config", "supabase: auth." + SETTING, 1, snippet, 1)
    return finding.from_findings(CHECK_ID, [finding.make_finding(
        spec, [location], "config", key="captcha",
        actually="Supabase captcha is off while %s sign-in is on." % flows,
        trace_steps=[trace.step("setting", "Captcha is off for sign-up, sign-in and password recovery", location),
                     trace.step("impact", "Scripts can create accounts, guess passwords and send sign-in emails "
                                          "or texts at whatever rate the other limits allow")])], spec["passed_note"])


def _text(value):
    return "not recorded" if value is None else ("true" if value is True else "false" if value is False else str(value))
