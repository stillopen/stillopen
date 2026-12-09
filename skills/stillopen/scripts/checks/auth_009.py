"""AUTH-009: accounts made without confirming the email address (or phone number).

Reads the Supabase snapshot's auth settings. Reported when sign-up is open (disable_signup is
not true) and email sign-in is on (external_email_enabled, on unless recorded off) with
mailer_autoconfirm true, which means confirmation is off; or phone sign-in is on
(external_phone_enabled) with sms_autoconfirm true. Without a snapshot, or without
mailer_autoconfirm in it, the check could not decide; the live scan's P-02 reads the same
from the project's public auth settings.

The CLI's project config is not read: it describes the developer's local stack, where email
confirmation is off by default, not the hosted project.
"""
from lib import finding, trace

CHECK_ID = "AUTH-009"
_KEYS = ("disable_signup", "external_email_enabled", "mailer_autoconfirm", "external_phone_enabled", "sms_autoconfirm")


def unconfirmed(signup_open, email_on, email_auto, phone_on, phone_auto):
    """The sign-in channels that create working accounts without confirming them: ["email"], ["email", "phone"]..."""
    if not signup_open:
        return []
    return [name for name, on, auto in (("email", email_on, email_auto), ("phone", phone_on, phone_auto))
            if on and auto is True]


def run(ctx, spec):
    snapshot = ctx.snapshot("supabase")
    if snapshot is None:
        return finding.result(CHECK_ID, "could_not_check", "No Supabase snapshot was collected, so the email "
                                                           "confirmation setting was not read (the live scan's P-02 "
                                                           "reads it).")
    auth = (snapshot.get("items") or {}).get("auth") or {}
    if not isinstance(auth.get("mailer_autoconfirm"), bool):      # missing, or recorded as null
        return finding.result(CHECK_ID, "could_not_check", "The Supabase snapshot does not record the email "
                                                           "confirmation setting (mailer_autoconfirm).")
    channels = unconfirmed(auth.get("disable_signup") is not True, auth.get("external_email_enabled", True) is not False,
                           auth.get("mailer_autoconfirm"), auth.get("external_phone_enabled") is True,
                           auth.get("sms_autoconfirm"))
    if not channels:
        note = "Sign-up is closed." if auth.get("disable_signup") is True else spec["passed_note"]
        return finding.result(CHECK_ID, "passed", note)
    key = "mailer_autoconfirm" if "email" in channels else "sms_autoconfirm"
    snippet = "\n".join("%s: %s" % (name, _text(auth.get(name))) for name in _KEYS if name in auth)
    here = finding.location("config", "supabase: auth." + key, 1, snippet, 1)
    return finding.from_findings(CHECK_ID, [make(spec, channels, here)], spec["passed_note"])


def make(spec, channels, here, live=None):
    """The finding, from the snapshot (here, a location) or from P-02 (here None, live {"location", "step"})."""
    what = " and ".join("%s addresses" % name if name == "email" else "phone numbers" for name in channels)
    steps = []
    if here is not None:
        steps.append(trace.step("flaw", "Sign-up is open and %s are not confirmed" % what, here))
    if live is not None:
        steps.append(live["step"])
    steps.append(trace.step("impact", "Anyone signs up with an address they do not own and uses the account at once"))
    locations = ([here] if here is not None else []) + ([live["location"]] if live is not None else [])
    return finding.make_finding(
        spec, locations, "probe" if live is not None else "config",
        key="P-02 unconfirmed" if live is not None else "unconfirmed", trace_steps=steps,
        confirmed_live=live is not None,
        title=spec["title"] + (" (confirmed live)" if live is not None else ""),
        actually="Sign-up is open, and new accounts work without confirming their %s." % what)


def _text(value):
    return "not set" if value is None else str(value).lower()
