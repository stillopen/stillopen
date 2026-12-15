"""Vercel's activity log, Stripe's activity log and the newer Stripe event fields, on records shaped as the
vendors' references show them (December 2026), with the other shapes they come in."""
import io
import json
import os
import shutil
import tempfile
import unittest

import _path  # noqa: F401
import hunt
from hunt_helpers import user_rules
from lib import hunt_commands, hunt_engine, logsources
from lib.timeparse import iso

# The research's example, as `vercel activity --all --json` prints it (events and scope).
VERCEL_PULL = {"id": "uev_9Qk1", "type": "env-variable-read:cli:env:pull", "createdAt": 1796436669000,
               "text": "dev-2 pulled environment variables for acme-web", "principalId": "usr_7Hx",
               "principal": {"type": "user", "username": "dev-2"}, "tokenId": "tkn_3Fa", "viaIds": []}
VERCEL_TOKEN = {"id": "uev_9Qk2", "type": "user-token-created", "createdAt": 1796436700000,
                "text": "dev-2 created a token", "principalId": "usr_7Hx", "userId": "usr_7Hx",
                "principal": {"type": "user", "username": "dev-2", "email": "dev-2@acme.example"},
                "via": [{"id": "int_1", "type": "integration"}], "sessionId": "ses_1", "requestId": "req_1",
                "payload": {"projectName": "acme-web", "projectId": "prj_1"}}
CLI_PAGE = {"events": [VERCEL_PULL, VERCEL_TOKEN], "scope": {"teamSlug": "acme"}, "pagination": {"next": 17964}}

# The research's example of an activity log entry (a public preview).
STRIPE_ADDED = {"id": "accact_1Tf", "object": "v2.iam.activity_log", "created": "2026-12-05T02:11:09.000Z",
                "type": "payout_destination_added", "livemode": True, "context": "acct_1Qx",
                "actor": {"type": "user", "user": {"email": "ops@acme.example"}}, "details": {"type": "payout"},
                "request": None}
STRIPE_KEY = {"id": "accact_2Ab", "object": "v2.iam.activity_log", "created": "2026-12-05T03:00:00.000Z",
              "type": "api_key_created", "livemode": True, "context": "acct_1Qx",
              "actor": {"type": "api_key", "api_key": {"id": "rk_id_1"}},
              "related_object": {"id": "key_1", "type": "api_key"}, "request": {"id": "req_9"}}
V2_PAGE = {"data": [STRIPE_ADDED, STRIPE_KEY], "next_page_url": "/v2/iam/activity_logs?page=abc",
           "previous_page_url": None}


def event(type_, obj, previous=None, created=1796436669):
    data = {"object": obj}
    if previous is not None:
        data["previous_attributes"] = previous
    return {"id": "evt_" + type_.replace(".", "_"), "object": "event", "type": type_, "created": created,
            "livemode": True, "data": data}


def fields_of(source, record):
    events = logsources.events_from_records(source, [record])
    return {key: value for key, value in events[0].items() if not key.startswith("_")}


class VercelActivityTest(unittest.TestCase):
    def test_the_research_record(self):
        self.assertEqual(fields_of("vercel-activity", VERCEL_PULL), {
            "type": "env-variable-read:cli:env:pull", "text": "dev-2 pulled environment variables for acme-web",
            "principal_id": "usr_7Hx", "principal_type": "user", "principal": "dev-2", "token_id": "tkn_3Fa"})
        found = logsources.events_from_records("vercel-activity", [VERCEL_PULL])[0]
        self.assertEqual(iso(found["_time"]), "2026-12-05T02:11:09.000Z")
        self.assertEqual(logsources.get("vercel-activity").summary(found),
                         "env-variable-read:cli:env:pull: dev-2 pulled environment variables for acme-web "
                         "(with token tkn_3Fa)")

    def test_payload_and_other_fields(self):
        fields = fields_of("vercel-activity", VERCEL_TOKEN)
        self.assertEqual((fields["principal_email"], fields["user_id"], fields["via"], fields["session_id"],
                          fields["request_id"], fields["project"]),
                         ("dev-2@acme.example", "usr_7Hx", ["int_1"], "ses_1", "req_1", "acme-web"))
        self.assertNotIn("token_id", fields)

    def test_via_objects_name_their_uid(self):
        """Vercel's reference gives via as objects {avatar, email, slug, type, uid, username}: without viaIds, the
        principals acted through are read from their uid."""
        record = dict(VERCEL_PULL, viaIds=[], via=[{"avatar": "a1", "email": "app@acme.example", "slug": "deployer",
                                                    "type": "app", "uid": "app_456", "username": "deployer"}])
        self.assertEqual(fields_of("vercel-activity", record)["via"], ["app_456"])
        record = dict(VERCEL_PULL, viaIds=["app_789"], via=[{"uid": "app_456"}])
        self.assertEqual(fields_of("vercel-activity", record)["via"], ["app_789"], "viaIds first")

    def test_shapes(self):
        """The CLI's page, the REST API's {"events": [...]}, a bare list and single events read the same."""
        for value in (CLI_PAGE, {"events": [VERCEL_PULL, VERCEL_TOKEN]}, [VERCEL_PULL, VERCEL_TOKEN]):
            with self.subTest(type(value).__name__):
                events = logsources.events_from_records("vercel-activity", [value])
                self.assertEqual([e["type"] for e in events], ["env-variable-read:cli:env:pull", "user-token-created"])
        self.assertEqual(logsources.events_from_records("vercel-activity", [{"events": []}]), [])

    def test_recognition(self):
        source = logsources.get("vercel-activity")
        self.assertTrue(source.recognise(VERCEL_PULL))
        for other in ({"type": "request", "data": {}}, {"object": "event", "type": "charge.failed", "created": 1},
                      {"type": "x", "createdAt": 1}):
            with self.subTest(other):
                self.assertFalse(source.recognise(other))
        self.assertEqual([s.name for s in logsources.for_logsource({"product": "vercel", "service": "activity"})],
                         ["vercel-activity"])
        self.assertEqual([s.name for s in logsources.for_logsource({"category": "webserver", "product": "vercel"})],
                         ["vercel-requests"])


class StripeActivityTest(unittest.TestCase):
    def test_the_research_record(self):
        self.assertEqual(fields_of("stripe-activity", STRIPE_ADDED), {
            "type": "payout_destination_added", "livemode": True, "account": "acct_1Qx", "actor_type": "user",
            "actor_email": "ops@acme.example", "details_type": "payout"})
        found = logsources.events_from_records("stripe-activity", [STRIPE_ADDED])[0]
        self.assertEqual(iso(found["_time"]), "2026-12-05T02:11:09.000Z")
        self.assertEqual(logsources.get("stripe-activity").summary(found),
                         "payout_destination_added by ops@acme.example (live)")

    def test_a_key_as_actor_and_a_related_object(self):
        fields = fields_of("stripe-activity", STRIPE_KEY)
        self.assertEqual((fields["actor_type"], fields["actor_key"], fields["related_object"], fields["related_type"],
                          fields["request_id"]), ("api_key", "rk_id_1", "key_1", "api_key", "req_9"))
        self.assertNotIn("actor_email", fields)

    def test_pages_and_lines(self):
        events = logsources.events_from_records("stripe-activity", [V2_PAGE])
        self.assertEqual([e["type"] for e in events], ["payout_destination_added", "api_key_created"])
        self.assertEqual(len(logsources.events_from_records("stripe-activity", [STRIPE_ADDED, STRIPE_KEY])), 2)

    def test_not_taken_for_events(self):
        source = logsources.get("stripe-activity")
        self.assertFalse(source.recognise(event("payout.created", {"id": "po_1"})))
        self.assertFalse(logsources.get("stripe-events").recognise(STRIPE_ADDED))
        self.assertTrue(source.recognise({"id": "accact_3", "type": "data_export_requested"}))
        self.assertEqual([s.name for s in logsources.for_logsource({"product": "stripe", "service": "activity"})],
                         ["stripe-activity"])


# Entries as live output showed them (December 2026): a dashboard sign-in, a key created and deleted, an export.
# Every value is made up; the countries are codes ISO 3166 leaves for private use.
SIGN_IN = {"id": "accact_5Si", "object": "v2.iam.activity_log", "created": "2026-12-05T08:00:00.000Z",
           "type": "user_access_started", "livemode": True, "context": "acct_1Qx",
           "actor": {"type": "user", "user": {"email": "ops@acme.example"}}, "request": None,
           "details": {"type": "user_access", "user_access": {
               "dashboard_client": "Mozilla/5.0 (X11; Linux x86_64) Firefox/133.0",
               "expires_at": "2026-12-06T08:00:00.000Z",
               "network": {"city": "Example City", "country": "XA", "ip_address": "203.0.113.45",
                           "region": "Example Region"},
               "risk": {"signals": ["new_device", "unfamiliar_network"]}, "roles": ["admin", "developer"],
               "surface": "dashboard"}}}
NEW_KEY = "nk" + "OpaqueValue" + "7Qx9Wv3Rt"
KEY_CREATED = {"id": "accact_6Kc", "object": "v2.iam.activity_log", "created": "2026-12-05T08:05:00.000Z",
               "type": "api_key_created", "livemode": True, "context": "acct_1Qx",
               "actor": {"type": "user", "user": {"email": "ops@acme.example"}}, "request": None,
               "details": {"type": "api_key", "api_key": {
                   "id": "key_1Ab", "created": "2026-12-05T08:05:00.000Z", "expires_at": None, "ip_allowlist": None,
                   "managed_by": None, "name": "ci deploy", "new_key": NEW_KEY, "note": "", "type": "secret_key"}}}
EXPORT = {"id": "accact_7Ex", "object": "v2.iam.activity_log", "created": "2026-12-05T08:10:00.000Z",
          "type": "data_export_requested", "livemode": True, "context": "acct_1Qx",
          "actor": {"type": "user", "user": {"email": "ops@acme.example"}}, "request": None,
          "details": {"type": "data_export", "data_export": {"type": "customers"}}}


class StripeSignInKeyAndExportTest(unittest.TestCase):
    def test_a_dashboard_sign_in(self):
        self.assertEqual(fields_of("stripe-activity", SIGN_IN), {
            "type": "user_access_started", "livemode": True, "account": "acct_1Qx", "actor_type": "user",
            "actor_email": "ops@acme.example", "details_type": "user_access", "client_ip": "203.0.113.45",
            "country": "XA", "city": "Example City", "region": "Example Region",
            "risk_signals": "new_device, unfamiliar_network", "risk_signal_count": 2, "roles": ["admin", "developer"],
            "surface": "dashboard", "user_agent": "Mozilla/5.0 (X11; Linux x86_64) Firefox/133.0"})
        found = logsources.events_from_records("stripe-activity", [SIGN_IN])[0]
        self.assertEqual(logsources.get("stripe-activity").summary(found),
                         "user_access_started by ops@acme.example from 203.0.113.45 (Example City, XA), risk signals: "
                         "new_device, unfamiliar_network (live)")

    def test_risk_signals_and_addresses(self):
        def access(**changes):
            record = json.loads(json.dumps(SIGN_IN))
            record["details"]["user_access"].update(changes)
            return fields_of("stripe-activity", record)
        quiet = access(risk={"signals": []})
        self.assertEqual((quiet["risk_signal_count"], "risk_signals" in quiet), (0, False))
        self.assertEqual(access(risk={"signals": [{"type": "impossible_travel"}, {"level": 3}]})["risk_signals"],
                         'impossible_travel, {"level": 3}')
        self.assertNotIn("risk_signal_count", access(risk={}))
        self.assertEqual(access(network={"ip_address": "2001:db8::45"})["client_ip"], "2001:db8::45")
        self.assertNotIn("client_ip", access(network={"ip_address": "not an address"}))
        self.assertEqual(access(roles="admin")["roles"], "admin")

    def test_keys(self):
        fields = fields_of("stripe-activity", KEY_CREATED)
        self.assertEqual({key: fields.get(key) for key in ("api_key_id", "api_key_name", "api_key_type",
                                                           "api_key_expires", "api_key_ip_allowlist")},
                         {"api_key_id": "key_1Ab", "api_key_name": "ci deploy", "api_key_type": "secret_key",
                          "api_key_expires": False, "api_key_ip_allowlist": False})
        self.assertEqual(logsources.get("stripe-activity").summary(fields),
                         "api_key_created by ops@acme.example, key secret_key ci deploy (live)")

        def key(**changes):
            record = json.loads(json.dumps(KEY_CREATED))
            record["details"]["api_key"].update(changes)
            for name in [name for name, value in changes.items() if value is KeyError]:
                del record["details"]["api_key"][name]
            return fields_of("stripe-activity", record)
        set_ = key(expires_at="2027-03-01T00:00:00.000Z", ip_allowlist=["203.0.113.0/24"],
                   managed_by={"type": "application", "application": "app_1"}, type="publishable_key")
        self.assertEqual((set_["api_key_expires"], set_["api_key_ip_allowlist"], set_["api_key_managed_by"],
                          set_["api_key_type"]), (True, True, "application", "publishable_key"))
        for written, expected in (([], False), ("", False), ({}, False), ({"enabled": False, "ips": ["192.0.2.1"]},
                                                                           False), ({"ips": ["192.0.2.1"]}, True)):
            with self.subTest(written=written):
                self.assertEqual(key(ip_allowlist=written)["api_key_ip_allowlist"], expected)
        absent = key(expires_at=KeyError, ip_allowlist=KeyError)
        self.assertNotIn("api_key_expires", absent)
        self.assertNotIn("api_key_ip_allowlist", absent)
        self.assertEqual(key(managed_by="stripe_app")["api_key_managed_by"], "stripe_app")
        self.assertEqual(fields_of("stripe-activity", STRIPE_KEY)["api_key_id"], "key_1",
                         "a key named only by the related object")

    def test_an_export(self):
        fields = fields_of("stripe-activity", EXPORT)
        self.assertEqual((fields["export_type"], fields["details_type"]), ("customers", "data_export"))
        self.assertEqual(logsources.get("stripe-activity").summary(fields),
                         "data_export_requested by ops@acme.example, export of customers (live)")

    def test_the_new_key_is_hidden(self):
        """new_key, whatever its shape, never reaches a field, the record's text or a keyword search; other secrets in
        details are hidden by their name or their shape; a record with nothing to hide keeps its text."""
        record = json.loads(json.dumps(KEY_CREATED))
        shaped = "sk_" + "live_" + "Zq81Wx27Ab94Kd30"
        record["details"]["api_key"]["note"] = "rotated from " + shaped
        record["details"]["api_key"]["secret"] = "pl41nS3cretV4lue"
        record["details"]["extra"] = [{"new_key": {"value": NEW_KEY}}]
        record["details"]["api_key"]["name"] = "ci deploy " + NEW_KEY
        record["related_object"] = {"id": NEW_KEY, "type": "note"}
        events = logsources.events_from_records("stripe-activity", [record])
        text = json.dumps(events)
        self.assertIn("ci deploy", text, "positive control: the details are there")
        self.assertEqual(events[0]["api_key_name"], "ci deploy [redacted]", "the key repeated in its name")
        for secret in (NEW_KEY, shaped[8:20], "pl41nS3cret"):
            self.assertNotIn(secret, text)
        self.assertIn('"new_key": "[redacted]"', events[0]["_raw"])
        self.assertIn('"related_object": {"id": "[redacted]"', events[0]["_raw"], "and outside details")
        self.assertIn("sk_live_\u2026Kd30", events[0]["_raw"], "written again with its ellipsis as a letter")
        self.assertEqual(hunt_commands.search(events, keywords=[NEW_KEY])[0], [])
        self.assertEqual(len(hunt_commands.search(events, keywords=["ci deploy"])[0]), 1)
        plain = json.dumps(SIGN_IN, sort_keys=True)
        self.assertEqual(logsources.get("stripe-activity").scrub(plain), plain)
        self.assertEqual(logsources.get("stripe-activity").scrub('{"type": "x"}'), '{"type": "x"}')


    def test_the_user_agent_as_the_reference_writes_it(self):
        """dashboard_client is an object {user_agent} in Stripe's reference; the text form is read too."""
        record = json.loads(json.dumps(SIGN_IN))
        record["details"]["user_access"]["dashboard_client"] = {"user_agent": "Mozilla/5.0 Firefox/133.0"}
        self.assertEqual(fields_of("stripe-activity", record)["user_agent"], "Mozilla/5.0 Firefox/133.0")
        record["details"]["user_access"]["dashboard_client"] = {"browser": "x"}
        self.assertNotIn("user_agent", fields_of("stripe-activity", record))

    def test_the_new_key_in_a_one_entry_page_line(self):
        """A page written on one line ({data: [one entry]}) or a list of one entry is the record's text: new_key is
        hidden at any depth, so neither a keyword nor a regular expression search finds it."""
        root = tempfile.mkdtemp(prefix="stillopen-page-line-")
        self.addCleanup(shutil.rmtree, root, True)
        folder = os.path.join(root, "stripe-activity")
        os.makedirs(folder)
        lines = {"page.jsonl": {"data": [KEY_CREATED], "next_page_url": None, "previous_page_url": None},
                 "list.jsonl": [dict(KEY_CREATED, id="accact_6Kd")]}
        for name, value in lines.items():
            with open(os.path.join(folder, name), "w", encoding="utf-8") as handle:
                handle.write(json.dumps(value, separators=(",", ":")) + "\n")
            with self.subTest(name):
                events = list(logsources.FileReader(os.path.join(folder, name), name, "stripe-activity"))
                self.assertEqual(len(events), 1, "positive control: the page holds the entry")
                self.assertNotIn(NEW_KEY, events[0]["_raw"])
                self.assertIn("ci deploy", events[0]["_raw"])
        for argv in (["--keyword", NEW_KEY], ["--regex", NEW_KEY[:12] + "[0-9A-Za-z]+"]):
            with self.subTest(argv[0]):
                out = io.StringIO()
                self.assertEqual(hunt.main(["search", root] + argv, out), 0)
                self.assertEqual(out.getvalue().splitlines()[-1], "0 records")
        out = io.StringIO()
        hunt.main(["search", root, "--keyword", "ci deploy"], out)
        self.assertEqual(out.getvalue().splitlines()[-1], "2 records", "positive control: search reads both lines")


class StripeActivityRulesTest(unittest.TestCase):
    """The rules on entries as Stripe's reference writes them: key types publishable_key and secret_key, the
    novel_device signal, and key ids kept in the hits."""

    @classmethod
    def setUpClass(cls):
        from test_hunt_pack import full_ruleset
        cls.ruleset = full_ruleset()

    def fired(self, records):
        return {hit["rule"]: hit for hit in hunt_engine.hits_for_records(self.ruleset, "stripe-activity", records)}

    def key(self, **changes):
        record = json.loads(json.dumps(KEY_CREATED))
        record["details"]["api_key"].update(changes)
        return record

    def test_a_secret_key(self):
        self.assertIn("HUNT-132", self.fired([self.key(type="secret_key")]))
        self.assertNotIn("HUNT-132", self.fired([self.key(type="publishable_key")]))

    def test_no_limits_on_a_publishable_key_are_not_reported(self):
        self.assertNotIn("HUNT-131", self.fired([self.key(type="publishable_key")]))
        self.assertIn("HUNT-131", self.fired([self.key(type="secret_key")]), "positive control")

    def test_a_novel_device_is_not_high(self):
        record = json.loads(json.dumps(SIGN_IN))
        record["details"]["user_access"]["risk"] = {"signals": [{"type": "novel_device", "novel_device": {}}]}
        hit = self.fired([record]).get("HUNT-127")
        self.assertIsNotNone(hit, "positive control")
        self.assertEqual(hit["level"], "medium")

    def test_the_key_id_survives_into_hits(self):
        """An id names a key; it is no secret, so the hit says which key. new_key stays hidden."""
        hit = self.fired([self.key(id="mk_1SdeybAiQNL8swvt", managed_by="application")])["HUNT-092"]
        fields = hit["events"][0]["fields"]
        self.assertEqual((fields.get("api_key_id"), fields.get("api_key_managed_by")),
                         ("mk_1SdeybAiQNL8swvt", "application"))
        self.assertNotIn(NEW_KEY, json.dumps(hit))


class StripeEventFieldsTest(unittest.TestCase):
    def test_a_type_or_object_id_that_is_not_text(self):
        """Read from a folder named for the source, an event is not first recognised: odd values must not break it."""
        source = logsources.get("stripe-events")
        for kind, object_id in ((5, "po_1"), (True, 7), ({"a": 1}, 1.5), ("payout.created", ["po_1"]),
                                ("payout.created", {"id": "po_1"})):
            with self.subTest(kind=kind, object_id=object_id):
                record = event("payout.created", {"id": object_id})
                record["type"] = kind
                fields = fields_of("stripe-events", record)
                self.assertEqual(fields.get("type"), kind if isinstance(kind, str) else None)
                self.assertEqual(fields.get("object_id"), object_id if isinstance(object_id, str) else None)
                self.assertEqual(source.summary(fields), (kind if isinstance(kind, str) else "event") + (
                    " " + object_id if isinstance(object_id, str) else ""))

    def test_account_updated(self):
        fields = fields_of("stripe-events", event("account.updated", {
            "id": "acct_1", "object": "account", "payouts_enabled": True},
            previous={"payouts_enabled": False, "settings": {"payouts": {"schedule": {"interval": "daily"}}}}))
        self.assertEqual(fields["payouts_enabled"], True)
        self.assertEqual(fields["previous_attributes"], ["payouts_enabled", "settings", "settings.payouts",
                                                         "settings.payouts.schedule",
                                                         "settings.payouts.schedule.interval"])

    def test_payouts_and_destinations(self):
        self.assertEqual(fields_of("stripe-events", event("payout.created", {
            "id": "po_1", "object": "payout", "amount": 50000, "destination": "ba_new"}))["destination"], "ba_new")
        self.assertEqual(fields_of("stripe-events", event("payout.created", {
            "id": "po_2", "destination": {"id": "ba_expanded", "object": "bank_account"}}))["destination"],
            "ba_expanded")
        self.assertEqual(fields_of("stripe-events", event("account.external_account.created", {
            "id": "ba_new", "object": "bank_account", "last4": "6789"}))["destination"], "ba_new")
        self.assertNotIn("destination", fields_of("stripe-events", event("charge.succeeded", {"id": "ch_1"})))

    def test_cards_fraud_and_disputes(self):
        self.assertEqual(fields_of("stripe-events", event("payment_method.attached", {
            "id": "pm_1", "customer": "cus_1", "card": {"fingerprint": "Fp1", "country": "US"}}))["card_fingerprint"],
            "Fp1")
        self.assertEqual(fields_of("stripe-events", event("charge.failed", {
            "id": "ch_1", "payment_method_details": {"card": {"fingerprint": "Fp2"}}}))["card_fingerprint"], "Fp2")
        self.assertEqual(fields_of("stripe-events", event("radar.early_fraud_warning.created", {
            "id": "issfr_1", "charge": "ch_1", "fraud_type": "made_with_stolen_card"}))["fraud_type"],
            "made_with_stolen_card")
        self.assertEqual(fields_of("stripe-events", event("charge.dispute.created", {
            "id": "dp_1", "reason": "fraudulent", "amount": 900}))["reason"], "fraudulent")

    def test_coupons_promotion_codes_and_prices(self):
        coupon = fields_of("stripe-events", event("coupon.created", {
            "id": "FREE", "object": "coupon", "percent_off": 100, "duration": "forever", "max_redemptions": 5}))
        self.assertEqual((coupon["percent_off"], coupon["duration"], coupon["max_redemptions"]), (100, "forever", 5))
        newer = fields_of("stripe-events", event("promotion_code.created", {
            "id": "promo_1", "code": "LAUNCH", "promotion": {"type": "coupon", "coupon": {
                "id": "FREE", "percent_off": 100, "duration": "forever"}}}))
        self.assertEqual((newer["percent_off"], newer["duration"]), (100, "forever"))
        self.assertNotIn("max_redemptions", newer)
        older = fields_of("stripe-events", event("promotion_code.created", {
            "id": "promo_2", "coupon": {"id": "TEN", "percent_off": 10, "duration": "once"}, "max_redemptions": 1}))
        self.assertEqual((older["percent_off"], older["duration"], older["max_redemptions"]), (10, "once", 1))
        unexpanded = fields_of("stripe-events", event("promotion_code.created", {
            "id": "promo_3", "promotion": {"type": "coupon", "coupon": "FREE"}}))
        self.assertNotIn("percent_off", unexpanded)
        self.assertEqual(fields_of("stripe-events", event("price.created", {
            "id": "price_1", "unit_amount": 0, "currency": "usd"}))["unit_amount"], 0)

    def test_a_fixed_amount_coupon_and_its_currency(self):
        """amount_off is in the coupon's currency, which a promotion code's event carries on its coupon."""
        coupon = fields_of("stripe-events", event("coupon.created", {
            "id": "BIG", "object": "coupon", "amount_off": 25000, "currency": "eur", "duration": "once"}))
        self.assertEqual((coupon["amount_off"], coupon["currency"]), (25000, "eur"))
        for promo in ({"id": "promo_4", "coupon": {"id": "BIG", "amount_off": 25000, "currency": "jpy"}},
                      {"id": "promo_5", "promotion": {"type": "coupon", "coupon": {
                          "id": "BIG", "amount_off": 25000, "currency": "jpy"}}}):
            with self.subTest(promo["id"]):
                fields = fields_of("stripe-events", event("promotion_code.created", promo))
                self.assertEqual((fields["amount_off"], fields["currency"]), (25000, "jpy"))

    def test_the_new_fields_are_sparse(self):
        source = logsources.get("stripe-events")
        for field in ("previous_attributes", "payouts_enabled", "destination", "card_fingerprint", "fraud_type",
                      "reason", "duration", "max_redemptions", "unit_amount"):
            with self.subTest(field):
                self.assertIn(field, source.fields)
                self.assertIn(field, source.sparse)


RULE = """\
title: %(title)s
logsource:
    product: %(product)s
    service: activity
detection:
    selection:
        type: %(type)s
    condition: selection
level: high
"""


class BindingTest(unittest.TestCase):
    def test_rules_fire_on_their_source(self):
        ruleset = user_rules({
            "v.yml": RULE % {"title": "Variables pulled", "product": "vercel", "type": "env-variable-read*"},
            "s.yml": RULE % {"title": "Payout destination added", "product": "stripe",
                             "type": "payout_destination_added"},
            "e.yml": "title: Payouts turned on\nlogsource:\n    product: stripe\n    service: events\n"
                     "detection:\n    selection:\n        type: account.updated\n        payouts_enabled: true\n"
                     "        previous_attributes: payouts_enabled\n    condition: selection\nlevel: high\n",
        })
        self.assertEqual(sorted((r.key, r.status) for r in ruleset.reported()),
                         [("e", "ready"), ("s", "ready"), ("v", "ready")])
        self.assertEqual([h["rule"] for h in hunt_engine.hits_for_records(ruleset, "vercel-activity", [CLI_PAGE])],
                         ["v"])
        self.assertEqual([h["rule"] for h in hunt_engine.hits_for_records(ruleset, "stripe-activity", [V2_PAGE])],
                         ["s"])
        turned_on = event("account.updated", {"id": "acct_1", "payouts_enabled": True}, {"payouts_enabled": False})
        unrelated = event("account.updated", {"id": "acct_1", "payouts_enabled": True}, {"email": "x@acme.example"})
        self.assertEqual([h["rule"] for h in hunt_engine.hits_for_records(ruleset, "stripe-events",
                                                                          [turned_on, unrelated])], ["e"])

    def test_people_are_personal_and_kinds(self):
        """The report gives people pseudonyms by the sources' personal fields."""
        import merge
        self.assertLessEqual({"principal", "principal_email", "actor_email"}, merge._personal_fields())
        events = logsources.events_from_records("vercel-activity", [CLI_PAGE])
        events += logsources.events_from_records("stripe-activity", [V2_PAGE])
        self.assertEqual([hunt_commands._kind(e) for e in events], [
            "env-variable-read:cli:env:pull", "user-token-created", "payout_destination_added", "api_key_created"])
        hit = hunt_engine.hits_for_records(user_rules({"v.yml": RULE % {
            "title": "Token", "product": "vercel", "type": "user-token-created"}}), "vercel-activity", [CLI_PAGE])[0]
        scrubbed = merge.hunt_for_report({"hits": [hit], "summary": {}})["hits"][0]
        self.assertNotIn("dev-2", json.dumps(scrubbed))
        self.assertIn("person-", json.dumps(scrubbed))


if __name__ == "__main__":
    unittest.main()
