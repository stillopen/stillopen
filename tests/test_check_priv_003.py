import unittest

import _path  # noqa: F401
from checks import priv_003
from fixtures import TempProject, demo_app, run_check

PYTHON = """import hashlib, requests
URL = "https://graph.facebook.com/v20.0/1/events"
def sha256(value):
    return hashlib.sha256(value.encode()).hexdigest()
def report(user, order):
    people = {"external_id": [sha256(user.id)], "em": [sha256(user.email.strip().lower())]}
    event = {"event_name": "Lead", "event_id": %s, "user_data": people}
    requests.post(URL, json={"data": [event]}, timeout=5)
"""
SENDER = """import { createHash } from "node:crypto";
const hash = (value: string) => createHash("sha256").update(value).digest("hex");
export async function sendEvent({ eventId, userId }: { eventId: string; userId: string }) {
  const url = `https://graph.facebook.com/v20.0/${process.env.PIXEL}/events`;
  const data = { event_name: "Lead", event_id: eventId, user_data: { external_id: hash(userId) } };
  await fetch(url, { method: "POST", body: JSON.stringify({ data: [data] }) });
}
"""
CALLER = """import { sendEvent } from "./ads";
export async function onSignup(user) {
  const row = await db.user.findUnique({ where: { id: user.id } });
  await sendEvent({ eventId: %s, userId: user.id });
}
"""


class DemoTest(unittest.TestCase):
    def test_vulnerable_app(self):
        found = run_check(priv_003, demo_app("vulnerable"))["findings"]
        self.assertEqual([(f["files"][0]["path"], f["files"][0]["line"], f["severity"]) for f in found],
                         [("services/billing/app/ads.py", 21, "medium")])

    def test_fixed_app(self):
        self.assertEqual(run_check(priv_003, demo_app("fixed"))["outcome"], "passed")


class RuleTest(unittest.TestCase):
    def said(self, files):
        with TempProject(files) as root:
            return [(f["files"][0]["path"], f["files"][0]["line"], f["actually"].split(" ", 1)[1]) for f in run_check(priv_003, root)["findings"]]

    def test_python(self):
        self.assertEqual(self.said({"app/ads.py": PYTHON % 'f"signup-{user.id}"'}),
                         [("app/ads.py", 7, "sends user.id to Meta both hashed and as it is.")])
        for raw in ('"signup-%s" % user.id', '"signup-" + user.id', '"signup-{}".format(user.id)'):
            with self.subTest(raw):
                self.assertEqual(len(self.said({"app/ads.py": PYTHON % raw})), 1)

    def test_javascript_one_call_back(self):
        self.assertEqual(self.said({"lib/ads.ts": SENDER, "lib/signup.ts": CALLER % "`signup-${user.id}`"}),
                         [("lib/signup.ts", 4, "sends user.id to Meta both hashed and as it is.")])
        direct = SENDER.replace("event_id: eventId", "event_id: `signup-${userId}`")
        self.assertEqual(self.said({"lib/ads.ts": direct}), [("lib/ads.ts", 5, "sends userId to Meta both hashed and as it is.")])

    def test_other_services(self):
        for url, name in (("https://www.google-analytics.com/mp/collect?measurement_id=G-1", "Google Analytics"),
                          ("https://business-api.tiktok.com/open_api/v1.3/event/track/", "TikTok"),
                          ("https://api.linkedin.com/rest/conversionEvents", "LinkedIn"),
                          ("https://googleads.googleapis.com/v18/customers/1:uploadClickConversions", "Google Ads")):
            source = (PYTHON % 'f"signup-{user.id}"').replace("https://graph.facebook.com/v20.0/1/events", url)
            with self.subTest(name):
                self.assertEqual([item[2] for item in self.said({"app/ads.py": source})],
                                 ["sends user.id to %s both hashed and as it is." % name])

    def test_left_alone(self):
        analytics = ("export async function track(user) {\n  await fetch('https://www.google-analytics.com/mp/collect', "
                     "{ method: 'POST', body: JSON.stringify({ user_id: user.id }) });\n}\n")
        cases = {
            "the event id is hashed": {"app/ads.py": PYTHON % 'sha256(f"signup-{user.id}")'},
            "a random event id": {"app/ads.py": PYTHON % "str(uuid.uuid4())"},
            "the order's id": {"app/ads.py": PYTHON % 'f"order-{order.id}"'},
            "a lookup by the id": {"lib/ads.ts": SENDER, "lib/signup.ts": CALLER % "crypto.randomUUID()"},
            "hashed by the caller": {"lib/ads.ts": SENDER, "lib/signup.ts": CALLER % "hash(user.id)"},
            "only sent raw": {"lib/track.ts": analytics},
            "another service": {"app/ads.py": (PYTHON % 'f"signup-{user.id}"').replace("graph.facebook.com", "crm.example")},
            "another part of the same service": {"app/ads.py": (PYTHON % 'f"signup-{user.id}"').replace("/events", "/messages")},
        }
        for name, files in cases.items():
            with self.subTest(name):
                self.assertEqual(self.said(files), [])


if __name__ == "__main__":
    unittest.main()
