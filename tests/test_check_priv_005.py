import unittest

import _path  # noqa: F401
from checks import priv_005
from fixtures import TempProject, demo_app, run_check

FCM = """from firebase_admin import messaging
def notify(user_id, title, body):
    Inbox.create(user_id=user_id, title=title, body=body)
    messaging.send(messaging.Message(token=device(user_id), notification=messaging.Notification(title=title, body=%s)))
def on_reply(message, owner):
    notify(owner, title="New reply", body=%s)
"""
WEB = """import webpush from "web-push";
export async function push(device, message) {
  const payload = JSON.stringify({ title: message.title, body: message.body });
  await webpush.sendNotification(device, payload);
}
"""


class DemoTest(unittest.TestCase):
    def test_vulnerable_app(self):
        found = run_check(priv_005, demo_app("vulnerable"))["findings"]
        self.assertEqual([(f["files"][0]["path"], f["files"][0]["line"], f["severity"]) for f in found], [("lib/replyPush.ts", 11, "medium")])
        self.assertEqual(found[0]["files"][1]["line"], 2)

    def test_fixed_app(self):
        self.assertEqual(run_check(priv_005, demo_app("fixed"))["outcome"], "passed")


class RuleTest(unittest.TestCase):
    def said(self, files):
        with TempProject(files) as root:
            return [(f["files"][0]["path"], f["files"][0]["line"], f["severity"], f["actually"].split(" ", 1)[1])
                    for f in run_check(priv_005, root)["findings"]]

    def test_python_through_a_helper(self):
        self.assertEqual(self.said({"app/push.py": FCM % ("body", "message.text[:500]")}),
                         [("app/push.py", 6, "medium", "puts message.text in a push notification sent through Google.")])
        self.assertEqual(self.said({"app/push.py": FCM % ('"Open the app to read it."', "message.text")}), [],
                         "the full text goes to the inbox in the app only")

    def test_web_push_is_low(self):
        call = 'import { push } from "./push";\nexport const onChat = (device, chat) =>\n  push(device, { title: "Chat", body: truncate(chat.content, 80) });\n'
        self.assertEqual(self.said({"lib/push.ts": WEB, "lib/chat.ts": call}),
                         [("lib/chat.ts", 3, "low", "puts chat.content in a browser notification.")])
        self.assertEqual(self.said({"lib/push.ts": WEB}), [], "message.body is the push's own text")

    def test_services(self):
        request = "await fetch('%s', { method: 'POST', body: JSON.stringify({ body: ticket.description }) });\n"
        for url, name in (("https://fcm.googleapis.com/v1/projects/x/messages:send", "Google"), ("https://api.push.apple.com/3/device/x", "Apple"),
                          ("https://exp.host/--/api/v2/push/send", "Expo"), ("https://api.onesignal.com/notifications", "OneSignal")):
            with self.subTest(name):
                self.assertEqual([item[3] for item in self.said({"lib/a.ts": request % url})],
                                 ["puts ticket.description in a push notification sent through %s." % name])
        self.assertEqual(self.said({"lib/a.ts": request % "https://crm.example/tickets"}), [])
        firebase = ("import { getMessaging } from 'firebase-admin/messaging';\nconst text = reply.body.slice(0, 80);\n"
                    "await getMessaging().send({ token, notification: { title: 'Reply', body: text } });\n")
        self.assertEqual([item[1:3] for item in self.said({"lib/a.ts": firebase})], [(2, "medium")])
        expo = "from exponent_server_sdk import PushMessage\ndef send(note):\n    client.publish(PushMessage(to=device, body=note.body))\n"
        self.assertEqual(len(self.said({"app/a.py": expo})), 1)

    def test_left_alone(self):
        send = "await fetch('https://exp.host/--/api/v2/push/send', { method: 'POST', body: JSON.stringify({ to, body: %s }) });\n"
        for body in ("'Open the app to read it.'", "comment.content", "post.text", "notification.body", "encrypt(message.text)",
                     "message.text ? 'New message' : 'New file'", "`${message.text.length} characters`", "error.message", "extractCode(message.text)",
                     "prefs.showPreview ? message.text : 'New message'", "plan.description"):
            with self.subTest(body):
                self.assertEqual(self.said({"lib/a.ts": send % body}), [])
        self.assertEqual(len(self.said({"lib/a.ts": send % "message.text"})), 1)


if __name__ == "__main__":
    unittest.main()
