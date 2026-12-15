"""The app's own JSON logs: any JSON object with a time field, kept as logged.

Rules may use any key, including dotted paths into nested objects. This source is
tried last, so it only takes records no other source recognises. The app chooses which
events it logs, so a rule that names an event these logs never had is reported as
unable to see it, not as quiet.
"""
from lib.fieldpath import leaves
from lib.logsources.base import Source, clean
from lib.timeparse import parse_time

TIME_KEYS = ("time", "timestamp", "ts", "@timestamp")
_SUMMARY_KEYS = ("event", "message", "msg", "method", "route", "path", "status", "user_plan")


class App(Source):
    name = "app"
    label = "App logs"
    logsources = ({"product": "webapp", "service": "api"}, {"product": "webapp"})
    fields = None
    personal = ("email", "user_email", "username", "name")
    kind = "event"

    def recognise(self, record):
        return any(parse_time(record.get(key)) is not None for key in TIME_KEYS)

    def normalise(self, record):
        when = None
        for key in TIME_KEYS:
            when = parse_time(record.get(key))
            if when is not None:
                break
        # Every key as logged, an empty or null value too: a rule can ask for an empty value ('') or a null, and
        # exists checks a field's presence whatever its value, at the top as in nested objects.
        return dict(record), when

    def seen(self, fields):
        """The fields that held a value: a key logged only as null or empty still leaves a rule blind to it."""
        return leaves(clean(fields))

    def summary(self, fields):
        parts = ["%s=%s" % (key, fields[key]) for key in _SUMMARY_KEYS if fields.get(key) not in (None, "", [])][:5]
        return " ".join(parts) or "app event"


APP = App()
