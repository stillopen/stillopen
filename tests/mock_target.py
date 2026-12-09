"""A stand-in for a Supabase auth server, for probe tests and the demo report.

It binds to 127.0.0.1 only. In "vulnerable" mode it honours any *.vercel.app
redirect, in "fixed" mode only the app's own origin, and in "broken" mode it
answers every verify request with 500. Every request is recorded.
"""
import http.server
import threading
from urllib.parse import parse_qs, urlsplit

SITE_URL = "https://app.acme-insights.example/"
OWN_HOST = "app.acme-insights.example"
ERROR_FRAGMENT = "#error=access_denied&error_code=otp_expired&error_description=Email+link+is+invalid+or+has+expired"


class MockTarget:
    def __init__(self, mode):
        if mode not in ("vulnerable", "fixed", "broken"):
            raise ValueError("unknown mode " + mode)
        self.mode = mode
        self.requests = []
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), self._handler())
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    @property
    def base_url(self):
        return "http://127.0.0.1:%d" % self.server.server_address[1]

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()

    def allowed(self, url):
        host = (urlsplit(url).hostname or "").lower()
        if host == OWN_HOST:
            return True
        return self.mode == "vulnerable" and host.endswith(".vercel.app")

    def _handler(self):
        target = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _empty(self, status, location=None):
                self.send_response(status)
                if location:
                    self.send_header("Location", location)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def do_GET(self):
                target.requests.append((self.command, self.path))
                parts = urlsplit(self.path)
                if parts.path != "/auth/v1/verify":
                    return self._empty(404)
                if target.mode == "broken":
                    return self._empty(500)
                redirect_to = parse_qs(parts.query).get("redirect_to", [""])[0]
                destination = redirect_to if redirect_to and target.allowed(redirect_to) else SITE_URL
                return self._empty(303, destination + ERROR_FRAGMENT)

            def do_other(self):
                target.requests.append((self.command, self.path))
                return self._empty(405)

            do_HEAD = do_POST = do_PUT = do_PATCH = do_DELETE = do_OPTIONS = do_other

        return Handler
