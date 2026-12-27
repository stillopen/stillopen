import http.client
import http.server
import io
import os
import shutil
import tempfile
import threading
import unittest
from unittest import mock

import _path  # noqa: F401
from _path import DEMO
from fixtures import specs
from lib import jsonio, probing
from mock_target import MockTarget
import probe

VERCEL = "https://stillopen-probe.vercel.app/"


class P01Test(unittest.TestCase):
    def run_against(self, mode, candidates, budget=probe.DEFAULT_BUDGET):
        with MockTarget(mode) as target:
            fragment, client = probe.run_p01(target.base_url, candidates, specs=specs(), budget=budget)
        return fragment["checks"][0], client, target

    def test_vulnerable_target_honours_the_look_alike(self):
        result, client, target = self.run_against("vulnerable", probe.default_candidates())
        self.assertEqual(result["outcome"], "failed")
        self.assertEqual(len(result["findings"]), 1)
        made = result["findings"][0]
        self.assertEqual((made["kind"], made["confidence"]), ("probe", "high"))
        self.assertIn("stillopen-probe.vercel.app", made["files"][0]["snippet"])
        self.assertEqual(len(target.requests), 4)

    def test_trace_and_activity(self):
        with MockTarget("vulnerable") as target:
            fragment, _client = probe.run_p01(target.base_url, probe.default_candidates(), specs=specs())
        made = fragment["checks"][0]["findings"][0]
        self.assertTrue(made["confirmed_live"])
        self.assertEqual([(s["kind"], s["verdict"]) for s in made["trace"]],
                         [("request", "safe"), ("request", "unsafe"), ("impact", None)])
        events = fragment["meta"]["activity"]
        self.assertEqual([e["action"] for e in events], ["probe.approve"] + ["probe.request"] * 4)
        by_id = {e["id"]: e for e in events}
        control, look_alike = made["trace"][0], made["trace"][1]
        self.assertIn("stillopen-control.invalid", by_id[control["event"]]["url"])
        self.assertIn("stillopen-probe.vercel.app", by_id[look_alike["event"]]["url"])
        self.assertEqual(by_id[look_alike["event"]]["status"], "303")
        self.assertTrue(by_id[look_alike["event"]]["url"].startswith(target.base_url + "/auth/v1/verify?"))

    def test_fixed_target_passes(self):
        result, _client, _target = self.run_against("fixed", probe.default_candidates())
        self.assertEqual(result["outcome"], "passed")

    def test_only_get_is_sent(self):
        _result, _client, target = self.run_against("vulnerable", [VERCEL])
        self.assertEqual({method for method, _path in target.requests}, {"GET"})
        with self.assertRaises(ValueError):
            probe.Client("http://127.0.0.1:9").request("POST", "/")

    def test_budget_stops_the_group(self):
        result, client, target = self.run_against("fixed", probe.default_candidates(), budget=2)
        self.assertEqual(result["outcome"], "could_not_check")
        self.assertIn("budget", result["reason"])
        self.assertEqual(len(target.requests), 2)

    def test_server_error_stops_the_group(self):
        result, _client, target = self.run_against("broken", probe.default_candidates())
        self.assertEqual(result["outcome"], "could_not_check")
        self.assertIn("500", result["reason"])
        self.assertEqual(len(target.requests), 1)

    def test_unreachable_target(self):
        with MockTarget("fixed") as target:
            base = target.base_url
        fragment, _client = probe.run_p01(base, [VERCEL], specs=specs())
        self.assertEqual(fragment["checks"][0]["outcome"], "could_not_check")

    def test_candidates_from_the_allowlist(self):
        self.assertEqual(probe.candidates_from_allowlist(
            ["https://app.example/**", "https://*.vercel.app/**", "https://x-*.vercel.app", "*.pages.dev"]),
            [VERCEL, "https://stillopen-probe.pages.dev/"])


class ConsentTest(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.folder, ignore_errors=True)

    def test_refuses_without_the_exact_host(self):
        with MockTarget("vulnerable") as target:
            out = os.path.join(self.folder, "p.json")
            code = probe.main(["p01", "--base-url", target.base_url, "--confirm", "example.com", "--out", out])
            self.assertEqual(code, 2)
            self.assertEqual(target.requests, [])
            self.assertFalse(os.path.exists(out))

    def test_cli_with_snapshot_candidates(self):
        with MockTarget("vulnerable") as target:
            out = os.path.join(self.folder, "p.json")
            code = probe.main(["p01", "--base-url", target.base_url, "--confirm", "127.0.0.1", "--out", out,
                               "--snapshots", os.path.join(DEMO, "snapshots", "vulnerable")])
            self.assertEqual(code, 0)
            self.assertEqual(len(target.requests), 2)
        fragment = jsonio.load(out)
        self.assertEqual(fragment["meta"]["probes"], ["P-01"])
        self.assertEqual(fragment["checks"][0]["outcome"], "failed")


class _Plain(http.server.BaseHTTPRequestHandler):
    """HTTP/1.0 with no Content-Length: http.client hands the socket to the answer, which must close it."""

    def do_HEAD(self):
        self._answer()

    def do_GET(self):
        self._answer()

    def _answer(self):
        self.send_response(500 if self.path == "/broken" else 200)
        self.end_headers()
        if self.command == "GET":
            self.wfile.write(b"ok")

    def log_message(self, *args):
        pass


class ClosingTest(unittest.TestCase):
    def test_every_answer_is_closed(self):
        """A socket left to the garbage collector piles up across a live scan, longest when a ProbeStop keeps
        the frame alive."""
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Plain)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        answers, real = [], http.client.HTTPConnection.getresponse

        def spy(conn):
            answers.append(real(conn))
            return answers[-1]

        client = probing.Client("http://127.0.0.1:%d" % server.server_address[1])
        with mock.patch.object(http.client.HTTPConnection, "getresponse", spy):
            client.fetch("HEAD", "/")
            client.fetch("GET", "/")
            with self.assertRaises(probing.ProbeStop):
                client.fetch("GET", "/broken")
        self.assertEqual(len(answers), 3)
        self.assertEqual([answer.isclosed() for answer in answers], [True, True, True])


def _plain_server(test):
    """A server on 127.0.0.1 that answers 200 and records each request line's method and target."""
    seen = []

    class Recording(_Plain):
        def _answer(self):
            seen.append((self.command, self.path))
            _Plain._answer(self)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Recording)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    test.addCleanup(server.server_close)
    test.addCleanup(server.shutdown)
    return "http://127.0.0.1:%d" % server.server_address[1], seen


class SpellingTest(unittest.TestCase):
    """A refused route is refused however a probe spells its path: the client compares the path as it is sent, and
    as a server that decodes it, splits it at its raw slashes or tidies it would read it."""

    def client(self, refused, base=""):
        from lib import scan_routes
        url, seen = _plain_server(self)
        client = probing.Client(url + base)
        client.refuse([(scan_routes.pattern(path, framework), "GET " + path) for path, framework in refused])
        return client, seen

    def test_an_encoded_slash_inside_a_segment_is_still_that_route(self):
        """Express and Next.js match the path as sent: /api/admin/a%2Fb is GET /api/admin/:action with a/b."""
        client, seen = self.client([("/api/admin/:action", "express"), ("/api/items/[id]", "nextjs")])
        for path in ("/api/admin/purge%2Fall", "/api/items/a%2Fb", "/api/items/a%3Fb", "/api/items/a%23b"):
            with self.subTest(path), self.assertRaises(probing.Refused):
                client.fetch("GET", path)
        self.assertEqual(seen, [])

    def test_a_hash_inside_the_path_is_sent_and_compared_as_sent(self):
        client, seen = self.client([("/api/items/[id]/delete", "nextjs"), ("/api/reset", "nextjs")])
        for path in ("/api/items/x#/delete", "/api/reset#"):
            with self.subTest(path), self.assertRaises(probing.Refused):
                client.fetch("GET", path)
        self.assertEqual(seen, [])

    def test_a_path_a_server_tidies_into_the_route(self):
        client, seen = self.client([("/api/admin/reset", "express")])
        for path in ("/api/docs/../admin/reset", "/api/docs/%2e%2e/admin/reset", "/api//admin/reset",
                     "/api/./admin/reset", "/api/admin;v=1/reset", "/api/admin/reset;jsessionid=1",
                     "/api\\admin\\reset", "/api%5Cadmin%5Creset", "/api/%2561dmin/reset", "/API/Admin/Reset/",
                     "/api\uff0fadmin\uff0freset", "/\uff41pi/admin/reset"):
            with self.subTest(path), self.assertRaises(probing.Refused):
                client.fetch("GET", path)
        self.assertEqual(seen, [])
        client.fetch("GET", "/api/admin/report")
        self.assertEqual(seen, [("GET", "/api/admin/report")], "the positive control")

    def test_the_base_urls_path_counts(self):
        client, seen = self.client([("/api/admin/reset", "express")], base="/api")
        with self.assertRaises(probing.Refused):
            client.fetch("GET", "/admin/reset")
        client, seen = self.client([("/api/admin/reset", "express")], base="/x/..")
        with self.assertRaises(probing.Refused):
            client.fetch("GET", "/api/admin/reset")
        self.assertEqual(seen, [])

    def test_a_route_answering_first_is_asked_only_as_it_is_sent(self):
        import re
        from lib import scan_routes
        url, seen = _plain_server(self)
        client = probing.Client(url)
        client.refuse([(scan_routes.pattern("/api/docs/[id]"), "GET /api/docs/[id]", probing.NOT_ASKED,
                        ("GET", "HEAD"), (re.compile("/api/docs/latest"),))])
        self.assertIsNone(client.refusal("/api/docs/latest"))
        for path in ("/api/docs/x/../latest", "/api/docs/latest;x=1", "/api/docs/latest#", "/api/docs//latest"):
            with self.subTest(path):
                self.assertEqual(client.refusal(path), "GET /api/docs/[id]")
        self.assertEqual(seen, [])

    def test_no_probe_can_name_another_host_or_method(self):
        client, seen = self.client([])
        for path in ("//evil.example/x", "http://evil.example/x", "evil.example/x", "/x?_method=DELETE",
                     "/x?a=1&_METHOD=put", "/x?%5Fmethod=delete"):
            with self.subTest(path), self.assertRaises(probing.Refused):
                client.fetch("GET", path)
        for name in ("Host", "host", "Content-Length", "Transfer-Encoding", "X-HTTP-Method-Override",
                     "X-Method-Override", "X-HTTP-Method"):
            with self.subTest(name), self.assertRaises(ValueError):
                client.fetch("GET", "/", headers={name: "DELETE" if "ethod" in name else "evil.example"})
        self.assertEqual(seen, [])
        self.assertEqual(client.budget.used, 0)


class AddressTest(unittest.TestCase):
    def test_an_ipv6_address_without_a_port_is_reached_as_written(self):
        """http.client reads an IPv6 address's last group as a port when none is given: [2001:db8::1:5] became
        2001:db8::1, port 5, another host than the one confirmed."""
        reached = []

        def connect(conn):
            reached.append((conn.host, conn.port))
            raise OSError("not sent in a test")

        with mock.patch.object(http.client.HTTPConnection, "connect", connect):
            for url in ("http://[2001:db8::1:5]/", "https://[2001:db8::1:5]/"):
                with self.assertRaises(probing.ProbeStop):
                    probing.Client(url).fetch("GET", "/")
        self.assertEqual(reached, [("2001:db8::1:5", 80), ("2001:db8::1:5", 443)])

    def test_a_host_is_looked_up_once_per_run(self):
        """A DNS answer that changes during the scan (rebinding) cannot move a request, or a session, elsewhere."""
        url, seen = _plain_server(self)
        port = int(url.rsplit(":", 1)[1])
        real, asked = probing.socket.getaddrinfo, []

        def lookup(host, *args, **kwargs):
            if host == "localhost":
                asked.append(host)
                if len(asked) > 1:
                    raise probing.socket.gaierror("the answer changed")
                return real("127.0.0.1", port, probing.socket.AF_INET, probing.socket.SOCK_STREAM)
            return real(host, *args, **kwargs)

        budget = probing.Budget(10)
        with mock.patch("socket.getaddrinfo", lookup):
            probing.Client("http://localhost:%d" % port, budget=budget).fetch("GET", "/one")
            probing.Client("http://localhost:%d" % port, budget=budget).fetch("GET", "/two")
        self.assertEqual(asked, ["localhost"])
        self.assertEqual(seen, [("GET", "/one"), ("GET", "/two")])

    def test_the_deadline_covers_connecting(self):
        """A host whose addresses never answer cannot hold the scan past the deadline, however many it has."""
        import socket as socket_module
        import time

        class Hanging:
            def __init__(self, *args):
                self.timeout = None

            def settimeout(self, value):
                self.timeout = value

            def connect(self, _where):
                time.sleep(min(self.timeout or 2.0, 2.0))
                raise socket_module.timeout("no answer")

            def close(self):
                pass

            def setsockopt(self, *args):
                pass

        entries = [(socket_module.AF_INET, socket_module.SOCK_STREAM, 6, "", ("192.0.2.%d" % n, 80))
                   for n in range(1, 9)]
        client = probing.Client("http://app.example", timeout=10.0, deadline=0.5)
        started = time.monotonic()
        with mock.patch("socket.getaddrinfo", lambda *a, **k: entries), mock.patch("socket.socket", Hanging):
            with self.assertRaises(probing.ProbeStop):
                client.fetch("GET", "/")
        self.assertLess(time.monotonic() - started, 3)

    def test_a_host_must_be_typed_as_it_is_reached(self):
        """The system's lookup maps fullwidth and other look-alike letters onto ASCII ones, so a host the user
        confirmed in them would be another host."""
        for url in ("https://ｅxample.com", "https://ⓔxample.com", "https://bücher.example"):
            with self.subTest(url), self.assertRaises(ValueError):
                probing.Client(url)
        for url in ("https://xn--bcher-kva.example", "http://127.0.0.1:8080", "http://[::1]:8080",
                    "https://a_b.example"):
            probing.Client(url)

    def test_the_command_lines_refuse_a_look_alike_host_before_anything(self):
        import io
        folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, folder, True)
        host = "ｅxample.com"
        with mock.patch.object(probing.Client, "fetch") as fetch:
            stdout = io.StringIO()
            code = probe.scan_main(["--root", folder, "--base-url", "https://%s/" % host, "--confirm", host,
                                    "--dry-run"], stdout=stdout, env={})
            self.assertEqual(code, 2)
            self.assertIn("xn--", stdout.getvalue())
            with mock.patch("sys.stderr", io.StringIO()):
                code = probe.main(["p01", "--base-url", "https://%s" % host, "--confirm", host, "--out",
                                   os.path.join(folder, "p.json")])
            self.assertEqual(code, 2)
            fetch.assert_not_called()


class ErrorKindTest(unittest.TestCase):
    def test_a_timeout_has_one_name_on_every_version(self):
        """Python 3.9's socket.timeout is its own class named "timeout"; from 3.10 it is TimeoutError."""
        import socket
        self.assertEqual(probing.error_kind(socket.timeout()), "TimeoutError")
        self.assertEqual(probing.error_kind(ConnectionRefusedError()), "ConnectionRefusedError")


class PlainHttpTest(unittest.TestCase):
    def test_a_session_never_goes_over_plain_http_to_another_machine(self):
        member = probing.Account("free", {"Authorization": "Bearer x"})
        client = probing.Client("http://app.example")
        with mock.patch.object(probing, "connect_within", side_effect=OSError("asked")) as asked, \
                mock.patch.object(probing.socket, "getaddrinfo", return_value=[]):
            with self.assertRaises(ValueError):
                client.fetch("GET", "/", account=member)
            self.assertEqual((asked.call_count, client.budget.used), (0, 0))
            for url, account in (("http://app.example", probing.NOBODY), ("http://127.0.0.1:9", member)):
                with self.assertRaises(probing.ProbeStop):
                    probing.Client(url).fetch("GET", "/", account=account)
            self.assertEqual(asked.call_count, 2)

    def test_the_scan_says_so_before_it_asks_anything(self):
        root = tempfile.mkdtemp(prefix="stillopen-http-")
        try:
            for url, code in (("http://app.example", 1), ("https://app.example", 0)):
                said = io.StringIO()
                self.assertEqual(probe.scan_main(["--root", root, "--base-url", url, "--confirm", "app.example",
                                                  "--dry-run"], stdout=said,
                                                 env={"STILLOPEN_FREE_TOKEN": "x"}), code, said.getvalue())
                self.assertEqual("is plain http" in said.getvalue(), code == 1)
        finally:
            shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
