import unittest

import _path  # noqa: F401
from checks import ab_002
from fixtures import TempProject, demo_app, demo_snapshots, run_check, where

LIMITS = "api/limits.py"
SLOWAPI = ("from slowapi import Limiter\nfrom slowapi.util import get_ipaddr, get_remote_address\n\n\n"
           "def client_ip(request):\n    %s\n\n\nlimiter = Limiter(key_func=%s%s)\n")
FIRST = 'return request.headers.get("x-forwarded-for", "").split(",")[0].strip()'
WHOLE = 'return request.headers["X-Forwarded-For"]'
LAST = 'return request.headers.get("x-forwarded-for", "").split(",")[-1].strip()'
REDIS = ', storage_uri="redis://cache.example:6379"'
EXPRESS = ('const express = require("express");\nconst { rateLimit } = require("express-rate-limit");\n'
           "const app = express();\n%s"
           "const limiter = rateLimit({ windowMs: 60000, limit: 5%s });\n"
           'app.post("/coupons/redeem", limiter, (req, res) => res.json({}));\n')


def slowapi(body=FIRST, key="client_ip", extra=REDIS):
    return SLOWAPI % (body, key, extra)


class DemoPairTest(unittest.TestCase):
    def test_vulnerable_app(self):
        result = run_check(ab_002, demo_app("vulnerable"), demo_snapshots("vulnerable"))
        self.assertEqual(where(result), [("services/billing/app/limits.py", 7), ("services/billing/app/limits.py", 11)])
        spoof, memory = result["findings"]
        self.assertEqual(spoof["actually"], "The rate limiter in services/billing/app/limits.py counts requests by "
                                            "the first X-Forwarded-For entry, which the client can set.")
        self.assertEqual(spoof["kind"], "code")
        self.assertEqual(memory["actually"], "The rate limiter in services/billing/app/limits.py keeps its counts in "
                                             "memory while gunicorn runs 4 workers.")
        self.assertEqual(memory["kind"], "config")
        self.assertEqual(memory["headline"], "Your rate limits are several times looser than you set")
        self.assertEqual([step["kind"] for step in memory["trace"]], ["flaw", "setting", "impact"])

    def test_fixed_app(self):
        self.assertEqual(run_check(ab_002, demo_app("fixed"), demo_snapshots("fixed"))["outcome"], "passed")


class KeyTest(unittest.TestCase):
    def check(self, files):
        with TempProject(files) as root:
            return run_check(ab_002, root)

    def test_fakeable_keys(self):
        self.assertEqual(where(self.check({LIMITS: slowapi()})), [(LIMITS, 6)])
        found = self.check({LIMITS: slowapi(WHOLE)})["findings"][0]
        self.assertIn("the whole X-Forwarded-For header", found["actually"])
        found = self.check({LIMITS: slowapi(key="get_ipaddr")})["findings"][0]
        self.assertEqual(found["actually"], "The rate limiter in api/limits.py counts requests by the "
                                            "X_FORWARDED_FOR header that slowapi's get_ipaddr reads, which no proxy "
                                            "sets, so only the client can.")
        lam = slowapi(key='lambda r: r.headers.get("x-forwarded-for") or r.client.host')
        self.assertEqual(where(self.check({LIMITS: lam})), [(LIMITS, 9)])

    def test_safe_keys(self):
        cases = {
            "last_entry": {LIMITS: slowapi(LAST)},
            "connecting_address": {LIMITS: slowapi(key="get_remote_address")},
            "not_slowapi": {LIMITS: slowapi().replace("from slowapi", "from mylib")},
            "tests": {"tests/test_limits.py": slowapi()},
        }
        for name, files in cases.items():
            with self.subTest(name):
                self.assertEqual(self.check(files)["outcome"], "passed")

    def test_fastapi_limiter_default_identifier(self):
        route = ("from fastapi import Depends, FastAPI\nfrom fastapi_limiter.depends import RateLimiter\n"
                 "app = FastAPI()\n\n@app.post('/redeem', dependencies=[Depends(RateLimiter(times=5, "
                 "seconds=60%s))])\ndef redeem():\n    return {}\n")
        self.assertEqual(where(self.check({"api/main.py": route % ""})), [("api/main.py", 5)])
        user_key = "async def by_user(request):\n    return request.state.user_id\n\n"
        self.assertEqual(self.check({"api/main.py": user_key + route % ", identifier=by_user"})["outcome"], "passed")
        init = ("from fastapi_limiter import FastAPILimiter\n\nasync def startup(redis):\n"
                "    await FastAPILimiter.init(redis, identifier=by_user)\n")
        self.assertEqual(self.check({"api/main.py": route % "", "api/startup.py": user_key + init})["outcome"],
                         "passed")

    def test_express_keys(self):
        first = ', keyGenerator: (req) => req.headers["x-forwarded-for"].split(",")[0]'
        result = self.check({"server.js": EXPRESS % ("", first + ", store")})
        self.assertEqual(where(result), [("server.js", 4)])
        last = ', keyGenerator: (req) => req.headers["x-forwarded-for"].split(",").at(-1)'
        self.assertEqual(self.check({"server.js": EXPRESS % ("", last + ", store")})["outcome"], "passed")

    def test_express_trust_proxy(self):
        trusting = EXPRESS % ('app.set("trust proxy", true);\n', ", store")
        result = self.check({"server.js": trusting})
        self.assertEqual(where(result), [("server.js", 4)])
        self.assertIn("sets trust proxy to true", result["findings"][0]["actually"])
        hops = EXPRESS % ('app.set("trust proxy", 1);\n', ", store")
        self.assertEqual(self.check({"server.js": hops})["outcome"], "passed")
        no_limiter = 'const app = require("express")();\napp.set("trust proxy", true);\n'
        self.assertEqual(self.check({"server.js": no_limiter})["outcome"], "passed")


class WorkersTest(unittest.TestCase):
    def check(self, files):
        with TempProject(files) as root:
            return run_check(ab_002, root)

    def test_memory_with_several_workers(self):
        cases = {
            "gunicorn_conf": ({"api/gunicorn.conf.py": "workers = 4\n"}, "gunicorn runs 4 workers"),
            "cpu_count": ({"gunicorn.conf.py": "import multiprocessing\nworkers = multiprocessing.cpu_count() * 2 + 1\n"},
                          "gunicorn runs a worker count worked out from the CPU count"),
            "procfile": ({"Procfile": "web: gunicorn api.main:app -w 3 -k uvicorn.workers.UvicornWorker\n"},
                         "gunicorn runs 3 workers"),
            "dockerfile": ({"api/Dockerfile": 'CMD ["uvicorn", "main:app", "--workers", "2"]\n'},
                           "uvicorn runs 2 workers"),
            "equals": ({"start.sh": "exec gunicorn main:app --workers=8\n"}, "gunicorn runs 8 workers"),
        }
        for name, (files, text) in cases.items():
            with self.subTest(name):
                files = dict(files)
                files[LIMITS] = slowapi(key="get_remote_address", extra="")
                found = self.check(files)["findings"]
                self.assertEqual(len(found), 1)
                self.assertIn(text, found[0]["actually"])
                self.assertEqual(found[0]["files"][0]["line"], 9)

    def test_memory_uri_counts_as_memory(self):
        files = {"gunicorn.conf.py": "workers = 2\n", LIMITS: slowapi(key="get_remote_address",
                                                                       extra=', storage_uri="memory://"')}
        self.assertEqual(self.check(files)["outcome"], "failed")

    def test_one_worker_shared_store_or_other_folder(self):
        cases = {
            "one_worker": {"gunicorn.conf.py": "workers = 1\n", LIMITS: slowapi(key="get_remote_address", extra="")},
            "redis": {"gunicorn.conf.py": "workers = 4\n", LIMITS: slowapi(key="get_remote_address")},
            "env_store": {"gunicorn.conf.py": "workers = 4\n",
                          LIMITS: slowapi(key="get_remote_address", extra=', storage_uri=os.environ["REDIS"]')},
            "other_service": {"worker/gunicorn.conf.py": "workers = 4\n",
                              LIMITS: slowapi(key="get_remote_address", extra="")},
            "no_setting": {LIMITS: slowapi(key="get_remote_address", extra="")},
        }
        for name, files in cases.items():
            with self.subTest(name):
                self.assertEqual(self.check(files)["outcome"], "passed")

    def test_express_memory_store(self):
        ecosystem = 'module.exports = { apps: [{ name: "api", script: "server.js", instances: "max" }] };\n'
        result = self.check({"server.js": EXPRESS % ("", ""), "ecosystem.config.js": ecosystem})
        self.assertEqual(where(result), [("server.js", 4)])
        self.assertIn("pm2 runs one instance per CPU", result["findings"][0]["actually"])
        forked = EXPRESS % ("", "") + 'const cluster = require("node:cluster");\nif (cluster.isPrimary) cluster.fork();\n'
        self.assertEqual(self.check({"server.js": forked})["outcome"], "failed")
        script = '{"scripts": {"start": "pm2-runtime start server.js -i 4"}}\n'
        self.assertEqual(self.check({"server.js": EXPRESS % ("", ""), "package.json": script})["outcome"], "failed")
        stored = EXPRESS % ("", ", store: new RedisStore({ sendCommand })")
        self.assertEqual(self.check({"server.js": stored, "ecosystem.config.js": ecosystem})["outcome"], "passed")
        single = ecosystem.replace('"max"', "1")
        self.assertEqual(self.check({"server.js": EXPRESS % ("", ""), "ecosystem.config.js": single})["outcome"],
                         "passed")


class ReviewTest(unittest.TestCase):
    """Cases from the stage 2e review."""

    def check(self, files):
        with TempProject(files) as root:
            return run_check(ab_002, root)

    def test_trust_proxy_needs_a_limiter_that_counts_by_ip_in_the_same_app(self):
        by_user = EXPRESS % ('app.set("trust proxy", true);\n', ", store, keyGenerator: (req) => req.user.id")
        self.assertEqual(self.check({"server.js": by_user})["outcome"], "passed")
        by_ip = EXPRESS % ('app.set("trust proxy", true);\n', ", store, keyGenerator: (req) => req.ip")
        self.assertEqual(self.check({"server.js": by_ip})["outcome"], "failed")
        trusting = 'const app = require("express")();\napp.set("trust proxy", true);\n'
        other = EXPRESS % ('app.set("trust proxy", 1);\n', ", store")
        self.assertEqual(self.check({"a/server.js": trusting, "b/server.js": other})["outcome"], "passed")
        enabled = EXPRESS % ('app.enable("trust proxy");\n', ", store")
        self.assertEqual(where(self.check({"server.js": enabled})), [("server.js", 4)])

    def test_worker_settings_in_comments_or_other_apps_do_not_count(self):
        limits = {"api/app/limits.py": slowapi(key="get_remote_address", extra="")}
        commented = dict(limits, Makefile="# prod: gunicorn -w 4 app.main:app\nrun:\n\tuvicorn api.app.main:app\n")
        self.assertEqual(self.check(commented)["outcome"], "passed")
        compose = ("services:\n  api:\n    command: uvicorn api.app.main:app\n"
                   "  other:\n    command: uvicorn other.main:app --workers 4\n")
        self.assertEqual(self.check(dict(limits, **{"docker-compose.yml": compose}))["outcome"], "passed")
        own = compose.replace("uvicorn api.app.main:app", "uvicorn api.app.main:app --workers 2")
        found = self.check(dict(limits, **{"docker-compose.yml": own}))["findings"]
        self.assertEqual(len(found), 1)
        setting = [step for step in found[0]["trace"] if step["kind"] == "setting"][0]
        self.assertEqual(setting["text"], "uvicorn runs 2 workers (docker-compose.yml)")

    def test_fastapi_limiter_0_2_in_memory_buckets(self):
        route = ("from fastapi import Depends, FastAPI\nfrom fastapi_limiter.depends import RateLimiter\n"
                 "from pyrate_limiter import Duration, Limiter, Rate%s\n\napp = FastAPI()\nlimiter = Limiter(%s)\n\n\n"
                 "async def by_user(request):\n    return request.state.user_id\n\n\n"
                 "@app.post('/redeem', dependencies=[Depends(RateLimiter(limiter=limiter, identifier=by_user))])\n"
                 "def redeem():\n    return {}\n")
        memory = route % ("", "Rate(5, Duration.MINUTE)")
        result = self.check({"api/main.py": memory, "api/gunicorn.conf.py": "workers = 4\n"})
        self.assertEqual(where(result), [("api/main.py", 6)])
        self.assertEqual(result["findings"][0]["kind"], "config")
        redis = route % (", RedisBucket", 'RedisBucket.init([Rate(5, Duration.MINUTE)], redis, "redeem")')
        self.assertEqual(self.check({"api/main.py": redis, "api/gunicorn.conf.py": "workers = 4\n"})["outcome"],
                         "passed")

    def test_one_finding_for_the_default_identifier_in_a_file(self):
        head = "from fastapi import Depends, FastAPI\nfrom fastapi_limiter.depends import RateLimiter\napp = FastAPI()\n"
        route = ("\n\n@app.post('/%s', dependencies=[Depends(RateLimiter(times=5, seconds=60))])\n"
                 "def %s():\n    return {}\n")
        source = head + route % ("a", "a") + route % ("b", "b") + route % ("c", "c")
        found = self.check({"api/main.py": source})["findings"]
        self.assertEqual(len(found), 1)
        self.assertEqual([f["line"] for f in found[0]["files"]], [6, 11, 16])

    def test_destructured_first_entry(self):
        key = ', keyGenerator: (req) => { const [first] = String(req.headers["x-forwarded-for"]).split(","); ' \
              "return first; }"
        found = self.check({"server.js": EXPRESS % ("", key + ", store")})["findings"][0]
        self.assertIn("the first X-Forwarded-For entry", found["actually"])

    def test_a_docstring_that_names_the_header_is_no_read(self):
        """A reviewer's false positive: a key function whose docstring says it does not read X-Forwarded-For."""
        doc = '"""The connecting address. X-Forwarded-For is never read: anyone can write it."""\n    '
        safe = slowapi(doc + "return request.client.host")
        self.assertEqual(self.check({LIMITS: safe})["outcome"], "passed")
        lone = slowapi('"X-Forwarded-For is not read here"\n    return request.client.host')
        self.assertEqual(self.check({LIMITS: lone})["outcome"], "passed")
        reads = self.check({LIMITS: slowapi(doc + FIRST)})
        self.assertEqual(where(reads), [(LIMITS, 7)])      # the line that reads it, not the docstring's
        self.assertIn("the first X-Forwarded-For entry", reads["findings"][0]["actually"])


if __name__ == "__main__":
    unittest.main()
