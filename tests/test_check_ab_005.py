import unittest

import _path  # noqa: F401
from checks import ab_005
from fixtures import TempProject, demo_app, demo_snapshots, run_check, where

API = "api/main.py"
HEAD = ("import asyncio\nimport subprocess\nimport time\nimport urllib.request\n"
        "from itertools import islice\nfrom typing import Annotated\n\n"
        "import httpx\nimport requests\nimport stripe\n"
        "from fastapi import FastAPI, Query\nfrom fastapi.concurrency import run_in_threadpool\n"
        "from sqlalchemy import select\n"
        "app = FastAPI()\n\n\n")
LINE = 19


def route(body, kind="async def", params=""):
    return HEAD + "@app.get('/items')\n%s items(%s):\n    %s\n    return {}\n" % (kind, params, body)


class DemoPairTest(unittest.TestCase):
    def test_vulnerable_app(self):
        result = run_check(ab_005, demo_app("vulnerable"), demo_snapshots("vulnerable"))
        self.assertEqual(where(result), [("services/billing/app/credits.py", 48),
                                         ("services/billing/app/webhooks.py", 17)])
        invoices, webhook = result["findings"]
        self.assertEqual(invoices["actually"], "GET /invoices (services/billing/app/credits.py) is async and calls the "
                                               "sync Supabase client's .execute() without await, so every other "
                                               "request waits while it runs.")
        self.assertEqual(webhook["actually"], "POST /webhooks/stripe (services/billing/app/webhooks.py) is async and "
                                              "calls set_plan(), which uses the sync Supabase client's .execute(), "
                                              "so every other request waits while it runs.")
        self.assertEqual([step["kind"] for step in webhook["trace"]], ["entry", "flaw", "flaw", "impact"])
        self.assertEqual((webhook["trace"][2]["location"]["path"], webhook["trace"][2]["location"]["line"]),
                         ("services/billing/app/db.py", 10))

    def test_fixed_app(self):
        self.assertEqual(run_check(ab_005, demo_app("fixed"), demo_snapshots("fixed"))["outcome"], "passed")


class BlockingTest(unittest.TestCase):
    def check(self, files):
        with TempProject(files) as root:
            return run_check(ab_005, root)

    def test_blocking_calls_in_async_routes(self):
        cases = {
            "requests": "requests.get('https://api.example/items')",
            "httpx": "httpx.post('https://api.example/items', json={})",
            "httpx_client": "httpx.Client().get('https://api.example/items')",
            "sleep": "time.sleep(2)",
            "urlopen": "urllib.request.urlopen('https://api.example/items')",
            "subprocess": "subprocess.run(['convert', 'a.png', 'b.png'])",
            "stripe": "stripe.Customer.create(email='a@b.example')",
            "supabase": "client.table('items').select('*').execute()",
            "in_branch": "if True:\n        requests.get('https://api.example/items')",
        }
        for name, body in cases.items():
            with self.subTest(name):
                result = self.check({API: route(body)})
                self.assertEqual(where(result), [(API, LINE + body.count("\n"))])
                self.assertEqual(result["findings"][0]["headline"],
                                 "One slow request can stall every other request to this server")

    def test_safe_shapes(self):
        cases = {
            "plain_def": route("requests.get('https://api.example/items')", kind="def"),
            "awaited_async_client": route("await httpx.AsyncClient().get('https://api.example/items')"),
            "asyncio_sleep": route("await asyncio.sleep(2)"),
            "thread_pool": route("await run_in_threadpool(requests.get, 'https://api.example/items')"),
            "thread_pool_lambda": route("await run_in_threadpool(lambda: requests.get('https://api.example'))"),
            "async_supabase": route("await client.table('items').select('*').execute()"),
            "stripe_async": route("await stripe.Customer.create_async(email='a@b.example')"),
            "signature_check": route("stripe.Webhook.construct_event(b'', '', 'whsec')"),
            "nested_def": route("def later():\n        requests.get('https://api.example')"),
            "session_get": route("session.get('https://api.example/items')"),
        }
        for name, source in cases.items():
            with self.subTest(name):
                self.assertEqual(self.check({API: source})["outcome"], "passed")

    def test_from_imports(self):
        source = route("sleep(1)").replace("import time\n", "from time import sleep\n")
        self.assertEqual(where(self.check({API: source})), [(API, LINE)])
        own = route("sleep(1)").replace("import time\n", "from .timing import sleep\n")
        self.assertEqual(self.check({API: own})["outcome"], "passed")

    def test_one_step_into_plain_functions(self):
        helper = "import requests\n\n\ndef fetch(url):\n    return requests.get(url, timeout=5)\n"
        source = route("fetch('https://api.example/items')").replace("app = FastAPI()", "from .net import fetch\n"
                                                                                       "app = FastAPI()")
        result = self.check({API: source, "api/net.py": helper})
        self.assertEqual(where(result), [(API, LINE + 1)])
        self.assertIn("calls fetch(), which uses requests.get", result["findings"][0]["actually"])
        async_helper = helper.replace("def fetch", "async def fetch")
        awaited = source.replace("    fetch(", "    await fetch(")
        result = self.check({API: awaited, "api/net.py": async_helper})
        self.assertIn("calls fetch(), which uses requests.get", result["findings"][0]["actually"])
        truly_async = ("import httpx\n\n\nasync def fetch(url):\n    async with httpx.AsyncClient() as client:\n"
                       "        return await client.get(url)\n")
        self.assertEqual(self.check({API: awaited, "api/net.py": truly_async})["outcome"], "passed")
        pooled = source.replace("    fetch('https", "    await run_in_threadpool(fetch, 'https")
        self.assertEqual(self.check({API: pooled, "api/net.py": helper})["outcome"], "passed")


class PageSizeTest(unittest.TestCase):
    def check(self, files):
        with TempProject(files) as root:
            return run_check(ab_005, root)

    def test_unbounded_page_sizes(self):
        cases = {
            "sql": ("limit: int = 50", "cursor.execute('SELECT * FROM items LIMIT %s', (limit,))", "a SQL LIMIT"),
            "fstring": ("limit: int = 50", "db.execute(f'SELECT * FROM items LIMIT {limit}')", "a SQL LIMIT"),
            "sqlalchemy": ("page_size: int = 20", "session.execute(select(Item).limit(page_size))", ".limit()"),
            "camel": ("pageSize: int = 20", "session.execute(select(Item).limit(pageSize))", ".limit()"),
            "fetchmany": ("count: int = 10", "cursor.fetchmany(count)", ".fetchmany()"),
            "islice": ("take: int = 10", "list(islice(rows, take))", "islice()"),
            "lower_only": ("limit: int = Query(50, ge=1)", "cursor.fetchmany(limit)", ".fetchmany()"),
        }
        for name, (params, body, target) in cases.items():
            with self.subTest(name):
                result = self.check({API: route(body, kind="def", params=params)})
                self.assertEqual(where(result), [(API, LINE - 1)])
                self.assertTrue(result["findings"][0]["actually"].endswith("passes it to %s." % target))
                self.assertEqual(result["findings"][0]["headline"], "Anyone can ask this route for every row at once")

    def test_bounded_or_unrelated_pass(self):
        cases = {
            "query_le": ("limit: int = Query(50, ge=1, le=100)", "cursor.fetchmany(limit)"),
            "annotated": ("limit: Annotated[int, Query(le=100)] = 50", "cursor.fetchmany(limit)"),
            "supabase": ("limit: int = 50", "client.table('items').select('*').limit(limit).execute()"),
            "not_a_query": ("size: int = 256", "make_thumbnail(size)"),
            "not_int": ("limit: str = '50'", "cursor.fetchmany(limit)"),
            "other_name": ("offset: int = 0", "session.execute(select(Item).limit(50).offset(offset))"),
        }
        for name, (params, body) in cases.items():
            with self.subTest(name):
                self.assertEqual(self.check({API: route(body, kind="def", params=params)})["outcome"], "passed")


class ReviewTest(unittest.TestCase):
    """Cases from the stage 2e review."""

    def check(self, files):
        with TempProject(files) as root:
            return run_check(ab_005, root)

    def test_calls_handed_to_tasks_are_not_blocking(self):
        gathered = route("users, orders = await asyncio.gather(sb.table('users').select('*').execute(), "
                         "sb.table('orders').select('*').execute())")
        self.assertEqual(self.check({API: gathered})["outcome"], "passed")
        task = route("asyncio.create_task(sb.table('audit').insert({}).execute())")
        self.assertEqual(self.check({API: task})["outcome"], "passed")

    def test_caps_in_code(self):
        capped = route("limit = min(limit, 100)\n    cursor.fetchmany(limit)", kind="def", params="limit: int = 50")
        self.assertEqual(self.check({API: capped})["outcome"], "passed")
        raised = route("if limit > 100:\n        raise ValueError('too many')\n    cursor.fetchmany(limit)",
                       kind="def", params="limit: int = 50")
        self.assertEqual(self.check({API: raised})["outcome"], "passed")
        lower_only = route("if limit < 1:\n        raise ValueError('too few')\n    cursor.fetchmany(limit)",
                           kind="def", params="limit: int = 50")
        self.assertEqual(self.check({API: lower_only})["outcome"], "failed")

    def test_sql_limit_needs_sql(self):
        message = route("if limit <= 0:\n        raise ValueError(f'limit must be positive, got {limit}')\n"
                        "    return ROWS[:limit]", kind="def", params="limit: int = 50")
        self.assertEqual(self.check({API: message})["outcome"], "passed")

    def test_helpers_resolve_through_the_module(self):
        own = route("load('key')").replace("app = FastAPI()", "app = FastAPI()\n\n\ndef load(key):\n"
                                                              "    return CACHE.get(key)\n")
        other = "import requests\n\n\ndef load(url):\n    return requests.get(url)\n"
        self.assertEqual(self.check({API: own, "scripts/sync.py": other})["outcome"], "passed")

    def test_page_size_passed_to_a_helper(self):
        crud = ("from sqlalchemy.orm import Session\n\n\ndef get_users(db: Session, skip: int = 0, limit: int = 100):\n"
                "    return db.query(User).offset(skip).limit(limit).all()\n")
        source = route("crud.get_users(db, skip=skip, limit=limit)", kind="def",
                       params="skip: int = 0, limit: int = 100").replace("app = FastAPI()",
                                                                        "from . import crud\napp = FastAPI()")
        result = self.check({API: source, "api/crud.py": crud})
        self.assertEqual(where(result), [(API, LINE)])
        self.assertTrue(result["findings"][0]["actually"].endswith("passes it to .limit() in get_users()."))


class HuntTest(unittest.TestCase):
    """Shapes found in review: imports under other names, tasks made from the project's coroutines, page sizes."""

    def check(self, files):
        with TempProject(files) as root:
            return run_check(ab_005, root)

    def test_blocking_calls_imported_under_other_names(self):
        cases = {
            "import requests as rq": ("rq.get('https://api.example/a')", "requests.get"),
            "from requests import get": ("get('https://api.example/a')", "requests.get"),
            "import time as clock": ("clock.sleep(1)", "time.sleep"),
            "from subprocess import run": ("run(['ls'])", "subprocess.run"),
        }
        for imported, (call, label) in cases.items():
            with self.subTest(imported):
                source = route(call).replace("app = FastAPI()", imported + "\napp = FastAPI()")
                result = self.check({API: source})
                self.assertEqual(where(result), [(API, LINE + 1)])
                self.assertIn("calls %s without await" % label, result["findings"][0]["actually"])
        shadow = route("requests.get('https://api.example/a')").replace("import requests\n",
                                                                        "from app import requests\n")
        self.assertEqual(self.check({API: shadow})["outcome"], "passed")

    def test_coroutines_of_the_project_handed_to_tasks_are_followed(self):
        helper = ("async def fetch(url):\n    return requests.get(url).json()\n\n\n")
        for body in ("await asyncio.gather(fetch('https://api.example/a'), fetch('https://api.example/b'))",
                     "await asyncio.create_task(fetch('https://api.example/a'))",
                     "await asyncio.wait_for(fetch('https://api.example/a'), 5)"):
            with self.subTest(body):
                source = route(body).replace("@app.get('/items')", helper + "@app.get('/items')")
                result = self.check({API: source})
                self.assertIn("calls fetch(), which uses requests.get", result["findings"][0]["actually"])
        quiet = ("async def fetch(url):\n    async with httpx.AsyncClient() as client:\n"
                 "        return (await client.get(url)).json()\n\n\n")
        source = route("await asyncio.gather(fetch('https://api.example/a'))").replace(
            "@app.get('/items')", quiet + "@app.get('/items')")
        self.assertEqual(self.check({API: source})["outcome"], "passed")

    def test_page_size_bounds_and_types(self):
        query = "return db.execute(select(Item).limit(limit)).all()"
        head = "from annotated_types import Le, Lt\nfrom pydantic import PositiveInt\n"
        cases = {
            "le": ("limit: Annotated[int, Le(100)] = 50", "passed"),
            "lt": ("limit: Annotated[int, Lt(101)] = 50", "passed"),
            "positive_int": ("limit: PositiveInt = 50", "failed"),
        }
        for name, (param, outcome) in cases.items():
            with self.subTest(name):
                source = route(query, kind="def", params=param).replace("app = FastAPI()", head + "app = FastAPI()")
                self.assertEqual(self.check({API: source})["outcome"], outcome)

    def test_what_a_log_line_says_is_no_sql(self):
        said = ("logger.info(f'Listing items from cache with limit {limit}')\n    "
                "print('rows from', limit, 'select limit')")
        source = route(said, kind="def", params="limit: int = 50")
        self.assertEqual(self.check({API: source})["outcome"], "passed")
        query = route("print(db.execute(select(Item).limit(limit)).all())", kind="def", params="limit: int = 50")
        self.assertEqual(where(self.check({API: query})), [(API, LINE - 1)])      # the parameter's line


if __name__ == "__main__":
    unittest.main()
