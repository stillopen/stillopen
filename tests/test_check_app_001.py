import unittest

import _path  # noqa: F401
from checks import app_001
from fixtures import TempProject, demo_app, demo_snapshots, run_check, where

API = "api/main.py"
WORKERS = {"gunicorn.conf.py": "workers = 4\n"}
HEAD = "from fastapi import FastAPI\napp = FastAPI()\n"
QUOTA = (HEAD + "_usage = {}\n\n\n@app.post('/export')\ndef export(user_id: str):\n"
         "    if _usage.get(user_id, 0) >= 3:\n        return {'error': 'limit'}\n"
         "    _usage[user_id] = _usage.get(user_id, 0) + 1\n    return {'ok': True}\n")
ONCE = (HEAD + "processed = set()\n\n\n@app.post('/webhook')\ndef webhook(event_id: str):\n"
        "    if event_id in processed:\n        return {'duplicate': True}\n"
        "    processed.add(event_id)\n    return {'ok': True}\n")


class DemoPairTest(unittest.TestCase):
    def test_vulnerable_app(self):
        result = run_check(app_001, demo_app("vulnerable"), demo_snapshots("vulnerable"))
        self.assertEqual(where(result), [("services/billing/app/usage.py", 10)])
        found = result["findings"][0]
        self.assertEqual(found["actually"], "_exports_this_month in services/billing/app/usage.py is kept in one "
                                            "process's memory and decides a limit, while gunicorn runs 4 workers.")
        self.assertEqual([step["kind"] for step in found["trace"]], ["flaw", "flaw", "setting", "impact"])

    def test_fixed_app(self):
        self.assertEqual(run_check(app_001, demo_app("fixed"), demo_snapshots("fixed"))["outcome"], "passed")


class PythonTest(unittest.TestCase):
    def check(self, files):
        with TempProject(files) as root:
            return run_check(app_001, root)

    def test_quota_and_once_only_state(self):
        found = self.check(dict(WORKERS, **{API: QUOTA}))["findings"]
        self.assertEqual([(f["files"][0]["line"], f["headline"]) for f in found],
                         [(3, "Your usage limits count separately in each server worker")])
        found = self.check(dict(WORKERS, **{API: ONCE}))["findings"]
        self.assertEqual([(f["files"][0]["line"], f["headline"]) for f in found],
                         [(3, "Actions meant to happen once can happen once per server worker")])

    def test_one_step_into_a_helper(self):
        source = (HEAD + "from collections import Counter\nattempts = Counter()\n\n\ndef too_many(key):\n"
                  "    attempts[key] += 1\n    return attempts[key] > 5\n\n\n@app.post('/verify')\n"
                  "def verify(code: str):\n    if too_many(code):\n        return {'error': 'slow down'}\n"
                  "    return {'ok': True}\n")
        self.assertEqual(where(self.check(dict(WORKERS, **{API: source}))), [(API, 4)])

    def test_left_alone(self):
        memo = (HEAD + "_cache = {}\n\n\n@app.get('/price')\ndef price(sku: str):\n"
                "    if sku in _cache:\n        return _cache[sku]\n    _cache[sku] = lookup(sku)\n"
                "    return _cache[sku]\n")
        read_only = (HEAD + "ALLOWED = {'a', 'b'}\n\n\n@app.get('/x')\ndef x(kind: str):\n"
                     "    if kind in ALLOWED:\n        return {'ok': True}\n    return {}\n")
        cases = {
            "no_workers": {API: QUOTA},
            "one_worker": {"gunicorn.conf.py": "workers = 1\n", API: QUOTA},
            "memo_cache": dict(WORKERS, **{API: memo}),
            "read_only": dict(WORKERS, **{API: read_only}),
            "other_app": {"worker/gunicorn.conf.py": "workers = 4\n", API: QUOTA},
        }
        for name, files in cases.items():
            with self.subTest(name):
                self.assertEqual(self.check(files)["outcome"], "passed")


class ExpressTest(unittest.TestCase):
    def check(self, files):
        with TempProject(files) as root:
            return run_check(app_001, root)

    def test_express_state_with_pm2(self):
        server = ('const express = require("express");\nconst app = express();\nconst seen = new Set();\n'
                  'app.post("/hook", (req, res) => {\n  if (seen.has(req.body.id)) return res.sendStatus(200);\n'
                  "  seen.add(req.body.id);\n  res.sendStatus(200);\n});\n")
        ecosystem = 'module.exports = { apps: [{ name: "api", script: "server.js", instances: 4 }] };\n'
        self.assertEqual(where(self.check({"server.js": server, "ecosystem.config.js": ecosystem})),
                         [("server.js", 3)])
        self.assertEqual(self.check({"server.js": server})["outcome"], "passed")
        counter = server.replace("new Set()", "{}").replace("if (seen.has(req.body.id))", "if (seen[req.ip] >= 3)") \
            .replace("seen.add(req.body.id);", "seen[req.ip] = (seen[req.ip] || 0) + 1;")
        found = self.check({"server.js": counter, "ecosystem.config.js": ecosystem})["findings"]
        self.assertEqual(found[0]["headline"], "Your usage limits count separately in each server worker")


PM2 = ("ecosystem.config.js", 'module.exports = { apps: [{ name: "api", script: "server.js", instances: 4 }] };\n')
EXPRESS_HEAD = 'const express = require("express");\nconst app = express();\n'


class ReviewTest(unittest.TestCase):
    """Cases from the stage 2f review."""

    def check(self, files):
        with TempProject(files) as root:
            return run_check(app_001, root)

    def test_a_cached_list_cut_to_a_length(self):
        """Reported: a memo cache read into a local, then if len(items) > limit: items = items[:limit]."""
        memo = ("_cache = {}\n\n\n@app.get('/items')\ndef items(limit: int = 20):\n    items = _cache.get('items')\n"
                "    if items is None:\n        items = load()\n        _cache['items'] = items\n%s    return items\n")
        for name, cut in (("a slice", "    if len(items) > limit:\n        items = items[:limit]\n"),
                          ("the last ones", "    if len(items) >= limit:\n        items = items[-limit:]\n"),
                          ("del", "    if len(items) > limit:\n        del items[limit:]\n")):
            with self.subTest(name):
                self.assertEqual(self.check(dict(WORKERS, **{API: HEAD + memo % cut}))["outcome"], "passed")
        for name, cut in (("a refusal beside the cut", "    if len(items) > limit:\n        items = items[:limit]\n"
                                                       "        return {'error': 'too many'}\n"),
                          ("an else", "    if len(items) > limit:\n        items = items[:limit]\n    else:\n"
                                      "        return {'error': 'too few'}\n")):
            with self.subTest(name):
                self.assertEqual(self.check(dict(WORKERS, **{API: HEAD + memo % cut}))["outcome"], "failed")
        attempts = ("_attempts = {}\n\n\n@app.post('/login')\ndef login(ip: str):\n"
                    "    tries = _attempts.setdefault(ip, [])\n    tries.append(1)\n    if len(tries) > 5:\n"
                    "        return {'error': 'slow down'}\n    return {}\n")
        self.assertEqual(where(self.check(dict(WORKERS, **{API: HEAD + attempts}))), [(API, 3)])

    def test_caches_shadows_and_caps_are_left_alone(self):
        python = {
            "fill": "_cache = {}\n\n\n@app.get('/price')\ndef price(sku: str):\n    if sku not in _cache:\n"
                    "        _cache[sku] = lookup(sku)\n    return {'price': _cache[sku]}\n",
            "read": "_cache = {}\n\n\n@app.get('/user')\ndef user(uid: str):\n    if uid in _cache:\n"
                    "        data = _cache[uid]\n    else:\n        data = load(uid)\n        _cache[uid] = data\n"
                    "    return data\n",
            "locks": "_locks = {}\n\n\n@app.post('/job')\nasync def job(key: str):\n    if key not in _locks:\n"
                     "        _locks[key] = asyncio.Lock()\n    async with _locks[key]:\n        return {}\n",
            "cap": "_cache = {}\nMAX = 100\n\n\n@app.get('/item')\ndef item(key: str):\n    if len(_cache) > MAX:\n"
                   "        _cache.clear()\n    _cache[key] = load(key)\n    return _cache[key]\n",
            "shadow": "seen = set()\n\n\n@app.post('/batch')\ndef batch(ids: list):\n    seen = set()\n"
                      "    for i in ids:\n        if i in seen:\n            continue\n        seen.add(i)\n    return "
                      "{}\n",
        }
        for name, body in python.items():
            with self.subTest(name):
                self.assertEqual(self.check(dict(WORKERS, **{API: HEAD + body}))["outcome"], "passed")
        express = {
            "cache": EXPRESS_HEAD + "const cache = new Map();\n"
                                    'app.get("/x", (req, res) => {\n  const k = req.query.k;\n'
                                    "  if (cache.has(k)) return res.json(cache.get(k));\n"
                                    "  cache.set(k, load(k));\n  res.json(cache.get(k));\n});\n",
            "shadow": EXPRESS_HEAD + "const seen = new Set();\n"
                                     'app.post("/batch", (req, res) => {\n  const seen = new Set();\n'
                                     "  for (const id of req.body.ids) {\n    if (seen.has(id)) continue;\n"
                                     "    seen.add(id);\n  }\n  res.json({});\n});\n",
        }
        for name, source in express.items():
            with self.subTest(name):
                self.assertEqual(self.check({"server.js": source, PM2[0]: PM2[1]})["outcome"], "passed")

    def test_helpers_locals_defaults_and_types(self):
        helper = (EXPRESS_HEAD + "const attempts = new Map();\n"
                  "function tooMany(ip) {\n  attempts.set(ip, (attempts.get(ip) || 0) + 1);\n"
                  "  return attempts.get(ip) > 5;\n}\n"
                  'app.post("/verify", (req, res) => {\n  if (tooMany(req.ip)) return res.sendStatus(429);\n'
                  "  res.json({});\n});\n")
        local = (EXPRESS_HEAD + "const exportsUsed = new Map();\n"
                 'app.post("/export", (req, res) => {\n  const n = exportsUsed.get(req.user.id) || 0;\n'
                 "  if (n >= 3) return res.sendStatus(402);\n  exportsUsed.set(req.user.id, n + 1);\n"
                 "  res.json({});\n});\n")
        inline = local.replace("  const n = exportsUsed.get(req.user.id) || 0;\n  if (n >= 3)",
                               "  if ((exportsUsed.get(req.user.id) || 0) >= 3)").replace(
            "exportsUsed.set(req.user.id, n + 1)", "exportsUsed.set(req.user.id, 1)")
        typed = (EXPRESS_HEAD + "const usedCodes: Set<string> = new Set();\n"
                 'app.post("/redeem", (req, res) => {\n  if (usedCodes.has(req.body.code)) return '
                 'res.sendStatus(409);\n'
                 "  usedCodes.add(req.body.code);\n  res.json({});\n});\n")
        for name, source in (("helper", helper), ("local", local), ("inline", inline), ("typed", typed)):
            with self.subTest(name):
                path = "server.ts" if name == "typed" else "server.js"
                self.assertEqual(self.check({path: source, PM2[0]: PM2[1].replace("server.js", path)})["outcome"],
                                 "failed")
        python = (HEAD + "_usage = {}\nFREE_LIMIT = 3\n\n\n@app.post('/export')\ndef export(user_id: str):\n"
                  "    used = _usage.get(user_id, 0)\n    if used >= FREE_LIMIT:\n        return {'error': 'limit'}\n"
                  "    _usage[user_id] = used + 1\n    return {}\n")
        self.assertEqual(self.check(dict(WORKERS, **{API: python}))["outcome"], "failed")


class RealisticShapesTest(unittest.TestCase):
    """Timed caches, warnings kept from repeating and repeat-safe writes are left alone; cooldowns, dated quotas and
    once-only work that repeats are still reported."""

    def check(self, files):
        with TempProject(files) as root:
            return run_check(app_001, root)

    def python(self, body):
        return self.check(dict(WORKERS, **{API: HEAD + "import time\nimport logging\nlogger = logging.getLogger()\n"
                                                 + body}))

    def test_left_alone(self):
        cases = {
            "cache_hit_local": "_C = {}\n\n\n@app.get('/listings')\ndef listings(region: str):\n"
                               "    now = time.time()\n    hit = _C.get(region)\n"
                               "    if hit and now - hit[0] < 60:\n        return hit[1]\n"
                               "    payload = load(region)\n    _C[region] = (now, payload)\n    return payload\n",
            "cache_keys": "_idx = {'ts': 0.0, 'results': None}\n\n\ndef _index():\n    now = time.monotonic()\n"
                          "    if _idx['results'] is not None and now - _idx['ts'] < 300:\n"
                          "        return _idx['results']\n    _idx.update(ts=now, results=read())\n"
                          "    return _idx['results']\n\n\n@app.get('/index')\ndef index():\n"
                          "    return {'rows': _index()}\n",
            "cache_expires": "_P = {}\n\n\n@app.get('/log')\ndef log(region: str):\n    cached = _P.get(region)\n"
                             "    if cached and cached['expires'] > time.time():\n        return cached['data']\n"
                             "    data = load(region)\n    _P[region] = {'data': data, 'expires': time.time() + 60}\n"
                             "    return data\n",
            "warn_once": "_WARNED = set()\n\n\n@app.get('/plans')\ndef plan(sku: str):\n"
                         "    row = find(sku)\n    if row is None and sku not in _WARNED:\n"
                         "        _WARNED.add(sku)\n        logger.warning('no price row for %s', sku)\n"
                         "    return {'row': row}\n",
            "warn_once_chain": "_W = set()\n\n\n@app.get('/rows')\ndef rows(account: str):\n    row = find(account)\n"
                               "    if row is None and account not in _W:\n        _W.add(account)\n"
                               "        logging.getLogger('api').warning('no row for %r', account)\n"
                               "    return {'row': row}\n",
            "warn_once_elif":"_KEYS = set()\n\n\n@app.get('/tags')\ndef tags(key: str):\n    entry = lookup(key)\n"
                              "    if entry:\n        pass\n    elif key and key not in _KEYS:\n"
                              "        _KEYS.add(key)\n        logging.warning('no entry for %r', key)\n"
                              "    return {}\n",
            "repeat_safe_write": "_SEEN = set()\n\n\ndef _mark(sb, account_id, week):\n    key = (account_id, week)\n"
                                 "    if key in _SEEN:\n        return\n"
                                 "    sb.table('visits_weekly').upsert({'account_id': account_id, 'week': week},\n"
                                 "                            on_conflict='account_id,week', ignore_duplicates=True)"
                                 ".execute()\n    _SEEN.add(key)\n\n\n@app.post('/ping')\n"
                                 "def ping(account_id: str):\n    _mark(sb, account_id, this_week())\n"
                                 "    return {'ok': True}\n",
            "repeat_safe_sql": "_SEEN = set()\n\n\n@app.post('/visit')\ndef visit(user_id: str):\n"
                               "    if user_id in _SEEN:\n        return {}\n"
                               "    db.execute('INSERT INTO visits (user_id) VALUES (%s) ON CONFLICT DO NOTHING', "
                               "(user_id,))\n    _SEEN.add(user_id)\n    return {}\n",
        }
        for name, body in cases.items():
            with self.subTest(name):
                self.assertEqual(self.python(body)["outcome"], "passed")

    def test_still_reported(self):
        cases = {
            "cooldown": ("_last = {}\n\n\n@app.post('/send')\ndef send(user: str):\n    now = time.time()\n"
                         "    if now - _last.get(user, 0) < 60:\n        raise HTTPException(status_code=429)\n"
                         "    _last[user] = now\n    return {'ok': True}\n", "quota"),
            "dated_quota": ("_usage = {}\n\n\n@app.post('/export')\ndef export(user: str):\n"
                            "    now = time.time()\n    key = (user, int(now // 86400))\n"
                            "    if _usage.get(key, 0) >= 3:\n"
                            "        return {'error': 'daily limit', 'used': _usage.get(key)}\n"
                            "    _usage[key] = _usage.get(key, 0) + 1\n    return {'ok': True}\n", "quota"),
            "once_then_insert": ("processed = set()\n\n\n@app.post('/webhook')\ndef webhook(eid: str):\n"
                                 "    if eid in processed:\n        return {}\n"
                                 "    sb.table('credits').insert({'event': eid}).execute()\n"
                                 "    processed.add(eid)\n    return {}\n", "once"),
            "upsert_and_insert": ("processed = set()\n\n\n@app.post('/grant')\ndef grant(eid: str):\n"
                                  "    if eid in processed:\n        return {}\n"
                                  "    sb.table('events').upsert({'id': eid}, on_conflict='id').execute()\n"
                                  "    sb.table('credits').insert({'event': eid}).execute()\n"
                                  "    processed.add(eid)\n    return {}\n", "once"),
            "logs_and_acts": ("_granted = set()\n\n\n@app.post('/bonus')\ndef bonus(uid: str):\n"
                              "    if uid not in _granted:\n        _granted.add(uid)\n"
                              "        logger.info('bonus for %s', uid)\n        give_credits(uid, 10)\n"
                              "    return {}\n", "once"),
        }
        for name, (body, kind) in cases.items():
            with self.subTest(name):
                found = self.python(body)["findings"]
                self.assertEqual(len(found), 1, name)
                self.assertIn("decides %s" % ("a limit" if kind == "quota" else "what was already done"),
                              found[0]["actually"])

    def test_express(self):
        def run(body):
            return self.check({"server.js": EXPRESS_HEAD + body, PM2[0]: PM2[1]})

        left_alone = {
            "cache": "const cache = new Map();\napp.get('/x', (req, res) => {\n  const k = req.query.k;\n"
                     "  const hit = cache.get(k);\n"
                     "  if (hit && Date.now() - hit.at < 60000) return res.json(hit.data);\n"
                     "  const data = load(k);\n  cache.set(k, { at: Date.now(), data });\n  res.json(data);\n});\n",
            "cache_stamp": "const cache = new Map();\napp.get('/z', (req, res) => {\n  const k = req.query.k;\n"
                           "  const stamp = cache.get(k)?.at;\n"
                           "  if (stamp > Date.now() - 60000) return res.json(cache.get(k).data);\n"
                           "  cache.set(k, { at: Date.now(), data: load(k) });\n  res.json(cache.get(k).data);\n});\n",
            "warn_once": "const warned = new Set();\napp.get('/y', (req, res) => {\n  const k = req.query.k;\n"
                         "  if (!warned.has(k)) {\n    warned.add(k)\n    console.warn('missing', k)\n  }\n"
                         "  res.json({});\n});\n",
        }
        for name, body in left_alone.items():
            with self.subTest(name):
                self.assertEqual(run(body)["outcome"], "passed")
        cooldown = ("const last = new Map();\napp.post('/send', (req, res) => {\n  const u = req.body.user;\n"
                    "  const seen = last.get(u);\n"
                    "  if (seen && Date.now() - seen < 60000) return res.status(429).json({ error: 'wait' });\n"
                    "  last.set(u, Date.now());\n  res.json({ ok: true });\n});\n")
        self.assertEqual(len(run(cooldown)["findings"]), 1)
        acts = ("const granted = new Set();\napp.post('/bonus', (req, res) => {\n  const u = req.body.user;\n"
                "  if (!granted.has(u)) {\n    granted.add(u);\n    giveCredits(u, 10);\n  }\n  res.json({});\n});\n")
        self.assertEqual(len(run(acts)["findings"]), 1)


class NarrowExclusionTest(unittest.TestCase):
    """The exclusions are narrow: every shape here is a limit or once-only guard that a looser rule would let through,
    or a harmless shape a looser rule would still report."""

    PY_HEAD = (HEAD + "import time\nimport logging\nfrom datetime import date\nfrom collections import defaultdict\n"
               "from fastapi import HTTPException, status\nfrom fastapi.responses import JSONResponse\n"
               "from sqlalchemy import text\nlogger = logging.getLogger()\n")

    def python(self, body):
        with TempProject(dict(WORKERS, **{API: self.PY_HEAD + body})) as root:
            return run_check(app_001, root)

    def express(self, body):
        with TempProject({"server.js": EXPRESS_HEAD + body, PM2[0]: PM2[1]}) as root:
            return run_check(app_001, root)

    def test_limits_that_must_stay_reported(self):
        route = "\n\n@app.post('/x')\ndef x(user: str, phone: str = '', email: str = '', ip: str = ''):\n"
        cases = {
            "cooldown_positive": "_last = {}" + route + "    now = time.time()\n"
                                 "    if now - _last.get(phone, 0) > 60:\n"
                                 "        _last[phone] = now\n        send_sms(phone)\n        return {'sent': True}\n"
                                 "    raise HTTPException(status_code=429, detail='slow down')\n",
            "cooldown_else": "_last = {}" + route + "    now = time.time()\n    last = _last.get(phone, 0)\n"
                             "    if now - last < 60:\n        return last\n    else:\n"
                             "        _last[phone] = now\n    return {}\n",
            "dated_quota": "_daily = {}" + route + "    if _daily.get((user, date.today()), 0) < 5:\n"
                           "        _daily[(user, date.today())] = _daily.get((user, date.today()), 0) + 1\n"
                           "        return run_model(user)\n    return {'error': 'limit'}\n",
            "status_constant": "_last = {}" + route + "    now = time.time()\n    last = _last.get(phone)\n"
                               "    if last and now - last < 60:\n"
                               "        return JSONResponse({'detail': 'Code already sent'},\n"
                               "                            status_code=status.HTTP_429_TOO_MANY_REQUESTS,\n"
                               "                            headers={'Retry-After': str(int(60 - (now - last)))})\n"
                               "    _last[phone] = now\n    return {}\n",
            "retry_answer": "_last = {}" + route + "    now = time.time()\n    last = _last.get(phone, 0)\n"
                            "    if now - last < 60:\n        return {'sent': False, 'retry_in': int(60 - (now - "
                            "last))}\n"
                            "    _last[phone] = now\n    return {'sent': True}\n",
            "lockout": "_locked_until = {}" + route + "    if _locked_until.get(email, 0) > time.time():\n"
                       "        return JSONResponse({'detail': 'Account locked', 'until': _locked_until[email]},\n"
                       "                            status_code=status.HTTP_423_LOCKED)\n"
                       "    _locked_until[email] = time.time() + 900\n    return {}\n",
            "throttle_name": "_throttle = defaultdict(int)" + route + "    if _throttle[ip] >= 5:\n"
                             "        logger.warning('blocking %s after %d', ip, _throttle[ip])\n"
                             "        return {'ok': False}\n    _throttle[ip] += 1\n    return {'ok': True}\n",
            "payouts_name": "_payouts_today = {}" + route + "    if _payouts_today.get(user, 0) < 3:\n"
                            "        _payouts_today[user] = _payouts_today.get(user, 0) + 1\n"
                            "        return transfer(user)\n    return {}\n",
            "refill_with_work": "_codes = {}" + route + "    now = time.time()\n    hit = _codes.get(phone)\n"
                                "    if not hit or now >= hit['expires']:\n"
                                "        hit = {'code': send_code(phone), 'expires': now + 60}\n"
                                "        _codes[phone] = hit\n    return hit['code']\n",
            "window_reset": "_window = {}" + route + "    now = time.time()\n    w = _window.get(ip)\n"
                            "    if not w or now - w['start'] > 60:\n        w = {'start': now, 'count': 0}\n"
                            "        _window[ip] = w\n    w['count'] += 1\n    if w['count'] > 10:\n"
                            "        return {'error': 'too many'}\n    return {'ok': True}\n",
            "count_returned":"_free = {}" + route + "    used = _free.get(user, 0)\n    if used >= 3:\n"
                              "        return used\n    _free[user] = used + 1\n    return {}\n",
        }
        for name, body in cases.items():
            with self.subTest(name):
                self.assertEqual(self.python(body)["outcome"], "failed")

    def test_once_only_work_that_must_stay_reported(self):
        head = "_done = set()\n\n\ndef _grant(uid):\n" \
               "    db.execute('INSERT INTO credits (uid) VALUES (%s)', (uid,))\n" \
               "\n\n@app.post('/hook')\ndef hook(eid: str, uid: str = ''):\n    if eid in _done:\n        return {}\n"
        upsert = "    sb.table('events').upsert({'id': eid}, on_conflict='id', ignore_duplicates=True).execute()\n"
        tail = "    _done.add(eid)\n    return {}\n"
        cases = {
            "do_update": head + "    db.execute('INSERT INTO credits (user_id, balance) VALUES (%s, 100) ON CONFLICT "
                                "(user_id) DO UPDATE SET balance = credits.balance + 100', (uid,))\n" + tail,
            "add_credits": head + upsert + "    add_credits(uid, 100)\n" + tail,
            "stripe": head + upsert + "    stripe.Customer.create_balance_transaction(uid, amount=-500, "
                                      "currency='usd')\n"
                      + tail,
            "orm": head + upsert + "    session.add(Trial(user=uid))\n    session.commit()\n" + tail,
            "text_update": head + "    db.execute(text('UPDATE users SET credits = credits + 10 WHERE id = :u'), "
                                  "{'u': uid})\n" + tail,
            "sql_variable": head + "    db.execute(GRANT_SQL, (uid,))\n" + tail,
            "helper": head + upsert + "    _grant(uid)\n" + tail,
            "upsert_merge": head + "    sb.table('wallets').upsert({'id': uid, 'balance': 100}, on_conflict='id')"
                                   ".execute()\n" + tail,
            "plain_insert": head + "    db.execute('INSERT INTO credits (uid) VALUES (%s)', (uid,))\n" + tail,
            "coupon_else": "_redeemed = set()\n\n\n@app.post('/redeem')\ndef redeem(code: str, user: str):\n"
                           "    if code not in _redeemed:\n        _redeemed.add(code)\n"
                           "        logger.info('redeemed %s', code)\n    else:\n"
                           "        raise HTTPException(409)\n    apply_discount(user, code)\n    return {}\n",
            "log_named_work": "_shipped = set()\n\n\n@app.post('/ship')\ndef ship(order_id: str):\n"
                              "    if order_id not in _shipped:\n        _shipped.add(order_id)\n"
                              "        logistics.create_shipment(order_id)\n    return {}\n",
            "catalog_work": "_given = set()\n\n\n@app.post('/free')\ndef free(user: str, sku: str):\n"
                            "    if user not in _given:\n        _given.add(user)\n"
                            "        catalog.grant_free_item(user, sku)\n    return {}\n",
            "work_in_log_args": "_given = set()\n\n\n@app.post('/bonus')\ndef bonus(user: str):\n"
                                "    if user not in _given:\n        _given.add(user)\n"
                                "        logger.info('granted %s', give_credits(user, 10))\n    return {}\n",
        }
        for name, body in cases.items():
            with self.subTest(name):
                self.assertEqual(self.python(body)["outcome"], "failed")

    def test_express_limits_that_must_stay_reported(self):
        cases = {
            "trial_window": "const used = new Map();\napp.post('/run', (req, res) => {\n  const u = req.user.id;\n"
                            "  const n = used.get(u) || 0;\n"
                            "  if (n >= 3 && Date.now() < req.user.trialEnds) return res.json({ ok: false, used: n "
                            "});\n"
                            "  used.set(u, n + 1);\n  res.json({ ok: true });\n});\n",
            "status_constant": "const lastSent = new Map();\napp.post('/otp', (req, res) => {\n"
                               "  const phone = req.body.phone;\n  const last = lastSent.get(phone);\n"
                               "  if (last && Date.now() - last < 60000) return "
                               "res.status(StatusCodes.TOO_MANY_REQUESTS)"
                               ".json({ retryAfter: 60 });\n  lastSent.set(phone, Date.now());\n  res.json({});\n});\n",
            "return_false": "const lastSent = new Map();\nfunction canSend(phone) {\n  const last = "
                            "lastSent.get(phone);\n"
                            "  if (Date.now() - last < 60000) { console.log('cooldown', phone, last); return false; }\n"
                            "  lastSent.set(phone, Date.now());\n  return true;\n}\n"
                            "app.post('/otp', (req, res) => {\n  if (!canSend(req.body.phone)) return res.json({});\n"
                            "  res.json({ sent: true });\n});\n",
            "else_branch": "const granted = new Set();\napp.post('/bonus', (req, res) => {\n  const u = "
                           "req.body.user;\n"
                           "  if (!granted.has(u)) {\n    granted.add(u);\n    console.log('first', u);\n  } else {\n"
                           "    return res.status(409).json({});\n  }\n  giveCredits(u, 10);\n  res.json({});\n});\n",
            "log_named_work": "const shipped = new Set();\napp.post('/ship', (req, res) => {\n  const id = "
                              "req.body.id;\n"
                              "  if (!shipped.has(id)) {\n    shipped.add(id);\n    logistics.createShipment(id);\n  "
                              "}\n"
                              "  res.json({});\n});\n",
            "and_chain": "const granted = new Set();\napp.post('/bonus', (req, res) => {\n  const u = req.body.user;\n"
                         "  if (!granted.has(u)) {\n    granted.add(u) && giveCredits(u, 10);\n  }\n  res.json({});\n"
                         "});\n",
            "comma_chain": "const granted = new Set();\napp.post('/bonus', (req, res) => {\n  const u = "
                           "req.body.user;\n"
                           "  if (!granted.has(u)) {\n    granted.add(u), giveCredits(u, 10);\n  }\n  res.json({});\n"
                           "});\n",
            "await_in_log": "const granted = new Set();\napp.post('/bonus', async (req, res) => {\n"
                            "  const u = req.body.user;\n  if (!granted.has(u)) {\n    granted.add(u);\n"
                            "    logger.info('granted', await giveCredits(u, 10));\n  }\n  res.json({});\n});\n",
        }
        for name, body in cases.items():
            with self.subTest(name):
                self.assertEqual(self.express(body)["outcome"], "failed")

    def test_harmless_shapes_left_alone(self):
        python = {
            "refill_alias": "_LOG = {}\n\n\n@app.get('/log')\ndef log(region: str):\n    now = time.time()\n"
                            "    hit = _LOG.get(region)\n    if not hit or now >= hit['expires']:\n"
                            "        hit = {'rows': read_rows(region), 'expires': now + 60}\n"
                            "        _LOG[region] = hit\n    return hit['rows']\n",
            "refill_update": "_STORE = {'t': 0.0, 'body': None}\nMAX_AGE = 60\n\n\n@app.get('/summary')\n"
                             "def summary():\n    t = time.monotonic()\n"
                             "    if _STORE['body'] is None or t - _STORE['t'] > MAX_AGE:\n"
                             "        _STORE.update(body=render_summary(), t=t)\n    return _STORE['body']\n",
            "flask_logger": "_W = set()\n\n\n@app.get('/a')\ndef a(k: str):\n    if k not in _W:\n        _W.add(k)\n"
                            "        app.logger.warning('missing %s', k)\n    return {}\n",
            "sentry": "_W = set()\n\n\n@app.get('/a')\ndef a(k: str):\n    if k not in _W:\n        _W.add(k)\n"
                      "        sentry_sdk.capture_message('missing ' + k)\n    return {}\n",
            "helper_in_log_args": "_W = set()\n\n\n@app.get('/a')\ndef a(k: str):\n    if k not in _W:\n"
                                  "        _W.add(k)\n        logger.warning('no row %r (normalised %r)', k, norm(k))\n"
                                  "    return {}\n",
            "sql_do_nothing": "_SEEN = set()\n\n\n@app.post('/v')\ndef v(u: str):\n    if u in _SEEN:\n        return "
                              "{}\n"
                              "    db.execute(text('INSERT INTO visits (u) VALUES (:u) ON CONFLICT DO NOTHING'), {'u': "
                              "u})\n"
                              "    _SEEN.add(u)\n    return {}\n",
            "insert_or_ignore": "_SEEN = set()\n\n\n@app.post('/v')\ndef v(u: str):\n    if u in _SEEN:\n"
                                "        return {}\n    db.execute('INSERT OR IGNORE INTO visits (u) VALUES (?)', "
                                "(u,))\n"
                                "    _SEEN.add(u)\n    return {}\n",
        }
        for name, body in python.items():
            with self.subTest(name):
                self.assertEqual(self.python(body)["outcome"], "passed")
        pino = ("const warned = new Set();\napp.get('/y', (req, res) => {\n  const k = req.query.k;\n"
                "  if (!warned.has(k)) {\n    warned.add(k);\n    req.log.warn({ k }, 'missing');\n  }\n"
                "  res.json({});\n});\n")
        self.assertEqual(self.express(pino)["outcome"], "passed")


if __name__ == "__main__":
    unittest.main()
