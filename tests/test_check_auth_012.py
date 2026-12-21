import unittest

import _path  # noqa: F401
from checks import auth_012
from fixtures import TempProject, demo_app, run_check, where


class DemoPairTest(unittest.TestCase):
    def test_vulnerable_app(self):
        self.assertEqual(where(run_check(auth_012, demo_app("vulnerable"))), [("services/billing/app/plan.py", 19)])

    def test_fixed_app(self):
        self.assertEqual(run_check(auth_012, demo_app("fixed"))["outcome"], "passed")


class RuleTest(unittest.TestCase):
    def found(self, source, path, more=None):
        with TempProject(dict({path: source}, **(more or {}))) as root:
            return run_check(auth_012, root)["findings"]

    def lines(self, source, path="lib/guard.ts", more=None):
        return [(f["files"][0]["line"], f["severity"]) for f in self.found(source, path, more)]

    PYTHON = ("from fastapi import HTTPException\n\n\ndef current_user(token):\n    try:\n        return client.auth.get_user(token).user\n"
              "%s        raise HTTPException(status_code=401)\n")

    def test_python_dependencies(self):
        for handler in ("    except Exception:\n", "    except:\n", "    except (ValueError, Exception) as exc:\n        log.warning(exc)\n"):
            with self.subTest(handler):
                self.assertEqual(self.lines(self.PYTHON % handler, "app/deps.py"), [(7, "medium")])
        counted = self.PYTHON % "    except Exception:\n        note_failed_attempt(ip)\n"
        found = self.found(counted, "app/deps.py")[0]
        self.assertIn("and counts it as a failed attempt", found["actually"])
        self.assertEqual(found["headline"], "When your sign-in service is down, everyone is treated as an attacker")
        named = self.PYTHON.replace("status_code=401", "status_code=status.HTTP_401_UNAUTHORIZED") % "    except Exception:\n"
        self.assertEqual(self.lines(named, "app/deps.py"), [(7, "medium")])

    def test_python_that_tells_them_apart(self):
        cases = {
            "one kind of error": self.PYTHON % "    except AuthApiError:\n",
            "an earlier handler for an outage": self.PYTHON % ("    except AuthRetryableError:\n        raise HTTPException(status_code=503)\n"
                                                               "    except Exception:\n"),
            "a look at the error": self.PYTHON % ("    except Exception as exc:\n        if is_outage(exc):\n"
                                                  "            raise HTTPException(status_code=503)\n"),
            "checked on the spot": self.PYTHON.replace("client.auth.get_user(token).user", "jwt.decode(token, KEY)") % "    except Exception:\n",
            "not about signing in": self.PYTHON.replace("current_user", "render").replace("client.auth.get_user(token).user",
                                                                                        "db.execute(query)") % "    except Exception:\n",
            "answers 503": self.PYTHON.replace("401", "503") % "    except Exception:\n",
            "a plain exception": self.PYTHON % "    except Exception:\n        raise RuntimeError('Unauthorized')\n    except AuthApiError:\n",
        }
        for name, source in cases.items():
            with self.subTest(name):
                self.assertEqual(self.lines(source, "app/deps.py"), [])
        passed_on = self.PYTHON % "    except HTTPException:\n        raise\n    except Exception:\n"
        self.assertEqual(self.lines(passed_on, "app/deps.py"), [(9, "medium")], "its own answers pass, an outage does not")

    JS = ("export async function requireSession(req) {\n  try {\n    const session = await prisma.session.findUnique({ where: { id } });\n"
          "    return session.user;\n  } catch%s {\n    %s\n  }\n}\n")

    def test_javascript(self):
        cases = {
            "a database": self.JS % ("", "return Response.json({ error: 'Unauthorized' }, { status: 401 });"),
            "the error only logged": self.JS % (" (error)", "console.error(error); return res.status(403).end();"),
            "a named error": self.JS % ("", "throw new UnauthorizedError('Sign in');"),
            "a plain error that carries a status": self.JS % ("", "throw Object.assign(new Error('Unauthorized'), { status: 401 });"),
            "a request": self.JS.replace("prisma.session.findUnique({ where: { id } })", "fetch(AUTH_URL)") % ("", "return new Response(null, { status: 401 });"),
        }
        for name, source in cases.items():
            with self.subTest(name):
                self.assertEqual(self.lines(source), [(5, "medium")])
        guard = ("import { validateApiToken } from './tokens';\nexport async function subscribe(req) {\n"
                 "  const found = await validateApiToken(req).catch(() => {\n    throw new AppError(AppErrorCode.UNAUTHORIZED);\n  });\n}\n")
        tokens = "export const validateApiToken = async (req) => prisma.apiToken.findFirst({ where: { hash: hash(req) } });\n"
        self.assertEqual(self.lines(guard, "lib/subscribe.ts", {"lib/tokens.ts": tokens}), [(3, "medium")])

    def test_javascript_that_tells_them_apart(self):
        refuse = "return Response.json({}, { status: 401 });"
        cases = {
            "a test of the error": self.JS % (" (error)", "if (error instanceof AuthError) " + refuse + " throw error;"),
            "its status": self.JS % (" (error)", "return Response.json({}, { status: error.status ?? 401 });"),
            "thrown again": self.JS % (" (error)", "audit(401); throw error;"),
            "a plain error": self.JS % ("", "throw new Error('Unauthorized');"),
            "answers 503": self.JS % ("", "return Response.json({ unauthorized: false }, { status: 503 });"),
            "checked on the spot": self.JS.replace("prisma.session.findUnique({ where: { id } })", "jwtVerify(token, key)") % ("", refuse),
            "not about signing in": self.JS.replace("requireSession", "render").replace("prisma.session.findUnique", "prisma.post.findUnique")
            % ("", refuse),
        }
        for name, source in cases.items():
            with self.subTest(name):
                self.assertEqual(self.lines(source, "lib/pages.ts"), [])


if __name__ == "__main__":
    unittest.main()
