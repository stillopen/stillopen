import unittest

import _path  # noqa: F401
from lib import jslex


def kinds_values(src):
    return [(t.kind, t.value) for t in jslex.tokenize(src)]


class TokenizeTest(unittest.TestCase):
    def test_comments_are_dropped(self):
        toks = kinds_values("a // constructEvent(x)\n/* flowType: 'pkce' */ b")
        self.assertEqual(toks, [("name", "a"), ("name", "b")])

    def test_strings_hold_their_text(self):
        toks = kinds_values("x = 'it''s'; y = \"two // not a comment\"")
        self.assertIn(("str", "two // not a comment"), toks)
        self.assertNotIn(("name", "not"), toks)

    def test_template_substitutions_are_code(self):
        toks = kinds_values("`a ${b + `c ${d}`} e`")
        self.assertEqual(toks, [("str", "a "), ("name", "b"), ("punct", "+"), ("str", "c "),
                                ("name", "d"), ("str", ""), ("str", " e")])

    def test_regex_versus_division(self):
        toks = kinds_values("x = a / b / c; r = /\\/\\/[/']/g.test(s)")
        self.assertEqual([v for k, v in toks if k == "punct" and v == "/"], ["/", "/"])
        self.assertIn(("regex", "\\/\\/[/']"), toks)

    def test_line_numbers(self):
        toks = jslex.tokenize("a\n/* one\ntwo */\n`x\ny`\nb")
        self.assertEqual([(t.value, t.line) for t in toks], [("a", 1), ("x\ny", 4), ("b", 6)])

    def test_an_apostrophe_in_jsx_text_opens_no_string(self):
        tokens = jslex.tokenize("const el = <p>Don't {user.email}, it's yours</p>; const s = 'ok';")
        self.assertEqual([t.value for t in tokens if t.kind == "str"], ["ok"])
        self.assertIn("email", [t.value for t in tokens if t.kind == "name"])
        for src, text in (("return'x'", "x"), ("import a from'x'", "x"), ("case'a':", "a"), ("y?'a':'b'", "a")):
            with self.subTest(src):
                self.assertIn(("str", text), kinds_values(src))

    def test_unterminated_string_stops_at_line_end(self):
        toks = kinds_values("<p>Don't panic</p>\nconst k = 1")
        self.assertIn(("name", "const"), toks)

    def test_crlf(self):
        self.assertEqual(jslex.tokenize("a\r\nb")[1].line, 2)


class HelperTest(unittest.TestCase):
    def test_matching_and_split_args(self):
        toks = jslex.tokenize("f(a, {b: [1, 2]}, (c, d))")
        args = jslex.split_args(toks, 1)
        self.assertEqual(len(args), 3)
        self.assertEqual(toks[jslex.matching(toks, 1)].value, ")")

    def test_object_entries(self):
        toks = jslex.tokenize("({ auth: { flowType: 'pkce' }, persist, 'x-y': 1, ...rest })")
        entries = jslex.object_entries(toks, 1, len(toks) - 1)
        self.assertEqual(sorted(entries), ["auth", "persist", "x-y"])
        a, b = entries["auth"]
        inner = jslex.object_entries(toks, a, b)
        start, stop = inner["flowType"]
        self.assertEqual(toks[start].value, "pkce")
        self.assertIsNone(jslex.object_entries(toks, 0, 1))

    def test_find_member_calls(self):
        toks = jslex.tokenize(
            "stripe.checkout.sessions.create({});\n"
            "client?.checkout.sessions.create({});\n"
            "createClient<Database>(url, key);\n"
            "function createClient(a) {}\n"
        )
        self.assertEqual(len(jslex.find_member_calls(toks, ("checkout", "sessions", "create"))), 2)
        calls = jslex.find_member_calls(toks, ("createClient",))
        self.assertEqual([toks[i].line for i in calls], [3])

    def test_imports_from(self):
        toks = jslex.tokenize(
            "import { createClient as make, type Session } from '@supabase/supabase-js';\n"
            "import Stripe from 'stripe';\n"
            "const { createClient } = require('@supabase/supabase-js');\n"
        )
        self.assertEqual(jslex.imports_from(toks, "@supabase/supabase-js"),
                         {"make": "createClient", "Session": "Session", "createClient": "createClient"})
        self.assertEqual(jslex.imports_from(toks, "stripe"), {"Stripe": "default"})

    def test_destructured(self):
        toks = jslex.tokenize("{ priceId, plan: chosen, ...rest }")
        self.assertEqual(jslex.destructured(toks, 0),
                         [("priceId", "priceId"), ("plan", "chosen"), ("...", "rest")])

    def test_called_names_skip_declarations(self):
        toks = jslex.tokenize("function requirePro(u) { return 1 }\nrequirePro(user);\nlib.hasAccess(x)")
        self.assertEqual(jslex.called_names(toks), [("requirePro", 2), ("hasAccess", 3)])

    def test_has_directive(self):
        self.assertTrue(jslex.has_directive(jslex.tokenize('"use strict";\n"use client";\nx'), "use client"))
        self.assertFalse(jslex.has_directive(jslex.tokenize('x = "use client"'), "use client"))


class TypeArgumentsTest(unittest.TestCase):
    """Stage 5e: for a caller that asks (types=True), a TypeScript type argument list is no argument's end; a '<' that
    may be a comparison keeps its commas, so an argument is never hidden in the one before it."""

    def firsts(self, src, types=True):
        toks = jslex.tokenize(src)
        return [toks[a].value for a, _b in jslex.split_args(toks, 1, types=types)]

    def test_type_arguments_are_part_of_one_argument(self):
        for src, firsts in (('f(model<IUser, Model<IUser>>("User", s), y)', ["model", "y"]),
                            ("f(new Map<K, Array<V>>(), y)", ["new", "y"]),
                            ("f(<T,>(x: T) => x, y)", ["<", "y"]),
                            ("f(async <T extends object, U>(x: T, u: U) => x, y)", ["async", "y"]),
                            ("f(x as Map<K, V>, y)", ["x", "y"]),
                            ("f(x satisfies Pick<A, 'a' | 'b'>, y)", ["x", "y"]),
                            ("f(make<{ a: A; b?: B }, (x: X) => Y>(), y)", ["make", "y"]),
                            ("f(make<T extends string ? A : B, C>(), y)", ["make", "y"])):
            with self.subTest(src):
                self.assertEqual(self.firsts(src), firsts)

    def test_without_types_the_split_is_unchanged(self):
        self.assertEqual(self.firsts('f(model<IUser, Model<IUser>>("User", s), y)', types=False),
                         ["model", "Model", "y"])

    def test_a_comparison_keeps_its_commas(self):
        for src, firsts in (("f(a < b, c > d)", ["a", "c"]),
                            ("f(a < b, c >= (d))", ["a", "c"]),
                            ("f(a < b, c > -d)", ["a", "c"]),
                            ("f(a < b, c > [d])", ["a", "c"]),
                            ("f(a < b, c > { d })", ["a", "c"]),
                            ("f(a < b ? c : d, e > (g))", ["a", "e"]),
                            ("f(a < b, c = d > (e))", ["a", "c"]),
                            ("f(a < b, c > d > (e))", ["a", "c"]),
                            ("f(a < b, () => { return c > (d) })", ["a", "("]),
                            ("f(a < b, await c > (d))", ["a", "await"]),
                            ("f(1 < b, c > (d))", ["1", "c"]),
                            ("f(g(a < b), c > (d))", ["g", "c"]),
                            ("f(a < (b, c > (d)), e)", ["a", "e"]),
                            ("f(x => { if (a < b) { g(c, d > (e)) } }, y)", ["x", "y"])):
            with self.subTest(src):
                self.assertEqual(self.firsts(src), firsts)

    def test_an_annotation_may_go_on_after_its_type_arguments(self):
        toks = jslex.tokenize("const m: Map<K, V>[] = x")
        self.assertEqual(jslex.type_arguments_end(toks, 4, annotation=True), 9)
        self.assertIsNone(jslex.type_arguments_end(toks, 4))

    def test_a_type_parameter_default_only_where_parameters_are_declared(self):
        toks = jslex.tokenize("function make<TItem, TMeta = unknown>(scope: S) {}")
        self.assertEqual(jslex.type_arguments_end(toks, 2, parameters=True), 9)
        self.assertIsNone(jslex.type_arguments_end(toks, 2))
        toks = jslex.tokenize("f(a < b, c = d > (e))")
        self.assertIsNone(jslex.type_arguments_end(toks, 3))


class BracketTest(unittest.TestCase):
    def test_long_lists_are_split_as_short_ones(self):
        """Past a few hundred tokens the file's bracket map is used: the answer is the same."""
        inner = "[" + ", ".join("f(%d, {a: %d})" % (n, n) for n in range(200)) + "]"
        tokens = jslex.tokenize("call(%s, b, (c, d))" % inner)
        spans = jslex.split_args(tokens, 1)
        self.assertEqual(len(spans), 3)
        self.assertEqual([t.value for t in tokens[slice(*spans[1])]], ["b"])
        self.assertEqual(jslex.matching(tokens, 1), len(tokens) - 1)
        self.assertEqual(jslex.matching(jslex.tokenize("(" * 500), 0), 499, "never closed: the last token")


if __name__ == "__main__":
    unittest.main()
