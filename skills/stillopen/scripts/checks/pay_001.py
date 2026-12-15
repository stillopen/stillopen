"""PAY-001: a price, amount or line items taken from the request at Stripe Checkout.

A value read from the request is tainted, and so is a name declared from one. A guarded value is not:
- membership in a constant list or set, with a branch in the same handler that a value not allowed
  takes and that returns or throws on every path through it, on every path to the checkout
  (`if (!ALLOWED.includes(priceId)) return ...`, `if price_id not in ALLOWED: raise ...`), or a
  test that holds the checkout call where only an allowed value reaches it
  (`if (ALLOWED.includes(priceId)) { ... }`); `indexOf` only compared with -1; the condition is
  read through !, && and || (lib.routedata._js_value), so a return under a further condition is none;
- equality against constant strings, the same two ways (`if (priceId !== "price_a") return ...`);
- in each case, only when nothing assigns the value, or what holds it, between the test and the
  checkout (`priceId = body.otherPrice` after the test undoes it);
- a field a zod schema of the module allows only listed values for, read from its parse
  (`const { plan } = schema.parse(await req.json())` with `plan: z.enum(["pro", "business"])`, or z.literal, or a
  z.number() with both a lower and an upper bound): a schema imported from elsewhere, or a z.string(), is none;
- a name declared from guarded names only, the guard (one of the two above) standing at its declaration
  (`if (!PLANS.includes(plan)) return ...; const priceId = plan;`), so a Stripe read keyed by it
  (`stripe.prices.list({ lookup_keys: [plan] })`) is the server's choice;
- a lookup in a server-held map (`PRICES[plan]`, `PRICES.get(plan)`), a search of a literal list of the module
  (`PLANS.find(...)`, `next(p for p in PLANS if ...)`) or a database read keyed by the request
  (`prisma.product.findUnique(...)`, `supabase.from("t").select(...).eq(...)`, `await db.get(Course, id)`): the
  server's own row (_js_server_read, _py_server_read). Each only as the whole value (not `PRICES[plan] ?? priceId`);
  a Stripe call (`stripe.prices.retrieve(body.priceId)`) and a conversion (`Number(body.amount)`) are none.
A constant list is a literal list or set of strings, or a name declared as one at the module's top
level, whatever its case: a list built in the handler, from the request or not, is none.

What the finding claims follows what the code shows. An amount the client controls (unit_amount,
amount) or line items it sends whole keep the check's high confidence. A price id alone is a
candidate, of medium confidence: the buyer picks one of the account's prices. The exploit text claims
a plan the buyer did not pay for only when the code links the purchase to the plan: the checkout's
metadata carries a request value, or code that handles checkout.session.completed grants a plan
without reading what was paid (line_items, amount_total, a price).
"""
import ast
import re

from lib import events, finding, jslex, routedata, routes, trace

CHECK_ID = "PAY-001"
_DECL = ("const", "let", "var")
_KEYS = ("price", "unit_amount", "unit_amount_decimal", "amount", "line_items")
_AMOUNTS = ("unit_amount", "unit_amount_decimal", "amount", "line_items")
_JS_SOURCES = ("json", "body", "formData", "text", "query")
_PY_SOURCES = ("json", "form", "get_json", "body", "query_params", "args", "data")
_PY_SAFE_PARAMS = ("request", "req", "self", "background_tasks")
_PY_SAFE_TYPES = ("Request", "Response", "BackgroundTasks", "WebSocket")
_PY_ROUTE_VERBS = ("get", "post", "put", "patch", "delete", "route", "api_route")
_MEMBERSHIP = ("includes", "has", "indexOf")
# Reads of the server's own data: what they return is the server's row, whatever key the request gives them.
_JS_DB_READS = frozenset(("findUnique", "findUniqueOrThrow", "findFirst", "findFirstOrThrow", "findMany", "findById",
                          "findOne", "findByPk", "findOneBy", "findOneOrFail", "findOneByOrFail", "findAll", "select",
                          "selectFrom", "doc"))
_JS_SQL_READS = frozenset(("query", "execute", "get", "all", "one", "oneOrNone", "many", "any", "maybeOne"))
_JS_LIST_READS = frozenset(("find", "findLast", "get", "at"))
_JS_NOT_ROOTS = frozenset(("stripe", "searchParams", "await", "new", "typeof"))
_PY_DB_READS = frozenset(("get", "aget", "get_or_none", "get_or_404", "first_or_404", "one_or_404", "query", "execute",
                          "scalar", "scalars", "scalar_one", "scalar_one_or_none", "fetchrow", "fetchval", "fetch_one",
                          "fetch_val", "fetchone", "filter", "filter_by", "select", "find_one"))
# A handler of checkout.session.completed that grants a plan, and the words that show it reads what was paid.
_COMPLETED = re.compile(r"checkout\.session\.completed")
_PLAN = re.compile(r"\bplan\b|\bset_?plan\b|\bentitlements?\b", re.I)
_PAID = re.compile(r"line_?items|listLineItems|amount_?total|amount_?subtotal|\bprice", re.I)


def run(ctx, spec):
    findings = []
    linked = _grants_without_price(ctx)
    for rel in events.js_files(ctx):
        for token, source_line, metadata in _js_hits(ctx, rel):
            findings.append(_finding(ctx, spec, rel, token.line, token.value, source_line, linked or metadata))
    for rel in events.py_files(ctx):
        tree = ctx.py_ast(rel)
        for line, key, source_line, metadata in (_py_hits(tree) if tree is not None else []):
            findings.append(_finding(ctx, spec, rel, line, key, source_line, linked or metadata))
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])


def _grants_without_price(ctx):
    """(file, line) of code that handles checkout.session.completed (the event type as a string in the code, not in a
    comment) and grants a plan without reading what was paid, or None."""
    for rel in events.js_files(ctx) + events.py_files(ctx):
        line = _completed_line(ctx, rel)
        if line is None:
            continue
        text = (trace.python_code_text if rel.endswith(".py") else trace.js_code_text)(ctx.read(rel))
        if _PLAN.search(text) and not _PAID.search(text):
            return rel, line
    return None


def _completed_line(ctx, rel):
    """The line of the first string in the file's code that names checkout.session.completed, or None."""
    if rel.endswith(".py"):
        tree = ctx.py_ast(rel)
        if tree is None:
            return None
        docs = events.docstring_ids(tree)
        lines = [node.lineno for node in ast.walk(tree) if isinstance(node, ast.Constant)
                 and isinstance(node.value, str) and id(node) not in docs and _COMPLETED.search(node.value)]
        return min(lines) if lines else None
    return next((token.line for token in ctx.tokens(rel) if token.kind == "str" and _COMPLETED.search(token.value)),
                None)


def _finding(ctx, spec, rel, line, key, source_line, linked):
    loc = ctx.location(rel, line)
    amount = key in _AMOUNTS
    what = "price id" if key == "price" else key.replace("_", " ") if key == "line_items" else key
    if amount:
        actually = "The checkout session's %s comes from the request in %s, so the buyer sets what they pay." % (
            what, rel)
    else:
        actually = "In %s the price id comes from the request, so the buyer picks which of the Stripe account's " \
                   "prices the checkout session charges." % rel
    overrides = {}
    if linked:
        if isinstance(linked, tuple):
            actually += " %s line %d grants the plan after checkout without reading what was paid." % linked
        else:
            actually += " The checkout's metadata carries a value from the request too, so the plan granted can " \
                        "follow what was asked for, not what was paid."
    else:
        steps = list(spec["exploit_path"])
        steps[-1] = ("Stripe charges the price they chose. Whether the app also grants a plan they did not pay for "
                     "depends on how it grants plans after payment, which the code does not show.")
        overrides = dict(
            exploit_path=steps,
            impact="A user can pay the cheapest price in the Stripe account, including archived or trial prices, or "
                   "set their own amount. If the app grants plans by what was asked for rather than what was paid, "
                   "they also get a plan they did not pay for.",
            risk="The price comes from the buyer's browser, so they can swap in a cheaper one.")
        actually += " Whether that also gets them a plan they did not pay for depends on how the app grants plans " \
                    "after payment, which the code does not show."
    return finding.make_finding(
        spec, [loc], "code", key=key, actually=actually,
        confidence=spec["confidence"] if amount else "medium",
        trace_steps=[
            trace.step("entry", "The buyer's browser sends values in the request", ctx.location(rel, source_line)),
            trace.step("flaw", "The %s from the request goes straight to Stripe" % what, loc),
            trace.step("impact", "Stripe charges whatever %s the buyer chose" % ("amount" if amount else "price")),
        ],
        **overrides)


# JavaScript and TypeScript -------------------------------------------------

def _request_source(tokens, k, receivers):
    token = tokens[k]
    if token.kind != "name" or k + 2 >= len(tokens) or not jslex.is_punct(tokens[k + 1], ".", "?."):
        return False
    member = tokens[k + 2].value
    if token.value in receivers and member in _JS_SOURCES:
        return True
    return token.value == "searchParams" and member == "get"


def _tainted(tokens, a, b, tainted, receivers, data=frozenset()):
    """The line where the value in tokens[a:b] was read from the request, or None. A lookup in a map the server holds
    (PRICES[plan]) or a read of the server's own data (_js_server_read) is safe only as the whole value: what comes
    after it (PRICES[plan] ?? priceId) is read too."""
    if a >= b:
        return None
    first = tokens[a]
    if first.kind == "name" and first.value not in tainted and a + 1 < b \
            and jslex.is_punct(tokens[a + 1], "["):
        a = jslex.matching(tokens, a + 1) + 1
    else:
        a = _js_server_read(tokens, a, b, tainted, receivers, data) or a
    for k in range(a, b):
        token = tokens[k]
        if token.kind != "name":
            continue
        after_dot = k > 0 and jslex.is_punct(tokens[k - 1], ".", "?.")
        if after_dot and token.value != "searchParams":
            continue
        if not after_dot and token.value in tainted:
            allowed = getattr(tainted, "fields", {}).get(token.value, ())
            if k + 2 < b and jslex.is_punct(tokens[k + 1], ".", "?.") and tokens[k + 2].value in allowed \
                    and not (k + 3 < b and jslex.is_punct(tokens[k + 3], "[", "(")):
                continue
            return tainted[token.value]
        if _request_source(tokens, k, receivers):
            return token.line
    return None


def _js_server_read(tokens, a, b, tainted, receivers, data):
    """The index just past a read of the server's own data that starts tokens[a:b] (after an optional await), or
    None. Such a read returns the server's row or entry, whatever key the request gives it, as PRICES[plan] does:
    - a database read: prisma.product.findUnique(...), Model.findById(...), supabase.from("t").select(...).eq(...),
      db.select().from(t).where(...), db.collection("c").doc(id).get(), and a SQL call whose first argument is a
      SELECT (pool.query("SELECT ...", [id]));
    - find, get or at on a list or map the module declares as a literal (PLANS.find((p) => p.id === plan)).
    The chain must start at a name that holds no request value (not the request, not stripe: a price retrieved by the
    buyer's id is the buyer's choice), and a call before the read must not take a request value either (it picks what
    is read: supabase.from(body.table)). A conversion (Number(body.amount), Math.round(...)) is no read."""
    k = a + 1 if a < b and tokens[a].value == "await" and tokens[a].kind == "name" else a
    if k < b and jslex.is_punct(tokens[k], "("):    # (await prisma.product.findUnique(...))!.priceCents
        close = jslex.matching(tokens, k)
        if close >= b or _js_server_read(tokens, k + 1, close, tainted, receivers, data) != close:
            return None
        root, read, k = None, True, close + 1
    elif k >= b or tokens[k].kind != "name" or tokens[k].value in tainted or tokens[k].value in receivers \
            or tokens[k].value in _JS_NOT_ROOTS:
        return None
    else:
        root, read, k = tokens[k].value, False, k + 1
    while k < b:
        token = tokens[k]
        if jslex.is_punct(token, "!"):
            k += 1
            continue
        if jslex.is_punct(token, "[") and read:
            k = jslex.matching(tokens, k) + 1
            continue
        if not (jslex.is_punct(token, ".", "?.") and k + 1 < b and tokens[k + 1].kind == "name"):
            break
        name, k = tokens[k + 1].value, k + 2
        if name == "searchParams":
            return None
        if k < b and jslex.is_punct(tokens[k], "<"):
            k = jslex.type_arguments_end(tokens, k, b) or k
        if not (k < b and jslex.is_punct(tokens[k], "(")):
            continue
        close = jslex.matching(tokens, k)
        first = tokens[k + 1] if k + 1 < close else None
        if name in _JS_DB_READS or name in _JS_SQL_READS and first is not None and first.kind == "str" \
                and first.value.strip().lower().startswith("select") or name in _JS_LIST_READS and root in data:
            read = True
        elif not read and _tainted(tokens, k + 1, close, tainted, receivers, data) is not None:
            return None
        k = close + 1
    return k if read else None


def _js_module_data(tokens):
    """Names the module declares at its top level as a literal list, object, Map or Set (const PLANS = [...]), or
    imports from a module of the project (import { PLANS } from "@/lib/plans"): data the server holds."""
    found, depth = set(), 0
    for k in range(len(tokens) - 1):
        if tokens[k].value == "from" and tokens[k].kind == "name" and tokens[k + 1].kind == "str" \
                and tokens[k + 1].value.startswith((".", "@/", "~/")):
            found.update(jslex.imports_from(tokens, tokens[k + 1].value))
    for i in range(len(tokens) - 3):
        token = tokens[i]
        if token.kind == "punct" and token.value in jslex.OPEN:
            depth += 1
        elif token.kind == "punct" and token.value in jslex.CLOSE:
            depth -= 1
        if depth or token.value != "const" or tokens[i + 1].kind != "name" or not jslex.is_punct(tokens[i + 2], "="):
            continue
        value = tokens[i + 3]
        if jslex.is_punct(value, "[", "{") or value.value == "new" and i + 4 < len(tokens) \
                and tokens[i + 4].value in ("Map", "Set"):
            found.add(tokens[i + 1].value)
    return found


def _statement_end(tokens, start):
    level = 0
    for k in range(start, len(tokens)):
        token = tokens[k]
        if token.kind == "punct":
            if token.value in jslex.OPEN:
                level += 1
            elif token.value in jslex.CLOSE:
                if level == 0:
                    return k
                level -= 1
            elif token.value == ";" and level == 0:
                return k
        elif level == 0 and k > start and token.kind == "name" and tokens[k - 1].line < token.line \
                and token.value in _DECL + ("return", "if", "export"):
            return k
    return len(tokens)


class _Names(dict):
    """Names declared from request data, each with the line where the request was read; fields holds, for a name
    declared whole from a zod schema's parse, the fields its schema allows only listed values for."""

    def __init__(self):
        dict.__init__(self)
        self.fields = {}


def _taint(tokens, receivers, data=frozenset(), schemas=None, guarded=None):
    """Names declared from request data, each with the line where the request was read. A name declared from a read
    of the server's own data (_js_server_read) is not, whatever key the request gave the read. Nor is a field a zod
    schema of the module allows only listed values for (schemas: _zod_schemas), or a name declared from names only
    that guarded(names, index) finds tested against an allow-list at its declaration."""
    tainted = _Names()
    schemas = schemas or {}
    for i, token in enumerate(tokens):
        if token.kind != "name" or token.value not in _DECL or i + 1 >= len(tokens):
            continue
        target = tokens[i + 1]
        if target.kind == "name":
            names, eq = [target.value], i + 2
            keys = {target.value: None}
        elif jslex.is_punct(target, "{"):
            pairs = jslex.destructured(tokens, i + 1)
            names = [local for _, local in pairs]
            keys = {local: key for key, local in pairs}
            eq = jslex.matching(tokens, i + 1) + 1
        else:
            continue
        limit = min(len(tokens), eq + 40)
        while eq < limit and not jslex.is_punct(tokens[eq], "=", ";"):
            eq += 1
        if eq >= limit or not jslex.is_punct(tokens[eq], "="):
            continue
        end = _statement_end(tokens, eq + 1)
        source = _tainted(tokens, eq + 1, end, tainted, receivers, data)
        if source is None:
            continue
        allowed = _parsed_fields(tokens, eq + 1, end, schemas)
        if allowed is None and guarded is not None and _only_guarded(tokens, eq + 1, end, tainted, receivers, data,
                                                                     guarded, i):
            continue
        for name in names:
            if allowed is not None and target.kind == "name":
                tainted.fields.setdefault(name, allowed)
            elif allowed is not None and keys.get(name) in allowed:
                continue
            tainted.setdefault(name, source)
    return tainted


def _only_guarded(tokens, a, b, tainted, receivers, data, guarded, at):
    """True when the value in tokens[a:b] is tainted only through names (no request read of its own) and every one of
    them is tested against an allow-list at index at."""
    names = {token.value for k, token in enumerate(tokens[a:b], a) if token.kind == "name" and token.value in tainted
             and not (k > 0 and jslex.is_punct(tokens[k - 1], ".", "?."))}
    if not names:
        return False
    rest = _Names()
    rest.update((name, line) for name, line in tainted.items() if name not in names)
    if _tainted(tokens, a, b, rest, receivers, data) is not None:
        return False
    return all(guarded({name}, at) for name in names)


def _zod_schemas(tokens):
    """{name: fields} for the module's top-level `const NAME = z.object({...})`, z imported from zod: the fields whose
    schema allows only listed values, z.enum([...]) and z.literal(...) of strings or numbers, or z.number() with a
    lower and an upper bound (each may end in .optional(), .default(...), .nullable(), .nullish() or .describe(...))."""
    zod = set()
    for k in range(len(tokens) - 1):
        if tokens[k].value == "from" and tokens[k].kind == "name" and tokens[k + 1].kind == "str" \
                and (tokens[k + 1].value == "zod" or tokens[k + 1].value.startswith("zod/")):
            zod.update(local for local, imported in jslex.imports_from(tokens, tokens[k + 1].value).items()
                       if imported in ("z", "*", "default"))
    if not zod:
        return {}
    found, depth = {}, 0
    for i in range(len(tokens) - 6):
        token = tokens[i]
        if token.kind == "punct" and token.value in jslex.OPEN:
            depth += 1
        elif token.kind == "punct" and token.value in jslex.CLOSE:
            depth -= 1
        if depth or token.value not in _DECL or tokens[i + 1].kind != "name" or not jslex.is_punct(tokens[i + 2], "="):
            continue
        k = i + 3
        if not (tokens[k].value in zod and jslex.is_punct(tokens[k + 1], ".")
                and tokens[k + 2].value in ("object", "strictObject")
                and jslex.is_punct(tokens[k + 3], "(") and jslex.is_punct(tokens[k + 4], "{")):
            continue
        close = jslex.matching(tokens, k + 4)
        entries = jslex.object_entries(tokens, k + 4, close + 1) or {}
        found[tokens[i + 1].value] = frozenset(key for key, (start, stop) in entries.items()
                                               if _zod_listed(tokens, start, stop, zod))
    return found


_ZOD_TAIL = ("optional", "default", "nullable", "nullish", "describe", "int", "readonly")


def _zod_listed(tokens, start, stop, zod):
    """True when the zod schema in tokens[start:stop] allows only listed values."""
    if stop - start < 4 or tokens[start].value not in zod or not jslex.is_punct(tokens[start + 1], ".") \
            or not jslex.is_punct(tokens[start + 3], "("):
        return False
    kind, close = tokens[start + 2].value, jslex.matching(tokens, start + 3)
    inner = tokens[start + 4:close]
    if kind == "enum":
        listed = len(inner) > 2 and jslex.is_punct(inner[0], "[") and jslex.is_punct(inner[-1], "]") and all(
            t.kind == "str" or jslex.is_punct(t, ",") for t in inner[1:-1])
    elif kind == "literal":
        listed = len(inner) == 1 and inner[0].kind in ("str", "num")
    elif kind == "number":
        listed = not inner
    else:
        return False
    if not listed:
        return False
    k, methods = close + 1, set()
    while k < stop:
        if not (jslex.is_punct(tokens[k], ".") and k + 2 < stop and jslex.is_punct(tokens[k + 2], "(")):
            return False
        name, end = tokens[k + 1].value, jslex.matching(tokens, k + 2)
        args = tokens[k + 3:end]
        if name in ("min", "gte", "gt", "max", "lte", "lt"):
            if not (len(args) == 1 and args[0].kind == "num" or len(args) == 2 and args[0].value == "-"):
                return False
        elif name not in _ZOD_TAIL or not all(t.kind in ("str", "num") or jslex.is_punct(t, ",", "-") for t in args):
            return False
        methods.add(name)
        k = end + 1
    if kind == "number":
        return bool(methods & {"min", "gte", "gt"}) and bool(methods & {"max", "lte", "lt"})
    return True


def _parsed_fields(tokens, a, b, schemas):
    """The fields that allow only listed values when tokens[a:b] is `SCHEMA.parse(...)` or `await
    SCHEMA.parseAsync(...)` of a zod schema of the module, read whole; else None."""
    k = a + 1 if a < b and tokens[a].value == "await" else a
    if k + 3 < b and tokens[k].value in schemas and jslex.is_punct(tokens[k + 1], ".") \
            and tokens[k + 2].value in ("parse", "parseAsync") and jslex.is_punct(tokens[k + 3], "("):
        close = jslex.matching(tokens, k + 3)
        if close + 1 == b or close + 1 < len(tokens) and jslex.is_punct(tokens[close + 1], ";"):
            return schemas[tokens[k].value]
    return None


def _js_constants(tokens, match):
    """Names declared at the module's top level as a literal list or set of strings: const ALLOWED = ["a", "b"] or
    new Set([...]). A name declared inside a function, or from anything else, is no constant, whatever its case."""
    found, depth = set(), 0
    for i in range(len(tokens) - 3):
        token = tokens[i]
        if token.kind == "punct" and token.value in jslex.OPEN:
            depth += 1
        elif token.kind == "punct" and token.value in jslex.CLOSE:
            depth -= 1
        if depth or token.value not in _DECL or tokens[i + 1].kind != "name" or not jslex.is_punct(tokens[i + 2], "="):
            continue
        k = i + 3
        if tokens[k].value == "new" and k + 2 < len(tokens) and tokens[k + 1].value == "Set" \
                and jslex.is_punct(tokens[k + 2], "("):
            k += 3
        if k < len(tokens) and jslex.is_punct(tokens[k], "["):
            close = match.get(k, k)
            if close > k + 1 and all(t.kind == "str" or jslex.is_punct(t, ",") for t in tokens[k + 1:close]):
                found.add(tokens[i + 1].value)
    return found


def _js_shadowed(tokens, match, span):
    """The names the function in tokens[span] declares, assigns or takes as parameters: there a name is not the
    module's list of that name."""
    start, end = span
    names = set()
    for k in range(start, min(end, len(tokens))):
        if jslex.is_punct(tokens[k], "="):
            names.update(local for _key, local in routedata._assign_target(tokens, match, k))
    params = routedata._js_params(tokens, match, span)
    if params:
        names.update(token.value for token in tokens[params[0]:params[1]] if token.kind == "name")
    return names


def _constant_list(tokens, close, constants):
    """The index where the receiver ending at tokens[close] (before `.includes(`) starts, when it is a literal list
    of strings or a constant of the module; else None."""
    token = tokens[close]
    if jslex.is_punct(token, "]"):
        j = close - 1
        while j >= 0 and (tokens[j].kind == "str" or jslex.is_punct(tokens[j], ",")):
            j -= 1
        return j if j >= 0 and jslex.is_punct(tokens[j], "[") and j < close - 1 else None
    if token.kind == "name" and token.value in constants and not (close and jslex.is_punct(tokens[close - 1], ".",
                                                                                            "?.")):
        return close
    return None


def _js_tests(tokens, start, end, operands, constants):
    """{(start, end): truth when the value is not allowed} of each test, in the condition tokens[start:end], of one of
    `operands` (the value's text) against constants, for routedata._js_value (which reads the `!`, && and || around
    them): LIST.includes(x) and SET.has(x) (false then); LIST.indexOf(x) only compared with -1 (=== -1 and < 0 true
    then; !== -1, > -1 and >= 0 false); x === "literal", either side (false then; !== and != true)."""
    atoms = {}
    for k in range(start, end):
        token = tokens[k]
        if token.kind == "name" and token.value in _MEMBERSHIP and k >= 2 and jslex.is_punct(tokens[k - 1], ".") \
                and k + 1 < end and jslex.is_punct(tokens[k + 1], "("):
            close = jslex.matching(tokens, k + 1)
            receiver = _constant_list(tokens, k - 2, constants)
            if "".join(t.value for t in tokens[k + 2:close]) not in operands or receiver is None:
                continue
            if token.value != "indexOf":
                atoms[(receiver, close + 1)] = False
                continue
            after = [t.value for t in tokens[close + 1:close + 4]]
            if after[:3] in (["===", "-", "1"], ["==", "-", "1"]):
                atoms[(receiver, close + 4)] = True
            elif after[:2] == ["<", "0"]:
                atoms[(receiver, close + 3)] = True
            elif after[:3] in (["!==", "-", "1"], ["!=", "-", "1"], [">", "-", "1"]):
                atoms[(receiver, close + 4)] = False
            elif after[:2] == [">=", "0"]:
                atoms[(receiver, close + 3)] = False
            continue
        if jslex.is_punct(token, "===", "!==", "==", "!="):
            left = _operand_before(tokens, start, k)
            right = _operand_after(tokens, k, end)
            for this, other in ((left, right), (right, left)):
                if this is not None and other is not None and "".join(t.value for t in this) in operands \
                        and len(other) == 1 and other[0].kind == "str":
                    atoms[(k - len(left), k + 1 + len(right))] = token.value in ("!==", "!=")
                    break
    return atoms


def _operand_before(tokens, start, k):
    """The tokens of the operand left of tokens[k]: a string, or a name with its dotted path (body.priceId)."""
    j = k - 1
    if j > start and tokens[j].kind == "str":
        return [tokens[j]]
    while j > start and (tokens[j].kind == "name" or jslex.is_punct(tokens[j], ".", "?.")):
        j -= 1
    return tokens[j + 1:k] or None


def _operand_after(tokens, k, end):
    """The tokens of the operand right of tokens[k], read as _operand_before reads the left."""
    j = k + 1
    if j < end and tokens[j].kind == "str":
        return [tokens[j]]
    while j < end and (tokens[j].kind == "name" or jslex.is_punct(tokens[j], ".", "?.")):
        j += 1
    return tokens[k + 1:j] or None


def _js_guarded(tokens, match, span, operands, call, constants):
    """True when an if in the function holding the checkout call (its body, span), before the call, tests the value
    against constants (_js_tests) so that a value not allowed takes a branch that leaves the function on every path
    (routedata._js_exit: not a return under a further condition), the if running on every path to the call, or so
    that the call sits in the branch only an allowed value takes; and nothing assigns the value between the test and
    the call."""
    for k in range(span[0], min(call, len(tokens) - 1)):
        if tokens[k].value != "if" or not jslex.is_punct(tokens[k + 1], "(") or (k + 1) not in match:
            continue
        start, end = k + 1, match[k + 1]
        atoms = _js_tests(tokens, start, end, operands, constants)
        value = routedata._js_value(tokens, match, start + 1, end, atoms) if atoms else None
        if value is None:
            continue
        then_end = routedata._js_statement_end(tokens, match, end + 1, span[1])
        other = other_end = None
        if then_end < span[1] and tokens[then_end].value == "else":
            other, other_end = then_end + 1, routedata._js_statement_end(tokens, match, then_end + 1, span[1])
        skip = None
        if end < call < then_end:
            guarded = value is False
        elif other is not None and other <= call < other_end:
            guarded = value is True
        else:
            taken = (end + 1, then_end) if value else (other, other_end)
            guarded = taken[0] is not None and (other_end or then_end) <= call \
                and routedata._js_dominates(tokens, match, k, span, call) \
                and routedata._js_exit(tokens, match, taken[0], span) is not None
            skip = taken
        if guarded and not _js_reassigned(tokens, match, end + 1, call, operands, skip):
            return True
    return False


_JS_ASSIGN = ("=", "+=", "-=", "*=", "/=", "%=", "**=", "<<=", ">>=", ">>>=", "&=", "|=", "^=", "&&=", "||=", "??=")


def _js_in_pattern(tokens, match, k):
    """True when tokens[k] sits in a destructuring pattern assigned to: ({ priceId } = body), [a, b] = pair."""
    opener = events.enclosing(tokens, match, k)
    while opener is not None and jslex.is_punct(tokens[opener], "{", "["):
        close = match.get(opener)
        if close is not None and close + 1 < len(tokens) and jslex.is_punct(tokens[close + 1], "="):
            return True
        opener = events.enclosing(tokens, match, opener)
    return False


def _js_reassigned(tokens, match, lo, hi, operands, skip=None):
    """True when code in tokens[lo:hi], outside skip (the (start, end) of the branch a value not allowed takes, which
    leaves), assigns the tested value or what holds it: priceId = ..., priceId += ..., body.priceId = ..., body =
    ..., ({ priceId } = body). The test then speaks of a value the checkout no longer uses."""
    held = {text.replace("?.", ".") for text in operands}
    for k in range(lo, min(hi, len(tokens))):
        if skip and skip[0] is not None and skip[0] <= k < skip[1]:
            continue
        token = tokens[k]
        if token.kind != "name" or (k and jslex.is_punct(tokens[k - 1], ".", "?.")):
            continue
        chain, j = token.value, k + 1
        while j + 1 < len(tokens) and jslex.is_punct(tokens[j], ".", "?.") and tokens[j + 1].kind == "name":
            chain += "." + tokens[j + 1].value
            j += 2
        assigned = j < len(tokens) and jslex.is_punct(tokens[j], *_JS_ASSIGN)
        if not assigned and j == k + 1 and not (j < len(tokens) and jslex.is_punct(tokens[j], ":")):
            assigned = _js_in_pattern(tokens, match, k)
        if assigned and any(text == chain or text.startswith(chain + ".") for text in held):
            return True
    return False


def _js_metadata(tokens, paren, close, tainted, receivers):
    """True when the checkout call's metadata (or subscription_data's) carries a value from the request."""
    for k in range(paren + 1, close):
        if tokens[k].kind == "name" and tokens[k].value == "metadata" and jslex.is_punct(tokens[k + 1], ":") \
                and jslex.is_punct(tokens[k + 2], "{"):
            end = jslex.matching(tokens, k + 2)
            if _tainted(tokens, k + 3, end, tainted, receivers) is not None:
                return True
    return False


def _js_hits(ctx, rel):
    """(key token, request line, metadata) for each checkout call that takes a price or amount from the request
    unguarded; metadata is True when its metadata carries a request value too."""
    tokens = ctx.tokens(rel)
    calls = jslex.find_member_calls(tokens, ("checkout", "sessions", "create"))
    if not calls:
        return []
    receivers = {"req", "request"} | set(routes.handler_params(tokens))
    data = _js_module_data(tokens)
    match = events.pairs(tokens)
    constants = _js_constants(tokens, match)

    def guarded(operands, at):
        _name, span = routedata._js_innermost(ctx, rel, at)
        span = span or (0, len(tokens))
        return _js_guarded(tokens, match, span, operands, at, constants - _js_shadowed(tokens, match, span))
    tainted = _taint(tokens, receivers, data, _zod_schemas(tokens), guarded)
    hits = []
    for paren in calls:
        close = jslex.matching(tokens, paren)
        _name, span = routedata._js_innermost(ctx, rel, paren)
        span = span or (0, len(tokens))
        for k in range(paren + 1, close):
            token = tokens[k]
            if token.kind != "name" or token.value not in _KEYS:
                continue
            if not jslex.is_punct(tokens[k - 1], "{", ","):
                continue
            after = tokens[k + 1]
            if jslex.is_punct(after, ":"):
                if jslex.is_punct(tokens[k + 2], "[", "{"):
                    continue  # a literal list or object: its own keys are tested
                stop = jslex.scan_to_comma(tokens, k + 2, close)
                source = _tainted(tokens, k + 2, stop, tainted, receivers, data)
                value = tokens[k + 2:stop]
            elif jslex.is_punct(after, ",", "}") and token.value in tainted:
                source, value = tainted[token.value], [token]
            else:
                continue
            if source is None:
                continue
            operands = {"".join(t.value for t in value)} | {t.value for t in value if t.value in tainted}
            if _js_guarded(tokens, match, span, operands, paren, constants - _js_shadowed(tokens, match, span)):
                continue
            hits.append((token, source, _js_metadata(tokens, paren, close, tainted, receivers)))
            break
    return hits


# Python --------------------------------------------------------------------

def _dotted(node):
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


def _is_route(func):
    for dec in func.decorator_list:
        target = dec.func if isinstance(dec, ast.Call) else dec
        if isinstance(target, ast.Attribute) and target.attr in _PY_ROUTE_VERBS:
            return True
    return False


def _route_params(func):
    if not _is_route(func):
        return {}
    args = func.args
    positional = list(args.posonlyargs) + list(args.args)
    defaults = [None] * (len(positional) - len(args.defaults)) + list(args.defaults)
    pairs = list(zip(positional, defaults)) + list(zip(args.kwonlyargs, args.kw_defaults))
    names = {}
    for arg, default in pairs:
        annotation = arg.annotation
        type_name = _dotted(annotation).rsplit(".", 1)[-1] if annotation is not None else ""
        if arg.arg in _PY_SAFE_PARAMS or type_name in _PY_SAFE_TYPES:
            continue
        if isinstance(default, ast.Call) and _dotted(default.func).rsplit(".", 1)[-1] in ("Depends", "Security"):
            continue
        names[arg.arg] = func.lineno
    return names


def _py_tainted(node, tainted, data=frozenset()):
    """The line where this value came from the request, or None. A lookup in a map the server holds (PRICES[plan],
    PRICES.get(plan)) or a read of the server's own data (_py_server_read) is not, as the whole value."""
    if isinstance(node, ast.Await):
        node = node.value
    if isinstance(node, ast.Subscript) and isinstance(node.value, ast.Name) and node.value.id not in tainted:
        return None
    if _py_server_read(node, tainted, data):
        return None
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name) and sub.id in tainted:
            return tainted[sub.id]
        if isinstance(sub, ast.Attribute) and isinstance(sub.value, ast.Name) \
                and sub.value.id in ("request", "req") and sub.attr in _PY_SOURCES:
            return sub.lineno
    return None


def _py_server_read(node, tainted, data):
    """True when the value is a read of the server's own data, keyed by the request or not, read whole:
    - a database read: await db.get(Course, payload.course_id), db.query(Course).filter(...).first(),
      await db.execute(select(...)), Course.objects.get(id=...), supabase.table("t").select(...).eq(...).execute();
    - get on a map that holds no request value (PRICES.get(plan)), unless its default comes from the request;
    - next() over a literal list of the module (next(p for p in PLANS if p["id"] == plan)), with no request default.
    The chain must start at a name that holds no request value (not request, not stripe), and a call before the read
    must not take a request value (it picks what is read). A conversion (int(body.amount)) is no read."""
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "next" and node.args \
            and isinstance(node.args[0], ast.GeneratorExp):
        source = node.args[0].generators[0].iter
        return isinstance(source, ast.Name) and source.id in data and source.id not in tainted \
            and all(_py_tainted(arg, tainted) is None for arg in node.args[1:])
    calls = []
    while isinstance(node, (ast.Call, ast.Attribute, ast.Subscript, ast.Await)):
        if isinstance(node, ast.Call):
            calls.append(node)
            node = node.func
        else:
            node = node.value
    if not isinstance(node, ast.Name) or node.id in tainted or node.id in ("request", "req", "stripe"):
        return False
    for call in reversed(calls):    # from the root outwards
        method = call.func.attr if isinstance(call.func, ast.Attribute) else None
        if method in _PY_DB_READS:
            if method == "get" and len(call.args) == 2 and not _py_model(call.args[0]):
                return _py_tainted(call.args[1], tainted) is None    # a map's get with a default
            return True
        if any(_py_tainted(arg, tainted) is not None for arg in call.args) \
                or any(_py_tainted(keyword.value, tainted) is not None for keyword in call.keywords):
            return False
    return False


def _py_model(node):
    """True for a class named as a model (Course, models.Course): session.get(Course, key), not a map's get(key, default)."""
    name = node.attr if isinstance(node, ast.Attribute) else node.id if isinstance(node, ast.Name) else ""
    return name[:1].isupper()


def _py_module_data(tree):
    """Names the module assigns a literal at its top level (a list, tuple, set or dict of literals)."""
    found = set()
    for node in tree.body:
        if isinstance(node, ast.Assign) and isinstance(node.value, (ast.List, ast.Tuple, ast.Set, ast.Dict)):
            try:
                ast.literal_eval(node.value)
            except ValueError:
                continue
            found.update(target.id for target in node.targets if isinstance(target, ast.Name))
    return found


def _py_constants(tree):
    """Names assigned a literal list, tuple, set or dict of strings at the module's top level (whatever their case)."""
    found = set()
    for node in tree.body:
        if isinstance(node, ast.Assign) and _py_literal(node.value):
            found.update(target.id for target in node.targets if isinstance(target, ast.Name))
    return found


def _py_literal(node):
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return bool(node.elts) and all(isinstance(item, ast.Constant) and isinstance(item.value, str)
                                       for item in node.elts)
    if isinstance(node, ast.Dict):
        return bool(node.keys) and all(isinstance(key, ast.Constant) and isinstance(key.value, str)
                                       for key in node.keys)
    if isinstance(node, ast.Call) and _dotted(node.func) in ("set", "frozenset") and node.args:
        return _py_literal(node.args[0])
    return False


def _py_constant(node, constants):
    if _py_literal(node):
        return True
    return isinstance(node, ast.Name) and node.id in constants


def _py_tests(test, operands, constants):
    """{id(node): truth when the value is not allowed} of each comparison in the test of one of `operands` (ast dumps)
    against constants, for routedata._py_value (which reads the not, and, or around them): in (false then) and not in
    (true), == against a string (false) and != (true)."""
    atoms = {}
    for node in ast.walk(test):
        if not isinstance(node, ast.Compare) or len(node.ops) != 1:
            continue
        left, right, op = node.left, node.comparators[0], node.ops[0]
        if isinstance(op, (ast.In, ast.NotIn)) and ast.dump(left) in operands and _py_constant(right, constants):
            atoms[id(node)] = isinstance(op, ast.NotIn)
        elif isinstance(op, (ast.Eq, ast.NotEq)):
            for this, other in ((left, right), (right, left)):
                if ast.dump(this) in operands and isinstance(other, ast.Constant) and isinstance(other.value, str):
                    atoms[id(node)] = isinstance(op, ast.NotEq)
                    break
    return atoms


def _py_guarded(func, call, operands, paths, constants):
    """True when an if in the function, before the call, tests the value against constants (_py_tests) so that a
    value not allowed takes a branch that leaves the function on every path (routedata._py_exit), the if running on
    every path to the call, or so that the call sits in the branch only an allowed value takes; and nothing assigns
    the value (paths: its places, _py_path) between the test and the call."""
    for node in ast.walk(func):
        if not isinstance(node, ast.If):
            continue
        atoms = _py_tests(node.test, operands, constants)
        value = routedata._py_value(node.test, atoms) if atoms else None
        if value is None:
            continue
        skip = None
        if any(child is call for statement in node.body for child in ast.walk(statement)):
            guarded = value is False
        elif any(child is call for statement in node.orelse for child in ast.walk(statement)):
            guarded = value is True
        else:
            taken = node.body if value else node.orelse
            guarded = (node.end_lineno or node.lineno) < call.lineno and routedata._py_dominates(func, node, call) \
                and routedata._py_exit(func, taken) is not None
            skip = taken
        if guarded and not _py_reassigned(func, node.test, call, paths, skip):
            return True
    return False


def _py_path(node):
    """The parts of a value's place, ("body", "priceId") for body["priceId"] or body.priceId, or None."""
    if isinstance(node, ast.Name):
        return (node.id,)
    if isinstance(node, ast.Attribute):
        base = _py_path(node.value)
        return base + (node.attr,) if base else None
    if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant) \
            and isinstance(node.slice.value, (str, int)):
        base = _py_path(node.value)
        return base + (node.slice.value,) if base else None
    return None


def _py_reassigned(func, test, call, paths, skip=None):
    """True when code after the test and before the call, outside skip (the statements of the branch a value not
    allowed takes, which leaves), assigns the tested value or what holds it (price_id = ..., body["priceId"] = ...,
    body = ...)."""
    lo = (test.end_lineno or test.lineno, test.end_col_offset or 0)
    hi = (call.lineno, call.col_offset)
    skipped = {id(child) for statement in (skip or ()) for child in ast.walk(statement)}
    for node in ast.walk(func):
        if id(node) in skipped or not hasattr(node, "lineno") or not lo <= (node.lineno, node.col_offset) < hi:
            continue
        if isinstance(node, ast.Assign):
            targets = node.targets
        elif isinstance(node, (ast.AugAssign, ast.NamedExpr, ast.For, ast.AsyncFor)) or \
                (isinstance(node, ast.AnnAssign) and node.value is not None):
            targets = [node.target]
        else:
            continue
        for target in targets:
            for item in ast.walk(target):
                place = _py_path(item) if isinstance(getattr(item, "ctx", None), ast.Store) else None
                if place and any(held[:len(place)] == place for held in paths):
                    return True
    return False


def _py_hits(tree):
    hits = []
    constants = _py_constants(tree)
    data = _py_module_data(tree)
    for func in ast.walk(tree):
        if not isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        tainted = _route_params(func)
        # a name the function assigns or takes as a parameter is not the module's list of that name there
        arguments = func.args.posonlyargs + func.args.args + func.args.kwonlyargs + [
            arg for arg in (func.args.vararg, func.args.kwarg) if arg]
        shadowed = {arg.arg for arg in arguments} | {
            node.id for node in ast.walk(func) if isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load)}
        assigns = [n for n in ast.walk(func) if isinstance(n, (ast.Assign, ast.AnnAssign))]
        for node in sorted(assigns, key=lambda n: (n.lineno, n.col_offset)):
            source = _py_tainted(node.value, tainted, data - shadowed) if node.value is not None else None
            if source is None:
                continue
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                for name in ast.walk(target):
                    if isinstance(name, ast.Name):
                        tainted.setdefault(name.id, source)
        for call in ast.walk(func):
            if isinstance(call, ast.Call) and _dotted(call.func).endswith("checkout.Session.create"):
                hit = _py_call_hit(func, call, tainted, constants - shadowed, data - shadowed)
                if hit:
                    hits.append(hit)
    return sorted(set(hits))


def _py_call_hit(func, call, tainted, constants, data=frozenset()):
    found = []
    for keyword in call.keywords:
        if keyword.arg in _KEYS and not isinstance(keyword.value, (ast.List, ast.Dict, ast.Tuple)):
            source = _py_tainted(keyword.value, tainted, data)
            if source is not None and not _py_guarded(func, call, _py_operands(keyword.value, tainted),
                                                      _py_paths(keyword.value, tainted), constants):
                found.append((keyword.value.lineno, keyword.arg, source))
        for node in ast.walk(keyword.value):
            if not isinstance(node, ast.Dict):
                continue
            for key, value in zip(node.keys, node.values):
                if isinstance(key, ast.Constant) and key.value in _KEYS:
                    source = _py_tainted(value, tainted, data)
                    if source is not None and not _py_guarded(func, call, _py_operands(value, tainted),
                                                              _py_paths(value, tainted), constants):
                        found.append((value.lineno, key.value, source))
    if not found:
        return None
    metadata = any(keyword.arg == "metadata" and _py_tainted(keyword.value, tainted) is not None
                   for keyword in call.keywords)
    line, key, source = min(found)
    return line, key, source, metadata


def _py_operands(value, tainted):
    """The ast dumps of what a guard may test for this value: the value itself and the request names in it."""
    return {ast.dump(value)} | {ast.dump(node) for node in ast.walk(value)
                                if isinstance(node, (ast.Name, ast.Attribute, ast.Subscript))
                                and _py_tainted(node, tainted) is not None}


def _py_paths(value, tainted):
    """The places (_py_path) of the value and of the request names in it, whose assignment undoes a test of them."""
    nodes = [value] + [node for node in ast.walk(value) if isinstance(node, (ast.Name, ast.Attribute, ast.Subscript))
                       and _py_tainted(node, tainted) is not None]
    return {place for place in map(_py_path, nodes) if place}
