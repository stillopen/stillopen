"""DB-007: a query that asks Supabase for more rows than its API returns.

Supabase's Data API returns at most `api.max_rows` rows for one request, 1,000 by default, whatever limit the request
asks for, and says nothing. A total, an export or a clean-up built on such a query works on part of the data.

Reported: a supabase-js or supabase-py query (from("table") or table("table") with select, or rpc) whose limit, or
whose range, is a known number of rows over the cap: a literal, a const, or a page of a size held in one
(`range(from, from + PAGE - 1)`, whose loop also stops after the first short page). The cap is the one in the project's
supabase config (lib.supabase_config) when it sets one, else the default. Medium when the function goes on to add the
rows up, count, index, export or delete by them, low when it only shows them.

Not reported: a count with no rows (`head: true`), the rows of a joined table (`limit(n, { referencedTable })`), a limit
that is not a known number, or a query of another library.
"""
import ast

from lib import events, finding, jslex, routedata, supabase_config, trace

CHECK_ID = "DB-007"
DEFAULT_CAP = 1000
_LOOK_FOR = r"(?i)supabase"
# What a function does with the rows when a missing one makes the result wrong, not just short.
_WHOLE = frozenset(("reduce", "sum", "total", "totals", "count", "counts", "Map", "Set", "csv", "export", "exports", "delete",
                    "remove", "archive", "average", "aggregate", "stats", "groupBy", "size", "length", "report", "len",
                    "defaultdict", "Counter", "writerow", "writerows", "zip", "backup", "sync", "revenue"))
_ENDS = frozenset(("limit", "range"))


def run(ctx, spec):
    cap, where = supabase_config.number(ctx, "api", "max_rows")
    cap = cap or DEFAULT_CAP
    findings = []
    for rel in events.js_files(ctx):
        tokens = ctx.tokens(rel)
        for line, asked, table, whole, page in _js_queries(ctx, rel, tokens, cap):
            findings.append(_finding(ctx, spec, rel, line, asked, table, whole, page, cap, where))
    for rel in events.py_files(ctx):
        tree = ctx.py_ast(rel)
        if tree is not None:
            for line, asked, table, whole in _py_queries(tree, cap):
                findings.append(_finding(ctx, spec, rel, line, asked, table, whole, False, cap, where))
    if not findings:
        missed = events.unparsed(ctx, _LOOK_FOR)
        if missed:
            return events.not_parsed(CHECK_ID, missed)
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])


def _finding(ctx, spec, rel, line, asked, table, whole, page, cap, where):
    here = ctx.location(rel, line)
    setting = "max_rows in %s" % where[0] if where else "its default"
    steps = [trace.step("flaw", "The query asks for %s rows of %s in one request" % (format(asked, ","), table), here)]
    if where:
        steps.append(trace.step("setting", "The API returns at most %s" % format(cap, ","), ctx.location(*where)))
    if page:
        steps.append(trace.step("note", "A page of %s comes back with %s, which a loop takes for the last one" % (
            format(asked, ","), format(cap, ","))))
    steps.append(trace.step("impact", "Rows past the first %s are missing, with no error, from what the code works out"
                            % format(cap, ",") if whole else "Rows past the first %s are never shown, with no error"
                            % format(cap, ",")))
    return finding.make_finding(
        spec, [here], "code", key="rows:%d" % line, severity="medium" if whole or page else "low",
        actually="%s asks for %s rows of %s in one request, and Supabase returns at most %s (%s)." % (
            rel, format(asked, ","), table, format(cap, ","), setting), trace_steps=steps)


# JavaScript and TypeScript

def _js_number(ctx, rel, tokens, a, b, depth=0):
    """A whole number written in tokens[a:b]: a literal, a product, or a const that holds one."""
    if b - a == 1 and tokens[a].kind == "name" and depth < 3:
        held = routedata._js_declared_value(ctx, rel, tokens[a].value, a)
        if held is None:
            return None
        other = ctx.tokens(held[0])
        start, end = routedata._js_strip(other, events.pairs(other), *held[1])
        return _js_number(ctx, held[0], other, start, end, depth + 1)
    value, expects = 1, True
    for token in tokens[a:b]:
        if expects and token.kind == "num":
            try:
                value *= int(float(token.value.replace("_", "")))
            except ValueError:
                return None
        elif expects or not jslex.is_punct(token, "*"):
            return None
        expects = not expects
    return value if not expects else None


def _js_queries(ctx, rel, tokens, cap):
    match = events.pairs(tokens)
    found = []
    for k in range(3, len(tokens) - 1):
        if tokens[k].kind != "name" or tokens[k].value not in _ENDS or not jslex.is_punct(tokens[k - 1], ".", "?.") \
                or not jslex.is_punct(tokens[k + 1], "("):
            continue
        args = jslex.split_args(tokens, k + 1)
        if not args:
            continue
        asked, page = None, False
        if tokens[k].value == "limit":
            asked = _js_number(ctx, rel, tokens, *args[0]) if len(args) == 1 else None
        elif len(args) == 2:
            first, last = (_js_number(ctx, rel, tokens, *arg) for arg in args)
            if first is not None and last is not None:
                asked = last - first + 1
            else:
                asked, page = _js_page(ctx, rel, tokens, args), True
        if asked is None or asked <= cap:
            continue
        table = _js_table(ctx, rel, tokens, match, k)
        if table is not None:
            found.append((tokens[k].line, asked, table, _js_whole(ctx, rel, tokens, k), page))
    return found


def _js_page(ctx, rel, tokens, args):
    """The page size of range(from, from + PAGE - 1), or of range(page * SIZE, (page + 1) * SIZE - 1), else None."""
    (a, b), (c, d) = args
    if d - c < 4 or not jslex.is_punct(tokens[d - 2], "-") or tokens[d - 1].value != "1":
        return None
    start = [token.value for token in tokens[a:b]]
    if [token.value for token in tokens[c:c + b - a]] == start and jslex.is_punct(tokens[c + b - a], "+"):
        return _js_number(ctx, rel, tokens, c + b - a + 1, d - 2)
    if b - a >= 3 and jslex.is_punct(tokens[b - 2], "*") and tokens[d - 3].value == tokens[b - 1].value:
        return _js_number(ctx, rel, tokens, b - 1, b)
    return None


def _js_table(ctx, rel, tokens, match, k):
    """What a query chain that ends at tokens[k] reads: the table of from("table").select(...), or an rpc's name. None
    for another library's query, a count without rows, or a chain that cannot be followed. A chain kept in a name first
    (let query = supabase.from("t").select("*")) is read there."""
    names, table, j = [], None, k - 1
    while j > 0 and jslex.is_punct(tokens[j], ".", "?."):
        j -= 1
        if jslex.is_punct(tokens[j], "!"):
            j -= 1
        if jslex.is_punct(tokens[j], ")") and j in match:
            opener = match[j]
            name = opener - 1
            if jslex.is_punct(tokens[name], ">"):       # .returns<Row[]>()
                while name > 0 and not jslex.is_punct(tokens[name], "<"):
                    name -= 1
                name -= 1
            if tokens[name].kind != "name":
                return None
            names.append(tokens[name].value)
            if tokens[name].value in ("from", "rpc") and tokens[opener + 1].kind == "str":
                table = tokens[opener + 1].value
            if tokens[name].value == "select" and any(tokens[m].value == "head" and tokens[m + 2].value == "true"
                                                      for m in range(opener, j - 2)):
                return None
            j = name - 1
        elif tokens[j].kind == "name":
            if not jslex.is_punct(tokens[j - 1], ".", "?."):
                if table is None:
                    held = routedata._js_declared_value(ctx, rel, tokens[j].value, j)
                    if held is None or held[0] != rel or held[1][1] > k:
                        return None
                    a, b = held[1]
                    text = [token.value for token in tokens[a:b]]
                    for m in range(a, b - 2):
                        if tokens[m].value in ("from", "rpc") and jslex.is_punct(tokens[m + 1], "(") \
                                and tokens[m + 2].kind == "str" and ("select" in text or tokens[m].value == "rpc") \
                                and "head" not in text:
                            return tokens[m + 2].value
                break
            j -= 1
        else:
            break
    if table is None or not ("select" in names or "rpc" in names):
        return None
    return table


def _js_whole(ctx, rel, tokens, k):
    around = routedata._js_enclosing(ctx, rel, k)
    if not around:
        return False
    name, (start, end) = around[0][0], around[0][1]
    words = {token.value for token in tokens[k:min(end, len(tokens))] if token.kind == "name"}
    return bool(words & _WHOLE) or bool(set(events.words(name or "")) & {word.lower() for word in _WHOLE}) \
        or any(jslex.is_punct(token, "+=") for token in tokens[k:min(end, len(tokens))])


# Python

def _py_queries(tree, cap):
    constants = {node.targets[0].id: node.value.value for node in getattr(tree, "body", ()) if isinstance(node, ast.Assign)
                 and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) and isinstance(node.value, ast.Constant)
                 and type(node.value.value) is int}

    def number(node):
        if isinstance(node, ast.Constant) and type(node.value) is int:
            return node.value
        return constants.get(node.id) if isinstance(node, ast.Name) else None
    found = []
    functions = [node for node in ast.walk(tree) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))]
    for node in ast.walk(tree):
        if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in _ENDS and node.args):
            continue
        if node.func.attr == "limit":
            asked = number(node.args[0]) if not node.keywords else None
        else:
            ends = [number(arg) for arg in node.args[:2]]
            asked = ends[1] - ends[0] + 1 if len(ends) == 2 and None not in ends else None
        if asked is None or asked <= cap:
            continue
        table, names, value = None, [], node.func.value
        while isinstance(value, (ast.Call, ast.Attribute)):
            if isinstance(value, ast.Call):
                func = value.func
                if isinstance(func, ast.Attribute):
                    names.append(func.attr)
                    if func.attr in ("table", "from_", "rpc") and value.args and isinstance(value.args[0], ast.Constant):
                        table = value.args[0].value
                    if any(keyword.arg == "head" for keyword in value.keywords):
                        table = None
                        break
                value = func
            else:
                value = value.value
        if table is None or not {"select", "rpc"} & set(names):
            continue
        inside = [function for function in functions if function.lineno <= node.lineno <= (function.end_lineno or 0)]
        holder = max(inside, key=lambda function: function.lineno) if inside else None
        words = set()
        for part in ast.walk(holder) if holder is not None else ():
            words.add(getattr(part, "id", None) or getattr(part, "attr", None))
        whole = holder is not None and (bool(words & _WHOLE) or bool(
            set(events.words(holder.name)) & {word.lower() for word in _WHOLE})
            or any(isinstance(part, ast.AugAssign) for part in ast.walk(holder)))
        found.append((node.end_lineno if node.func.end_lineno is None else node.func.end_lineno, asked, table, whole))
    return found
