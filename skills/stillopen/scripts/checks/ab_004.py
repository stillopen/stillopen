"""AB-004: money and quantity fields that accept NaN or Infinity.

FastAPI routes read their bodies through Pydantic models. A `float` field takes NaN,
Infinity and -Infinity unless `allow_inf_nan=False` is set on the field or the model
(Decimal refuses them by default). NaN compares false with every number, so checks such
as `amount <= 0` and `amount > balance` both let it through.

The check reads the models FastAPI routes take as input (and the models nested in them)
and the routes' own float parameters; a parameter filled by `Depends(some_function)`, such
as the signed-in user, is not input. It reports float fields whose name is about money or
a quantity (total, points and units count only alone or beside another money word, so
`total_seconds` does not). A field is finite when the route's model (or a base) sets
`allow_inf_nan=False`, the field does, its type is FiniteFloat, Decimal or int, it has both
a lower and an upper bound (Field, confloat, Query or annotated_types' Gt, Ge, Lt, Le and
Interval), or a validator on it calls isfinite, isnan or isinf. A field with one bound
refuses NaN but takes one infinity, which is reported as medium. Same-named models are
told apart by the route file's imports. JavaScript is left out: JSON.parse cannot produce
NaN or Infinity, and Zod's z.number() refuses them.
"""
import ast
import posixpath

from lib import events, finding, handlers, trace

CHECK_ID = "AB-004"
MONEY_WORDS = frozenset(("amount", "price", "quantity", "qty", "credits", "credit", "total", "cost", "balance",
                         "fee", "tip", "points", "units", "discount", "refund", "payout", "deposit",
                         "withdrawal", "bid"))
_WEAK_WORDS = frozenset(("total", "points", "units"))
_FLOAT_TYPES = {"float": (False, False), "confloat": (False, False), "PositiveFloat": (True, False),
                "NonNegativeFloat": (True, False), "NegativeFloat": (False, True), "NonPositiveFloat": (False, True)}
_FINITE_TYPES = ("FiniteFloat", "Decimal", "condecimal", "int", "conint", "PositiveInt", "NonNegativeInt", "StrictInt")
_LOWER, _UPPER = ("gt", "ge"), ("lt", "le")
_BOUND_CALLS = {"Gt": "lower", "Ge": "lower", "Lt": "upper", "Le": "upper"}
_FINITE_CALLS = frozenset(("isfinite", "isnan", "isinf"))
_VALIDATORS = frozenset(("field_validator", "validator", "model_validator", "root_validator"))
_NAN = dict(
    severity="high",
    headline="An amount of 'not a number' slips past your app's money checks",
    risk="A money or quantity field accepts NaN (\"not a number\") and Infinity. NaN is neither above nor below "
         "any number, so checks like \"more than zero\" and \"no more than the balance\" both let it through.")
_INF = dict(
    severity="medium",
    headline="Your app accepts an infinite amount in a money field",
    risk="A money or quantity field has a limit on one side only, so it accepts Infinity on the other. Sums and "
         "balances that take it become infinite, and saving them can fail or corrupt the record.")


def run(ctx, spec):
    models = _models(ctx)
    findings = []
    seen = set()
    for handler in handlers.handlers(ctx):
        if handler.framework != "fastapi":
            continue
        route = "%s %s" % (handler.method, handler.path)
        imports = _imports(ctx.py_ast(handler.file))
        defaults = _defaults(handler.body)
        for arg in handler.body.args.args + handler.body.args.kwonlyargs:
            if arg.annotation is None or _injected(arg.annotation, defaults.get(arg.arg)):
                continue
            if _money(arg.arg):
                verdict = _verdict(arg.annotation, defaults.get(arg.arg))
                if verdict is not None and (handler.file, arg.lineno) not in seen:
                    seen.add((handler.file, arg.lineno))
                    findings.append(_finding(ctx, spec, handler, route, "parameter %s" % arg.arg, handler.file,
                                             arg.lineno, verdict))
            for model in _model_refs(arg.annotation, models, imports, handler.file):
                for label, rel, node, owner in _fields(models, model):
                    if _finite_model(models, owner) or _validated(models, owner, node.target.id):
                        continue
                    verdict = _verdict(node.annotation, node.value)
                    if verdict == "Infinity" and _validated(models, owner, node.target.id, capped=True):
                        verdict = None
                    if verdict is None or (rel, node.lineno) in seen:
                        continue
                    seen.add((rel, node.lineno))
                    findings.append(_finding(ctx, spec, handler, route, label, rel, node.lineno, verdict))
    return finding.from_findings(CHECK_ID, findings, spec["passed_note"])


def _finding(ctx, spec, handler, route, label, rel, line, verdict):
    here = ctx.location(rel, line)
    if verdict == "nan":
        what = "is a float with no limits, so it accepts NaN and Infinity"
        impact = ("NaN fails every comparison, so checks like \"more than zero\" and \"no more than the balance\" "
                  "let it through")
        plain = _NAN
    else:
        what = "is a float with a limit on one side only, so it accepts %s" % verdict
        impact = "An infinite amount makes sums and balances infinite"
        plain = _INF
    return finding.make_finding(
        spec, [here], "code", key=label,
        actually="%s (%s) %s, and %s takes it." % (label, rel, what, route),
        trace_steps=[trace.step("entry", "%s reads %s from the request" % (route, label),
                                ctx.location(handler.file, handler.line)),
                     trace.step("flaw", "%s %s" % (label, what), here),
                     trace.step("impact", impact)],
        **plain)


def _money(name):
    words = set(events.words(name))
    strong = (MONEY_WORDS - _WEAK_WORDS) & words
    return bool(strong) or (len(words) == 1 and bool(words & _WEAK_WORDS))


def _name(node):
    return handlers._name(node)


def _injected(annotation, default):
    """True for a parameter FastAPI fills from a dependency: Depends(get_user) or Security(...) with a function."""
    for root in (annotation, default):
        for node in ast.walk(root) if root is not None else ():
            if isinstance(node, ast.Call) and _name(node) in ("Depends", "Security") and (
                    node.args or any(kw.arg == "dependency" for kw in node.keywords)):
                return True
    return False


# Models

def _models(ctx):
    """{class name: [(file, ClassDef)]} for Pydantic models: BaseModel, SQLModel and their subclasses."""
    classes = {}
    for rel in events.py_files(ctx):
        tree = ctx.py_ast(rel)
        for node in ast.walk(tree) if tree is not None else ():
            if isinstance(node, ast.ClassDef):
                classes.setdefault(node.name, []).append((rel, node))
    models = {}
    changed = True
    while changed:
        changed = False
        for name, found in classes.items():
            for rel, node in found:
                if any(n is node for _r, n in models.get(name, ())):
                    continue
                if any(_name(base) in ("BaseModel", "SQLModel") or _name(base) in models for base in node.bases):
                    models.setdefault(name, []).append((rel, node))
                    changed = True
    return models


def _imports(tree):
    """{local name: module} from the from-imports and imports of a module."""
    found = {}
    for node in ast.walk(tree) if tree is not None else ():
        if isinstance(node, ast.ImportFrom):
            for alias in node.names:
                found[alias.asname or alias.name] = ((node.module or "") + "." + alias.name).strip(".")
        elif isinstance(node, ast.Import):
            for alias in node.names:
                found[alias.asname or alias.name] = alias.name
    return found


def _stem(rel):
    stem = posixpath.splitext(posixpath.basename(rel))[0]
    return posixpath.basename(posixpath.dirname(rel)) if stem == "__init__" else stem


def _pick(models, name, module_hint, here):
    """The model classes a name refers to, told apart by the module it comes from."""
    found = models.get(name, [])
    if len(found) < 2:
        return found
    same = [item for item in found if item[0] == here]
    if same:
        return same
    if module_hint:
        parts = module_hint.split(".")
        hinted = [item for item in found if _stem(item[0]) in parts]
        if hinted:
            return hinted
    return found


def _model_refs(annotation, models, imports, here):
    """(name, file, ClassDef) for the models an annotation names."""
    refs = []
    for node in ast.walk(annotation):
        if isinstance(node, ast.Attribute) and node.attr in models and isinstance(node.value, ast.Name):
            refs.extend((node.attr,) + item for item in _pick(models, node.attr, imports.get(node.value.id), here))
        elif isinstance(node, ast.Name) and node.id in models:
            module = imports.get(node.id, "")
            refs.extend((node.id,) + item for item in _pick(models, node.id, module.rsplit(".", 1)[0], here))
    unique = []
    for ref in refs:
        if not any(ref[2] is other[2] for other in unique):
            unique.append(ref)
    return unique


def _fields(models, model, seen=None, owner=None):
    """(label, file, AnnAssign, owning model) for money fields of the model, its bases and nested models.

    The owning model is the one whose settings apply: the route's model for its own and inherited
    fields, a nested model for its fields.
    """
    name, rel, node = model
    seen = set() if seen is None else seen
    if id(node) in seen:
        return []
    seen.add(id(node))
    owner = owner or model
    found = []
    for base in node.bases:
        for item in models.get(_name(base), ()):
            found.extend(_fields(models, (_name(base),) + item, seen, owner))
    for item in node.body:
        if isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name):
            field = item.target.id
            if _money(field):
                found.append(("%s.%s" % (owner[0], field), rel, item, owner))
            for nested in _model_refs(item.annotation, models, {}, rel):
                found.extend(_fields(models, nested, seen))
    return found


def _bases(models, model, seen=None):
    """The model and its base models."""
    seen = set() if seen is None else seen
    _label, _rel, node = model
    if id(node) in seen:
        return []
    seen.add(id(node))
    found = [model]
    for base in node.bases:
        for item in models.get(_name(base), ()):
            found.extend(_bases(models, (_name(base),) + item, seen))
    return found


def _finite_model(models, model):
    """True when the model or one of its bases sets allow_inf_nan=False."""
    for _label, _rel, node in _bases(models, model):
        for item in node.body:
            if isinstance(item, ast.Assign) and any(getattr(t, "id", "") == "model_config" for t in item.targets) \
                    and _says_finite(item.value):
                return True
            if isinstance(item, ast.ClassDef) and item.name == "Config":
                for inner in item.body:
                    if isinstance(inner, ast.Assign) and any(getattr(t, "id", "") == "allow_inf_nan"
                                                             for t in inner.targets) \
                            and isinstance(inner.value, ast.Constant) and inner.value.value is False:
                        return True
    return False


def _validated(models, model, field, capped=False):
    """True when a validator on the field (or on the whole model) checks isfinite, isnan or isinf.

    With capped, also when it compares a value with > or >= and raises: an upper bound, which with a
    lower bound on the field leaves no infinity through.
    """
    for _label, _rel, node in _bases(models, model):
        for item in node.body:
            if not isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for decorator in item.decorator_list:
                kind = _name(decorator)
                if kind not in _VALIDATORS:
                    continue
                args = decorator.args if isinstance(decorator, ast.Call) else []
                names = [a.value for a in args if isinstance(a, ast.Constant)]
                if kind in ("validator", "field_validator") and field not in names and "*" not in names:
                    continue
                if any(isinstance(n, ast.Call) and _name(n) in _FINITE_CALLS for n in ast.walk(item)):
                    return True
                if capped and any(isinstance(n, ast.Raise) for n in ast.walk(item)) and any(
                        isinstance(n, ast.Compare) and any(isinstance(op, (ast.Gt, ast.GtE)) for op in n.ops)
                        for n in ast.walk(item)):
                    return True
    return False


def _says_finite(node):
    if isinstance(node, ast.Call):
        return any(kw.arg == "allow_inf_nan" and isinstance(kw.value, ast.Constant) and kw.value.value is False
                   for kw in node.keywords)
    if isinstance(node, ast.Dict):
        return any(isinstance(k, ast.Constant) and k.value == "allow_inf_nan" and isinstance(v, ast.Constant)
                   and v.value is False for k, v in zip(node.keys, node.values))
    return False


# Fields

def _defaults(function):
    args = function.args
    paired = dict(zip([a.arg for a in args.args[len(args.args) - len(args.defaults):]], args.defaults))
    paired.update({a.arg: d for a, d in zip(args.kwonlyargs, args.kw_defaults) if d is not None})
    return paired


def _verdict(annotation, default):
    """"nan" when NaN gets through, "Infinity" or "-Infinity" when one infinity does, None when finite or not a float."""
    names = [_name(n) for n in ast.walk(annotation) if isinstance(n, (ast.Name, ast.Attribute, ast.Call))]
    if any(name in _FINITE_TYPES for name in names) and not any(name in _FLOAT_TYPES for name in names):
        return None
    kinds = [name for name in names if name in _FLOAT_TYPES]
    if not kinds:
        return None
    lower = any(_FLOAT_TYPES[name][0] for name in kinds)
    upper = any(_FLOAT_TYPES[name][1] for name in kinds)
    calls = [n for n in ast.walk(annotation) if isinstance(n, ast.Call)]
    if isinstance(default, ast.Call):
        calls.append(default)
    for call in calls:
        side = _BOUND_CALLS.get(_name(call))
        if side == "lower" and call.args:
            lower = True
        elif side == "upper" and call.args:
            upper = True
        for kw in call.keywords:
            if kw.arg == "allow_inf_nan" and isinstance(kw.value, ast.Constant) and kw.value.value is False:
                return None
            if kw.arg in _LOWER:
                lower = True
            elif kw.arg in _UPPER:
                upper = True
    if lower and upper:
        return None
    if lower:
        return "Infinity"
    if upper:
        return "-Infinity"
    return "nan"
