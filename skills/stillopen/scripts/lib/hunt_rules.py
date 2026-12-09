"""Load hunt rules: the check rules, the hunt pack and the user's own, ready to run.

Every Sigma document becomes a Rule. Correlations refer to other rules by id or name,
across files. A rule that a loaded correlation of the same origin uses is a helper and
gives no hits of its own unless the correlation sets `generate: true`. So a user's rule
can never silence a check rule or a pack rule. A file whose documents leave exactly one
reported rule gives that rule the file's id (HUNT-002, AUTH-001); other documents are
called FILE#n by their position.

Statuses: ready, not_run (a placeholder has no value, or the rule is excluded) and
not_loaded (the reason says why). A rule is never half-loaded. A pack rule's sidecar can
name optional placeholders (`optional_placeholders`): left unset, their selection matches
no event and the rule still runs; the fields read only through them are not needed. It can
also give a hint (`hint`): a hit whose events hold at least `at_least` different values of
`field` (those in `except` aside) adds `text`, with that number for its %d, to its summary.
"""
import datetime
import ipaddress
import os
import re

from lib import context, correlation, jsonio, logsources, paths, sigma, sigma_yaml

ORIGINS = ("check", "pack", "user")
_PACK_FILE = re.compile(r"^(HUNT-[0-9]{3})-[a-z0-9-]+\.yml$")
_USER_FILE = re.compile(r"\.ya?ml$", re.I)
_PLACEHOLDER = re.compile(r"^%([A-Za-z0-9_.-]+)%$")
_LEVEL_RANK = {level: rank for rank, level in enumerate(sigma.LEVELS)}
CONFIG_KEYS = ("placeholders", "exclude_rules", "thresholds")
STALE_DAYS = 90


class Rule:
    def __init__(self, file_key, index, doc, origin, path, check_id=None):
        self.file_key = file_key
        self.index = index
        self.key = "%s#%d" % (file_key, index)
        self.doc = doc if isinstance(doc, dict) else {}
        self.origin = origin
        self.path = path
        self.check_id = check_id
        self.kind = "correlation" if "correlation" in self.doc else "detection"
        self.title = self.doc.get("title") if isinstance(self.doc.get("title"), str) else file_key
        self.uuid = self.doc.get("id") if isinstance(self.doc.get("id"), str) else None
        self.name = self.doc.get("name") if isinstance(self.doc.get("name"), str) else None
        self.level = None
        self.status = "ready"
        self.reason = ""
        self.compiled = None
        self.spec = None
        self.sources = []
        self.uses = []
        self.reported = True
        self.plain = None
        self.needs = set()
        self.kinds = None
        self.noisy = False
        self.hint = None
        self.optional = ()

    @property
    def type(self):
        return self.spec["type"] if self.spec else self.kind

    def fail(self, reason):
        if self.status != "not_loaded":
            self.status, self.reason = "not_loaded", reason

    def skip(self, reason):
        if self.status == "ready":
            self.status, self.reason = "not_run", reason


def _empty_value(values):
    """Why a placeholder's values would match everything or say nothing, or None: an empty list, an empty text (a
    prefix or part every value has) or a range of every address (0.0.0.0/0, ::/0). Such a value must never quietly
    disable a rule or an exclusion."""
    if not values:
        return "is an empty list"
    for value in values:
        if not value.strip():
            return "holds an empty value, which every text starts with"
        if "/" in value:
            try:
                network = ipaddress.ip_network(value.strip(), strict=False)
            except ValueError:
                continue
            if network.prefixlen == 0:
                return "holds %s, which is every address" % value.strip()
    return None


def load_config(path=None, data_dir=None, root=None):
    """Placeholder values (shipped snapshots, then the user's file), exclusions and thresholds. A file named inside the
    project (root, by default the working folder) whose real path is outside it is not read (ValueError)."""
    data_dir = data_dir or paths.HUNT_DATA_DIR
    config = {"placeholders": {}, "exclude_rules": [], "thresholds": {}, "snapshots": {}}
    if os.path.isdir(data_dir):
        for name in sorted(os.listdir(data_dir)):
            if name.endswith(".json"):
                snap = jsonio.load(os.path.join(data_dir, name))
                config["placeholders"][snap["placeholder"]] = list(snap["values"])
                config["snapshots"][snap["placeholder"]] = {"fetched": snap["fetched"], "source": snap["source"]}
    if path:
        user = jsonio.load(context.guarded(path, root))
        if not isinstance(user, dict):
            raise ValueError("%s must hold a JSON object" % path)
        for key in user:
            if key not in CONFIG_KEYS:
                raise ValueError("%s: unknown key %s (known: %s)" % (path, key, ", ".join(CONFIG_KEYS)))
        for name, values in user.get("placeholders", {}).items():
            values = [values] if isinstance(values, str) else values
            if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
                raise ValueError("%s: placeholder %s must be a list of text values" % (path, name))
            problem = _empty_value(values)
            if problem:
                raise ValueError("%s: placeholder %s %s; give real values, or leave the placeholder out" % (
                    path, name, problem))
            config["placeholders"][name] = values
            config["snapshots"].pop(name, None)
        excluded = user.get("exclude_rules", [])
        if not isinstance(excluded, list) or not all(isinstance(v, str) for v in excluded):
            raise ValueError("%s: exclude_rules must be a list of rule ids" % path)
        config["exclude_rules"] = excluded
        for key, value in user.get("thresholds", {}).items():
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError("%s: threshold for %s must be a whole number above 0" % (path, key))
        config["thresholds"] = dict(user.get("thresholds", {}))
    return config


def stale_snapshots(config, newest):
    """Warnings for shipped placeholder lists much older than the newest event (epoch seconds)."""
    out = []
    for name, snap in sorted(config.get("snapshots", {}).items()):
        fetched = datetime.datetime.strptime(snap["fetched"], "%Y-%m-%d").replace(tzinfo=datetime.timezone.utc)
        age = (newest - fetched.timestamp()) / 86400
        if age > STALE_DAYS:
            out.append("The %s list was fetched on %s, %d days before the newest event; refresh it from %s or set "
                       "it in hunt.config.json." % (name, snap["fetched"], int(age), snap["source"]))
    return out


def _docs(text, file_key, origin, path, check_id=None):
    try:
        docs = sigma_yaml.load_all(text)
    except (sigma_yaml.YamlError, RecursionError) as exc:
        rule = Rule(file_key, 1, {}, origin, path, check_id)
        rule.fail("bad YAML: %s" % (exc if isinstance(exc, sigma_yaml.YamlError) else "nested too deeply"))
        return [rule]
    return [Rule(file_key, index, doc, origin, path, check_id) for index, doc in enumerate(docs, start=1)]


def _sidecar(path):
    side = os.path.splitext(path)[0] + ".json"
    return jsonio.load(side) if os.path.isfile(side) else {}


def _check_rules(specs):
    rules = []
    for check_id, spec in specs.items():
        rules += _docs(spec["sigma_rule"], check_id, "check", "checks/%s.md" % check_id, check_id)
    return rules


def pack_files(pack_dir=None):
    """(file key, path) for every pack rule, sorted by key."""
    pack_dir = pack_dir or paths.HUNT_RULES_DIR
    found = []
    for folder, _dirs, names in os.walk(pack_dir):
        for name in names:
            match = _PACK_FILE.match(name)
            if match:
                found.append((match.group(1), os.path.join(folder, name)))
    return sorted(found)


def shown_path(path, pack_dir):
    """How a pack rule's file is named: from the skill folder for the bundled pack, else from its own pack folder.
    A pack can sit on another drive than the skill (Windows), where no path leads from one to the other."""
    for base in (paths.SKILL_DIR, pack_dir):
        try:
            rel = os.path.relpath(path, base)
        except ValueError:
            continue
        if rel != os.pardir and not rel.startswith(os.pardir + os.sep):
            return rel.replace("\\", "/")
    return os.path.basename(path)


def _pack_rules(pack_dir):
    rules = []
    for key, path in pack_files(pack_dir):
        with open(path, encoding="utf-8-sig") as handle:
            docs = _docs(handle.read(), key, "pack", shown_path(path, pack_dir))
        side = _sidecar(path)
        optional = side.get("optional_placeholders")
        hint = _hint(side.get("hint"))
        for rule in docs:
            rule.plain = side.get("plain")
            rule.noisy = side.get("noisy") is True
            rule.hint = hint
            if isinstance(optional, list):
                rule.optional = tuple(name for name in optional if isinstance(name, str))
        rules += docs
    return rules


def _hint(value):
    """A sidecar's hint as {field, except, at_least, text}, or None when there is none or it is malformed."""
    if not isinstance(value, dict):
        return None
    field, least, text, skip = value.get("field"), value.get("at_least"), value.get("text"), value.get("except", [])
    if not (isinstance(field, str) and isinstance(least, int) and not isinstance(least, bool) and least > 0
            and isinstance(text, str) and text.count("%") == 1 and "%d" in text and isinstance(skip, list)):
        return None
    return {"field": field, "except": frozenset(str(item) for item in skip), "at_least": least, "text": text}


def _user_rules(user_dir):
    rules = []
    for folder, _dirs, names in os.walk(user_dir):
        for name in sorted(names):
            if _USER_FILE.search(name):
                path = os.path.join(folder, name)
                key = re.sub(r"[^A-Za-z0-9_.-]", "_", os.path.splitext(name)[0])
                with open(path, encoding="utf-8-sig", errors="replace") as handle:
                    rules += _docs(handle.read(), key, "user", path)
    return rules


def _optional_fields(detection, optional):
    """The fields a detection reads only through optional placeholders, to leave events out: not needed to run."""
    through, other = set(), set()
    for name, body in detection.items():
        if name == "condition":
            continue
        for item in body if isinstance(body, list) else [body]:
            if not isinstance(item, dict):
                continue
            for key, value in item.items():
                parts = str(key).split("|")
                values = value if isinstance(value, list) else [value]
                found = [_PLACEHOLDER.match(text) if isinstance(text, str) else None for text in values]
                if "expand" in parts[1:] and found and all(m and m.group(1) in optional for m in found):
                    through.add(parts[0])
                else:
                    other.add(parts[0])
    return through - other


def _prepare(rule, placeholders):
    doc = rule.doc
    try:
        status = doc.get("status")
        if status in sigma.SKIPPED_STATUSES:
            raise sigma.RuleError("status %s" % status)
        if rule.kind == "correlation":
            rule.spec = correlation.check_correlation_rule(doc)
            rule.level = doc.get("level")
            return
        sigma.check_detection_rule(doc)
        rule.level = sigma.level_of(doc)
        sources = logsources.for_logsource(doc["logsource"])
        if not sources:
            raise sigma.RuleError("no log source for logsource %s" % _logsource_text(doc["logsource"]))
        rule.sources = [source.name for source in sources]
        unset = [name for name in rule.optional if placeholders.get(name) in (None, [], "")]
        if unset:
            placeholders = dict(placeholders, **{name: sigma.NOTHING for name in unset})
        try:
            rule.compiled = sigma.compile_rule(doc, placeholders)
        except sigma.MissingPlaceholder as exc:
            # Compiled once more for its fields, with a stand-in for each missing value and the others as set, so
            # a rule with one of two values set is not run for the one missing, never not loaded for the one set.
            rule.compiled = sigma.compile_rule(doc, dict(placeholders, **{name: ["192.0.2.0"] for name in exc.names}))
            rule.skip("needs %s: set %s in hunt.config.json" % (", ".join(exc.names),
                                                                 "it" if len(exc.names) == 1 else "them"))
        known = set()
        for source in sources:
            if source.fields is None:
                known = None
                break
            known |= set(source.fields)
        unknown = [] if known is None else [field for field in rule.compiled.fields if field not in known]
        if unknown:
            raise sigma.RuleError("uses fields %s never has: %s" % (" or ".join(rule.sources), ", ".join(unknown)))
        rule.needs = set(rule.compiled.fields) - _optional_fields(doc["detection"], rule.optional)
        rule.kinds = _kinds(doc["detection"], sources)
    except sigma.RuleError as exc:
        rule.fail(str(exc))
    except RecursionError:
        rule.fail("nested too deeply to load")
    except (TypeError, ValueError, AttributeError) as exc:
        rule.fail("could not be loaded: %s" % exc)


def _kinds(detection, sources):
    """The event names a record must have for this rule to match it, or None if it could match any.

    Worked out from the condition. A selection pins the kind when every map in it names plain
    event names (no modifier, wildcard or keyword list). `and` keeps whichever side pins it,
    `or` needs every side to, and `not` never pins anything, since it only removes records.
    """
    fields = {source.kind for source in sources}
    if len(fields) != 1 or None in fields:
        return None
    field = fields.pop()
    names = [name for name in detection if name != "condition"]
    pinned = {name: _pinned(detection[name], field) for name in names}
    found = _required(sigma.parse_condition(detection["condition"], names), pinned)
    return tuple(found) if found else None


def _pinned(value, field):
    maps = value if isinstance(value, list) else [value]
    names = []
    for item in maps or [None]:
        if not isinstance(item, dict) or field not in item:
            return None
        wanted = item[field] if isinstance(item[field], list) else [item[field]]
        if not wanted or not all(isinstance(name, str) and name and not set(name) & set("*?\\") for name in wanted):
            return None
        names += [name for name in wanted if name not in names]
    return names


def _required(node, pinned):
    if node[0] == "id":
        return pinned[node[1]]
    if node[0] == "not":
        return None
    if node[0] in ("and", "or"):
        parts = [_required(node[1], pinned), _required(node[2], pinned)]
    else:
        parts = [pinned[name] for name in node[1]]
    if node[0] in ("or", "any"):
        if not parts or any(part is None for part in parts):
            return None
    else:
        parts = [part for part in parts if part is not None]
        if not parts:
            return None
    return list(dict.fromkeys(name for part in parts for name in part))


def _logsource_text(logsource):
    return ", ".join("%s: %s" % (key, logsource[key]) for key in ("category", "product", "service") if key in logsource)


def _resolve(rules):
    by_ref = {}
    for rule in rules:
        for ref, label in ((rule.uuid, "id"), (rule.name, "name")):
            if ref is None:
                continue
            if ref in by_ref:
                rule.fail("duplicate %s %s (also in %s)" % (label, ref, by_ref[ref].path))
            else:
                by_ref[ref] = rule
    for rule in rules:
        if rule.kind != "correlation" or rule.spec is None:
            continue
        for ref in rule.spec["rules"]:
            target = by_ref.get(ref)
            if target is None:
                rule.fail("refers to unknown rule %s" % ref)
                continue
            rule.uses.append(target)


def _settle(rules):
    """Pass failures and skips up through correlations, and catch cycles."""
    changed = True
    while changed:
        changed = False
        for rule in rules:
            if rule.kind != "correlation" or rule.status == "not_loaded":
                continue
            for used in rule.uses:
                if used.status == "not_loaded":
                    rule.fail("uses %s, which was not loaded" % (used.name or used.uuid or used.key))
                    changed = True
                    break
                if used.status == "not_run" and rule.status == "ready":
                    rule.skip(used.reason)
                    changed = True
    for rule in rules:
        if rule.kind == "correlation" and rule.status != "not_loaded" and _reaches_itself(rule):
            rule.fail("its rules refer back to it")


def _reaches_itself(rule):
    """True when a correlation leads back to itself; each rule is visited once."""
    seen, stack = set(), [used for used in rule.uses if used.kind == "correlation"]
    while stack:
        node = stack.pop()
        if node is rule:
            return True
        if id(node) not in seen:
            seen.add(id(node))
            stack.extend(used for used in node.uses if used.kind == "correlation")
    return False


def _finish_correlation(rule):
    sources, needs, offered = [], set(), []
    for used in rule.uses:
        for name in used.sources:
            if name not in sources:
                sources.append(name)
        needs |= used.needs
        if used.kind == "correlation":
            offered.append(set(used.spec["group_by"]))
        else:
            fields = set()
            for name in used.sources:
                source = logsources.get(name)
                fields |= set(source.fields) if source.fields is not None else {"*"}
            offered.append(fields)
    rule.sources = sources
    wanted = list(rule.spec["group_by"]) + ([rule.spec["field"]] if rule.spec["field"] else [])
    for field in wanted:
        missing = [used for used, fields in zip(rule.uses, offered) if field not in fields and "*" not in fields]
        if missing:
            rule.fail("groups by %s, which %s does not have" % (field, missing[0].name or missing[0].key))
            return
    rule.needs = needs | set(wanted)
    kinds = [used.kinds for used in rule.uses]
    rule.kinds = tuple(dict.fromkeys(name for names in kinds for name in names)) if kinds and all(kinds) else None
    if rule.level is None:
        levels = [used.level for used in rule.uses if used.level]
        rule.level = max(levels, key=_LEVEL_RANK.get) if levels else sigma.DEFAULT_LEVEL


def _order(rules):
    """Correlations after every correlation they use."""
    done, out = set(), []

    def visit(rule):
        if id(rule) in done:
            return
        done.add(id(rule))
        for used in rule.uses:
            if used.kind == "correlation":
                visit(used)
        out.append(rule)
    for rule in rules:
        if rule.kind == "correlation" and rule.status != "not_loaded":
            visit(rule)
    return out


def _name_keys(rules):
    users = {}
    for rule in rules:
        if rule.status == "not_loaded":
            continue
        for used in rule.uses:
            if used.origin == rule.origin:
                users.setdefault(id(used), []).append(rule)
    for rule in rules:
        callers = users.get(id(rule), [])
        rule.reported = not callers or any(caller.spec["generate"] for caller in callers)
    files = {}
    for rule in rules:
        files.setdefault((rule.origin, rule.file_key), []).append(rule)
    seen = set()
    for (_origin, file_key), members in files.items():
        reported = [rule for rule in members if rule.reported]
        if len(reported) == 1 or len(members) == 1:
            (reported or members)[0].key = file_key
        for rule in members:
            if rule.key in seen:
                rule.fail("another rule already has the id %s" % rule.key)
            seen.add(rule.key)


FILTER_KEYS = ("include_tags", "exclude_tags", "include_rules", "exclude_rules", "statuses", "enable_noisy")


def _tags(rule):
    tags = rule.doc.get("tags")
    return [str(tag).lower() for tag in tags if isinstance(tag, str)] if isinstance(tags, list) else []


def _tag_matches(wanted, tags):
    """A tag given as attack.t1110 takes attack.t1110 and attack.t1110.003."""
    wanted = wanted.lower()
    return any(tag == wanted or tag.startswith(wanted + ".") for tag in tags)


def _named(rule, names):
    return any(name in (rule.key, rule.uuid, rule.name) for name in names)


def wanted(rule, filters):
    """Whether the filters keep a reported rule. Each include filter given must hold."""
    if rule.noisy and not filters.get("enable_noisy"):
        return False
    statuses = filters.get("statuses")
    if statuses is not None and rule.doc.get("status") not in statuses:
        return False
    tags = _tags(rule)
    if filters.get("include_tags") and not any(_tag_matches(tag, tags) for tag in filters["include_tags"]):
        return False
    if any(_tag_matches(tag, tags) for tag in filters.get("exclude_tags") or ()):
        return False
    if filters.get("include_rules") and not _named(rule, filters["include_rules"]):
        return False
    return not _named(rule, filters.get("exclude_rules") or ())


def _filtered(rules, filters):
    """(the rules the filters keep, how many reported rules they left out). The filters decide
    on reported rules; a helper rule stays when a kept rule uses it, directly or through
    another helper, so a kept correlation still works. A reported rule the filters left out
    that a kept correlation still uses (one with generate: true) runs for it alone and is no
    longer reported, so none of its own hits show."""
    reported = [rule for rule in rules if rule.reported]
    kept = [rule for rule in reported if wanted(rule, filters)]
    keep, stack = set(), list(kept)
    while stack:
        rule = stack.pop()
        if id(rule) not in keep:
            keep.add(id(rule))
            stack.extend(rule.uses)
    chosen = {id(rule) for rule in kept}
    for rule in rules:
        if rule.reported and id(rule) in keep and id(rule) not in chosen:
            rule.reported = False
    return [rule for rule in rules if id(rule) in keep], len(reported) - len(kept)


class RuleSet:
    def __init__(self, rules, config, left_out=0):
        self.rules = rules
        self.config = config
        self.left_out = left_out

    def ready(self):
        return [rule for rule in self.rules if rule.status == "ready"]

    def reported(self):
        return [rule for rule in self.rules if rule.reported]

    def correlations(self):
        return [rule for rule in _order(self.rules) if rule.status == "ready"]

    def by_key(self, key):
        return next((rule for rule in self.rules if rule.key == key), None)


def load_rules(specs=None, config=None, pack_dir=None, user_dir=None, include_pack=True, filters=None):
    """Every rule, prepared, resolved and named. Checks first, then the pack, then the user's.
    `filters` (FILTER_KEYS) leaves rules out; noisy pack rules are out unless enable_noisy."""
    config = config if config is not None else load_config()
    rules = _check_rules(specs or {})
    if include_pack:
        rules += _pack_rules(pack_dir)
    if user_dir:
        rules += _user_rules(user_dir)
    for rule in rules:
        if rule.status != "not_loaded":
            _prepare(rule, config["placeholders"])
    _resolve(rules)
    _settle(rules)
    for rule in _order(rules):
        if rule.status != "not_loaded":
            _finish_correlation(rule)
    _settle(rules)
    _name_keys(rules)
    for rule in rules:
        if rule.key in config["exclude_rules"]:
            rule.skip("excluded in hunt.config.json")
        if rule.kind == "correlation" and rule.key in config["thresholds"] and rule.spec:
            rule.spec["condition"] = correlation.apply_threshold(rule.spec["condition"], config["thresholds"][rule.key])
    _settle(rules)
    rules, left_out = _filtered(rules, filters or {})
    return RuleSet(rules, config, left_out)
