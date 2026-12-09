"""A small validator for the subset of JSON Schema that findings.schema.json uses.

Supported: type, enum, const, required, properties, additionalProperties,
items, minItems, maxItems, minLength, maxLength, minimum, maximum, pattern, anyOf and
local $ref ("#/$defs/name").
"""
import re

_TYPES = {
    "object": lambda v: isinstance(v, dict),
    "array": lambda v: isinstance(v, list),
    "string": lambda v: isinstance(v, str),
    "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
    "number": lambda v: isinstance(v, (int, float)) and not isinstance(v, bool),
    "boolean": lambda v: isinstance(v, bool),
    "null": lambda v: v is None,
}


def _type_ok(value, expected):
    if isinstance(expected, list):
        return any(_TYPES[name](value) for name in expected)
    return _TYPES[expected](value)


def validate(instance, schema, root=None, path="$"):
    """Return a list of error strings; empty means valid."""
    root = schema if root is None else root
    if "$ref" in schema:
        ref = schema["$ref"]
        if not ref.startswith("#/$defs/"):
            raise ValueError("unsupported $ref " + ref)
        return validate(instance, root["$defs"][ref[len("#/$defs/"):]], root, path)
    if "anyOf" in schema:
        attempts = [validate(instance, option, root, path) for option in schema["anyOf"]]
        if all(attempts):
            return ["%s: matches none of the allowed forms (%s)" % (path, "; ".join(a[0] for a in attempts))]
        return []
    if "type" in schema and not _type_ok(instance, schema["type"]):
        return ["%s: expected %s" % (path, schema["type"])]
    errors = []
    if "const" in schema and instance != schema["const"]:
        errors.append("%s: must be %r" % (path, schema["const"]))
    if "enum" in schema and instance not in schema["enum"]:
        errors.append("%s: %r is not one of %s" % (path, instance, schema["enum"]))
    if isinstance(instance, str):
        if len(instance) < schema.get("minLength", 0):
            errors.append("%s: shorter than %d" % (path, schema["minLength"]))
        if "maxLength" in schema and len(instance) > schema["maxLength"]:
            errors.append("%s: longer than %d" % (path, schema["maxLength"]))
        if "pattern" in schema and not re.search(schema["pattern"], instance):
            errors.append("%s: does not match %s" % (path, schema["pattern"]))
    if isinstance(instance, (int, float)) and not isinstance(instance, bool):
        if "minimum" in schema and instance < schema["minimum"]:
            errors.append("%s: less than %s" % (path, schema["minimum"]))
        if "maximum" in schema and instance > schema["maximum"]:
            errors.append("%s: more than %s" % (path, schema["maximum"]))
    if isinstance(instance, list):
        if len(instance) < schema.get("minItems", 0):
            errors.append("%s: fewer than %d items" % (path, schema["minItems"]))
        if "maxItems" in schema and len(instance) > schema["maxItems"]:
            errors.append("%s: more than %d items" % (path, schema["maxItems"]))
        if "items" in schema:
            for index, item in enumerate(instance):
                errors += validate(item, schema["items"], root, "%s[%d]" % (path, index))
    if isinstance(instance, dict):
        for key in schema.get("required", []):
            if key not in instance:
                errors.append("%s: missing %s" % (path, key))
        properties = schema.get("properties", {})
        extra = schema.get("additionalProperties", True)
        for key in sorted(instance):
            child = "%s.%s" % (path, key)
            if key in properties:
                errors += validate(instance[key], properties[key], root, child)
            elif extra is False:
                errors.append("%s: unexpected property" % child)
            elif isinstance(extra, dict):
                errors += validate(instance[key], extra, root, child)
    return errors


def validate_def(instance, schema, name):
    """Validate against one entry of the schema's $defs."""
    return validate(instance, {"$ref": "#/$defs/" + name}, schema)
