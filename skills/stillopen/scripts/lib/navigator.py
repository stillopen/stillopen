"""A hunt's hits as a MITRE ATT&CK Navigator layer.

Each technique a rule that fired is tagged with is scored by that rule's hits; a sub-technique's hits count for its
parent too, as in the coverage layer (docs/attack-layer.json). A technique's tooltip names the rules and their hits.
The layer holds rule names, titles and counts, never a value from the logs, so it can be shared.

Open it in ATT&CK Navigator (Open Existing Layer, then Upload from local), beside the coverage layer, to see what
fired against what the rules look for.
"""
import re

# The ATT&CK version the rules follow: tools/attack_catalog.py holds it in full, and a test keeps the two equal.
ATTACK_VERSION = "20"
_TAG = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$")


def _techniques(tags):
    return sorted({match.group(1).upper() for match in (_TAG.match(str(tag)) for tag in tags or []) if match})


def layer(result, name="stillopen hunt"):
    """The layer for a hunt.json: a technique per tag of a rule with hits, scored by the hits of its rules."""
    per = {}
    for row in result.get("rules") or []:
        hits = row.get("hits") or 0
        if not isinstance(hits, int) or hits < 1:
            continue
        for technique in _techniques(row.get("tags")):
            for target in {technique, technique.split(".")[0]}:
                per.setdefault(target, {})[str(row.get("id"))] = (hits, str(row.get("title") or ""))
    parents = {technique.split(".")[0] for technique in per if "." in technique}
    techniques = []
    for technique in sorted(per):
        rules = per[technique]
        score = sum(hits for hits, _title in rules.values())
        entry = {
            "techniqueID": technique,
            "score": score,
            "comment": "%d hit%s from %s" % (score, "" if score == 1 else "s", ", ".join(sorted(rules))),
            "metadata": [{"name": key, "value": "%d hit%s: %s" % (hits, "" if hits == 1 else "s", title)}
                         for key, (hits, title) in sorted(rules.items())],
            "enabled": True,
        }
        if technique in parents:
            entry["showSubtechniques"] = True
        techniques.append(entry)
    summary = result.get("summary") or {}
    read = summary.get("read") or {}
    fired = sum(1 for row in result.get("rules") or [] if isinstance(row.get("hits"), int) and row["hits"] > 0)
    window = " from %s to %s" % (str(read.get("first"))[:16].replace("T", " "), str(read.get("last"))[:16].replace(
        "T", " ")) if read.get("first") and read.get("last") else ""
    return {
        "name": name,
        "versions": {"attack": ATTACK_VERSION, "layer": "4.5", "navigator": "4.9.0"},
        "domain": "enterprise-attack",
        "description": "The ATT&CK techniques of the rules that fired in a stillopen hunt: %d hits from %d rules over "
                       "%s events%s UTC. A score is the hits of the rules that look for the technique; a parent "
                       "counts its sub-techniques' too." % (
                           summary.get("hits", len(result.get("hits") or [])), fired,
                           "{:,}".format(summary.get("events") or 0), window),
        "sorting": 3,
        "hideDisabled": False,
        "gradient": {"colors": ["#f6c9c5", "#cc2a20"], "minValue": 1,
                     "maxValue": max([entry["score"] for entry in techniques] + [1])},
        "legendItems": [],
        "showTacticRowBackground": False,
        "selectTechniquesAcrossTactics": True,
        "selectSubtechniquesWithParent": False,
        "techniques": techniques,
    }
