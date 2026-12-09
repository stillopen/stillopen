"""A simplified reading of the project's root .gitignore.

Supports comments, `!` negation, trailing `/` for directories, anchored patterns
(containing `/`) and fnmatch wildcards. Nested .gitignore files are not read.
"""
import fnmatch


def parse(text):
    rules = []
    for raw in text.replace("\r\n", "\n").split("\n"):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        negate = line.startswith("!")
        if negate:
            line = line[1:]
        dir_only = line.endswith("/")
        line = line.rstrip("/")
        anchored = "/" in line
        rules.append((negate, line.lstrip("/"), dir_only, anchored))
    return rules


def load(ctx):
    if ".gitignore" not in ctx.files:
        return []
    return parse(ctx.read(".gitignore"))


def _hit(pattern, parts, dir_only, anchored):
    candidates = ["/".join(parts[:k]) for k in range(1, len(parts))]
    if not dir_only:
        candidates.append("/".join(parts))
    # A leading "**/" matches in every folder, the top one included.
    patterns = (pattern, pattern[3:]) if pattern.startswith("**/") else (pattern,)
    for candidate in candidates:
        subject = candidate if anchored else candidate.rsplit("/", 1)[-1]
        if any(fnmatch.fnmatchcase(subject, one) for one in patterns):
            return True
    return False


def ignored(rules, rel):
    """True when the last matching rule ignores the path."""
    parts = rel.split("/")
    hit = False
    for negate, pattern, dir_only, anchored in rules:
        if _hit(pattern, parts, dir_only, anchored):
            hit = not negate
    return hit
