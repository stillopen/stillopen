"""Turn the test suite's failures into GitHub Actions annotations.

    python tools/ci_annotations.py test-output.txt

CI runs the suite with its output saved, and runs this when the suite fails. Each failing or erroring test becomes
an error annotation whose message is the end of its traceback, where the assertion is. Annotations show on the
run's page and through the public checks API, so a failure can be read without the job's log.
"""
import re
import sys

LIMIT = 10                # GitHub shows at most 10 error annotations a step
TAIL = 25                 # traceback lines kept from the end
_HEADER = re.compile(r"^(FAIL|ERROR): (.+)$")
_RULE = re.compile(r"^(=+|-+)$")


def failures(text):
    """[(kind, test, traceback)] for each FAIL or ERROR block in unittest's output."""
    lines = text.splitlines()
    found = []
    i = 0
    while i < len(lines):
        match = _HEADER.match(lines[i])
        if not match:
            i += 1
            continue
        i += 1
        if i < len(lines) and _RULE.match(lines[i]):
            i += 1
        body = []
        while i < len(lines) and not (_RULE.match(lines[i]) and lines[i].startswith("=")) \
                and not lines[i].startswith("Ran "):
            body.append(lines[i])
            i += 1
        while body and (not body[-1].strip() or _RULE.match(body[-1])):
            body.pop()
        found.append((match.group(1), match.group(2).strip(), "\n".join(body[-TAIL:])))
    return found


def escape(text, prop=False):
    text = text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    return text.replace(":", "%3A").replace(",", "%2C") if prop else text


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    with open(argv[0], encoding="utf-8", errors="replace") as handle:
        text = handle.read()
    found = failures(text)
    for kind, test, trace in found[:LIMIT]:
        print("::error title=%s::%s" % (escape("%s %s" % (kind, test), prop=True), escape(trace[-3000:])))
    summary = [line for line in text.splitlines() if line.startswith(("Ran ", "FAILED", "OK"))]
    more = " (%d more not shown)" % (len(found) - LIMIT) if len(found) > LIMIT else ""
    print("::notice title=Test summary::%s" % escape("; ".join(summary[-2:]) + more))
    return 0


if __name__ == "__main__":
    sys.exit(main())
