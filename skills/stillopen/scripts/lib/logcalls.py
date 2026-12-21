"""Calls that write a line to an app's logs, so every check about logs reads the same ones: console, a logger, Python's
logging and print."""
import ast

from . import events, jslex

METHODS = frozenset(("log", "info", "warn", "warning", "error", "debug", "trace", "fatal", "critical", "exception"))
OWNERS = frozenset(("console", "logger", "log", "logging", "_log", "_logger", "LOGGER", "LOG"))
# Methods that keep fields for every later line of a logger: pino's child, structlog's bind.
CARRIES = frozenset(("child", "with", "bind"))


def owns(name):
    """True when a name is a logger's: console, logging, logger, requestLogger."""
    return name in OWNERS or "logger" in events.words(name)


def js_log(tokens, i, methods=METHODS):
    """True when tokens[i] is the method of a log call: the info in logger.info(...)."""
    return tokens[i].kind == "name" and tokens[i].value in methods and i > 1 and jslex.is_punct(tokens[i - 1], ".") \
        and tokens[i - 2].kind == "name" and owns(tokens[i - 2].value) \
        and i + 1 < len(tokens) and jslex.is_punct(tokens[i + 1], "(")


def py_log(node, methods=METHODS):
    """True when a Call node writes to the log: logger.info(...), self.logger.warning(...), print(...)."""
    func = node.func
    if isinstance(func, ast.Name):
        return func.id == "print"
    if not isinstance(func, ast.Attribute) or func.attr not in methods | {"print"}:
        return False
    if func.attr == "print":        # rich's console.print
        return True
    owner = func.value
    name = owner.attr if isinstance(owner, ast.Attribute) else getattr(owner, "id", None)
    return name is not None and owns(name)
