"""Helpers for hunt tests: temporary rule folders and configs."""
import json
import os
import shutil
import tempfile

from lib import hunt_rules


class TempRules:
    """A temporary folder of user rule files; use as a context manager."""

    def __init__(self, files):
        self.files = files

    def __enter__(self):
        self.root = tempfile.mkdtemp(prefix="stillopen-rules-")
        for name, text in self.files.items():
            path = os.path.join(self.root, name)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(text)
        return self.root

    def __exit__(self, *exc):
        shutil.rmtree(self.root, ignore_errors=True)


def config_with(placeholders=None, **extra):
    """The shipped config with extra placeholders, exclusions or thresholds."""
    config = hunt_rules.load_config()
    config["placeholders"].update(placeholders or {})
    for key, value in extra.items():
        config[key] = value
    return config


def user_rules(files, config=None, specs=None, include_pack=False):
    with TempRules(files) as root:
        return hunt_rules.load_rules(specs=specs, config=config or config_with(), user_dir=root,
                                     include_pack=include_pack)


def write_json(path, value):
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(json.dumps(value))
