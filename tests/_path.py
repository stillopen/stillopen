"""Put the skill's scripts and the demo folder on sys.path for every test."""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKILL = os.path.join(ROOT, "skills", "stillopen")
SCRIPTS = os.path.join(SKILL, "scripts")
CHECKS_DIR = os.path.join(SKILL, "checks")
DEMO = os.path.join(ROOT, "demo")
TESTS = os.path.join(ROOT, "tests")

for folder in (SCRIPTS, DEMO, TESTS):
    if folder not in sys.path:
        sys.path.insert(0, folder)
