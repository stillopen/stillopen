"""Absolute paths inside the skill folder."""
import os

SCRIPTS_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKILL_DIR = os.path.dirname(SCRIPTS_DIR)
CHECKS_DIR = os.path.join(SKILL_DIR, "checks")
SCHEMA_PATH = os.path.join(SKILL_DIR, "schema", "findings.schema.json")
REPORT_DIR = os.path.join(SKILL_DIR, "report")
TEMPLATE_PATH = os.path.join(REPORT_DIR, "template.html")
REPORT_STYLES_DIR = os.path.join(REPORT_DIR, "styles")
REPORT_SCRIPTS_DIR = os.path.join(REPORT_DIR, "scripts")
FONTS_DIR = os.path.join(REPORT_DIR, "fonts")
FONTS = (
    ("Geist", "Geist-latin.woff2", "400 700"),
    ("Geist Mono", "GeistMono-latin.woff2", "400 600"),
)
HUNT_DIR = os.path.join(SKILL_DIR, "hunt")
HUNT_RULES_DIR = os.path.join(HUNT_DIR, "rules")
HUNT_DATA_DIR = os.path.join(HUNT_DIR, "data")
HUNT_SCHEMA_PATH = os.path.join(SKILL_DIR, "schema", "hunt.schema.json")
