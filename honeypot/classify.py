"""Label what an attacker is doing.

INPUT:  a command, e.g. "cat /etc/shadow"
OUTPUT: a list of matching rules, e.g. [{"stage": "Steal logins", "id": "T1003.008", ...}]

The rules live in web/rules.json. The T-numbers are MITRE ATT&CK technique IDs,
the shared vocabulary security teams use. To add a rule, edit that file.
"""
import json
import re
from .shell import WEB

RULES = json.loads((WEB / "rules.json").read_text(encoding="utf-8"))


def classify(command):
    return [{k: r[k] for k in ("stage", "id", "name", "why")}
            for r in RULES["rules"] if re.search(r["re"], command, re.I)]
