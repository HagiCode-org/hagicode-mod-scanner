#!/usr/bin/env python3
"""Inherit .NET API rules from Mandiant's capa-rules (Apache-2.0) into rules/built-in-rules.v1.json.

capa-rules describes program capabilities with a rule language richer than the Scanner's. Only the part that
maps without loss is imported: a rule whose whole condition is "any of these .NET APIs" (an `or` of `api: Type::Method`
features). Rules that need several features together, byte patterns, strings, or Windows-only
native APIs are left out and listed in the report.

Imported rules get ids SD-CAPA-NNN, keep their capa name, ATT&CK and MBC identifiers, and carry a `source` block
naming the library, its license and the revision they were read at. They are graded notice or warning by namespace
and are suppressed by every hand-written rule of the same category, so one instruction is reported once.
Re-running with a newer checkout replaces the SD-CAPA rules; ids stay stable by capa rule name.

    git clone --depth 1 https://github.com/mandiant/capa-rules /tmp/capa-rules
    python3 scripts/import-capa-rules.py /tmp/capa-rules
"""
import argparse
import glob
import os
import re
import subprocess
import sys

import yaml

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rulepack  # noqa: E402

SOURCE_NAME = "capa-rules"
SOURCE_LICENSE = "Apache-2.0"
SOURCE_URL = "https://github.com/mandiant/capa-rules"

# capa namespace prefix -> (category, severity). A namespace not listed here is not imported.
POLICY = [
    ("data-manipulation/encryption", "crypto", "notice"),
    ("host-interaction/clipboard", "input-capture", "warning"),
    ("collection/screenshot", "input-capture", "warning"),
    ("host-interaction/hardware/camera", "input-capture", "warning"),
    ("host-interaction/hardware/keyboard", "input-capture", "warning"),
    ("collection/network", "recon", "notice"),
    ("communication/smtp", "network", "warning"),
    ("communication/dns", "network", "notice"),
    ("communication/socket", "network", "notice"),
    ("communication/http", "network", "notice"),
    ("load-code/dotnet", "dynamic-code", "warning"),
    ("host-interaction/process/create", "process", "warning"),
    ("host-interaction/com", "native", "notice"),
    ("host-interaction/memory", "native", "notice"),
    ("persistence", "persistence", "warning"),
    ("anti-analysis", "anti-analysis", "warning"),
]

# Types whose members are emitted once per IL instruction or opcode. A capa rule that lists them reports every
# instruction a dynamic method writes (hundreds per mod); the hand-written SD-DYNLOAD-002 leaves them out for the same
# reason, so the import does too. The rule still matches the call that creates the dynamic method.
PER_INSTRUCTION_TYPES = {"System.Reflection.Emit.ILGenerator"}

TAG_ID = re.compile(r"\[([A-Za-z0-9.]+)\]\s*$")


def policy_for(namespace):
    for prefix, category, severity in POLICY:
        if namespace == prefix or namespace.startswith(prefix + "/"):
            return category, severity
    return None


def alternatives(node, out):
    """Flatten a tree that only uses `or`; return False when anything else appears."""
    if isinstance(node, list):
        return all(alternatives(item, out) for item in node)
    if not isinstance(node, dict):
        return False
    for key, value in node.items():
        if key == "description":
            continue
        if key == "or":
            if not alternatives(value, out):
                return False
        elif key in ("api", "class"):
            out.append((key, value))
        else:
            return False
    return True


def to_matches(features):
    by_type = {}
    for kind, value in features:
        if not isinstance(value, str):
            return None
        if kind == "api":
            if "::" not in value:
                return None  # a native API name, not a .NET member
            type_name, method = value.split("::", 1)
            by_type.setdefault(type_name, set()).add(method)
        else:
            return None  # a whole-class match is too broad: every member of the type would be reported
    matches = []
    for type_name in sorted(by_type):
        if type_name in PER_INSTRUCTION_TYPES:
            continue
        methods = by_type[type_name]
        entry = {"type": type_name}
        if methods:
            entry["methods"] = sorted(methods)
        matches.append(entry)
    return matches


def tags(meta):
    out = []
    for field, prefix in (("att&ck", "attack"), ("mbc", "mbc")):
        for item in meta.get(field, []) or []:
            found = TAG_ID.search(item)
            if found:
                out.append(f"{prefix}:{found.group(1)}")
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("capa_rules", help="path of a capa-rules checkout")
    parser.add_argument("--pack", default=os.path.join(os.path.dirname(__file__), "..", "rules", "built-in-rules.v1.json"))
    args = parser.parse_args()

    revision = subprocess.run(["git", "-C", args.capa_rules, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip() or None
    pack = rulepack.load(args.pack)
    previous = {r["source"]["rule"]: r["id"] for r in pack["rules"] if r.get("source", {}).get("name") == SOURCE_NAME}
    own = [r for r in pack["rules"] if r.get("source", {}).get("name") != SOURCE_NAME]
    own_ids = {}
    for r in own:
        own_ids.setdefault(r["category"], []).append(r["id"])

    converted, skipped = [], {}
    for path in sorted(glob.glob(os.path.join(args.capa_rules, "**", "*.yml"), recursive=True)):
        if "/.github/" in path:
            continue
        try:
            with open(path, encoding="utf-8") as f:
                doc = yaml.safe_load(f)
        except yaml.YAMLError:
            continue
        if not doc or "rule" not in doc:
            continue
        meta, feats = doc["rule"]["meta"], doc["rule"]["features"]
        name, namespace = meta["name"], meta.get("namespace", "")
        if meta.get("lib"):
            continue
        policy = policy_for(namespace)
        if policy is None:
            skipped.setdefault("namespace not imported", []).append(name)
            continue
        flat = []
        if not (isinstance(feats, list) and len(feats) == 1 and "or" in feats[0] and alternatives(feats, flat)):
            skipped.setdefault("needs more than an or of APIs", []).append(name)
            continue
        matches = to_matches(flat)
        if not matches:
            skipped.setdefault("native API names or whole-class matches", []).append(name)
            continue
        category, severity = policy
        converted.append((namespace, name, category, severity, matches, tags(meta)))

    used = set(previous.values())
    counter = 0

    def next_id():
        nonlocal counter
        while True:
            counter += 1
            candidate = f"SD-CAPA-{counter:03d}"
            if candidate not in used:
                used.add(candidate)
                return candidate

    imported = []
    for namespace, name, category, severity, matches, rule_tags in sorted(converted):
        rule_id = previous.get(name) or next_id()
        rule = {
            "id": rule_id,
            "category": category,
            "explanationKey": "scan.rule.capa",
            "kind": "call",
            "severity": severity,
        }
        if rule_tags:
            rule["tags"] = rule_tags
        if own_ids.get(category):
            rule["suppressedBy"] = own_ids[category]
        rule["source"] = {"name": SOURCE_NAME, "license": SOURCE_LICENSE, "url": SOURCE_URL, "revision": revision, "rule": name}
        rule["match"] = matches
        imported.append(rule)

    if len(imported) > 999:
        sys.exit("more than 999 imported rules do not fit the SD-CAPA-NNN id format")
    pack["rules"] = own + sorted(imported, key=lambda r: r["id"])
    rulepack.save(args.pack, pack)

    print(f"capa-rules revision {revision}")
    print(f"imported {len(imported)} rules")
    for reason, names in sorted(skipped.items()):
        print(f"skipped {len(names)}: {reason}")


if __name__ == "__main__":
    main()
