"""Read and write rules/built-in-rules.v1.json in the layout the file already uses.

One rule per block, one key per line, short lists inline, one match entry per line. Shared by the
rule-library importer so a regenerated pack diffs cleanly.
"""
import json
import os


def _inline(value):
    """Compact JSON with spaces inside braces and brackets, like the hand-written entries."""
    if isinstance(value, dict):
        if not value:
            return "{}"
        return "{ " + ", ".join(f"{json.dumps(k)}: {_inline(v)}" for k, v in value.items()) + " }"
    if isinstance(value, list):
        if not value:
            return "[]"
        return "[ " + ", ".join(_inline(v) for v in value) + " ]"
    return json.dumps(value, ensure_ascii=False)


def _rule(rule, indent="    "):
    inner = indent + "  "
    lines = []
    for key, value in rule.items():
        if key == "match" and value:
            body = ",\n".join(inner + "  " + _inline(m) for m in value)
            lines.append(f'{inner}"match": [\n{body}\n{inner}]')
        else:
            lines.append(f"{inner}{json.dumps(key)}: {_inline(value)}")
    return indent + "{\n" + ",\n".join(lines) + "\n" + indent + "}"


ALLOWLIST_MARKER = '  "allowlist": ['


def dumps(pack, tail=None):
    """`tail` is the text of the allowlist block, from its marker to the end of the file. The allowlist is kept as it is
    (scripts/allowlist.py owns it), so regenerating the rules never drops it."""
    parts = ["{\n", f'  "schemaVersion": {pack["schemaVersion"]},\n', f'  "ruleSetVersion": {json.dumps(pack["ruleSetVersion"])},\n']
    parts.append('  "rules": [\n' + ",\n".join(_rule(r) for r in pack["rules"]) + "\n  ],\n")
    mappings = pack["capabilityMappings"]
    games = []
    for game, per_rule in mappings.items():
        if per_rule:
            body = ",\n".join(f"      {json.dumps(k)}: {json.dumps(v)}" for k, v in per_rule.items())
            games.append(f"    {json.dumps(game)}: {{\n{body}\n    }}")
        else:
            games.append(f"    {json.dumps(game)}: {{}}")
    parts.append('  "capabilityMappings": {\n' + ",\n".join(games) + "\n  },\n")
    parts.append(f'  "trustedReferencePrefixes": {_inline(pack["trustedReferencePrefixes"])}')
    if "knownLibraryReferences" in pack:
        parts.append(f',\n  "knownLibraryReferences": {_inline(pack["knownLibraryReferences"])}')
    parts.append(",\n" + tail if tail else "\n}\n")
    return "".join(parts)


def load(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def save(path, pack):
    tail = None
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            text = f.read()
        at = text.find(ALLOWLIST_MARKER)
        if at >= 0:
            tail = text[at:]
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(dumps(pack, tail))
