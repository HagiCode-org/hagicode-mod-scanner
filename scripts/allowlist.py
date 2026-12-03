#!/usr/bin/env python3
"""Maintain the allowlist of verified binaries in rules/built-in-rules.v1.json.

An allowlist entry says: this exact file (SHA-256) is an unmodified build from its publisher, so the Scanner reports
it as one known component instead of reading it again. Trust always comes from a checked origin, never from how
often a file appears in downloaded mods.

    allowlist.py check                                   validate the block and print a summary
    allowlist.py list                                    one line per entry
    allowlist.py add FILE --name N --origin O --reason R [--version V] [--report-as SD-PAYLOAD-002]
    allowlist.py candidates DIR... [--min-mods 3] [--nuget PKG ...] [--apply]
    allowlist.py add-nuget PKG [--file NAME ...] [--min-version V] [--apply]

`candidates` hashes every .dll under each DIR (a Workshop content folder: one sub-folder per mod), lists the hashes
that are not on the allowlist yet and, with --nuget, checks them against the official NuGet packages. Only matches
found there are added by --apply; everything else needs a human to find its origin and use `add`.
`add-nuget` adds every official build of the named files, so builds that no mod ships yet are already covered.

The script edits the `allowlist` block only, which must be the last key of the pack. After changing the allowlist,
raise `ruleSetVersion` in the pack and in tests/HagiCode.ModScanner.Tests/RulePackTests.cs, then run the tests.
Standard library only; the network is used only by --nuget and add-nuget, with a cache under ~/.cache.
"""
import argparse
import datetime
import hashlib
import io
import json
import os
import re
import sys
import time
import urllib.request
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_PACK = os.path.join(ROOT, "rules", "built-in-rules.v1.json")
MARKER = '  "allowlist": ['
# Bundled patch frameworks stay reported (once) so each game's own verdict on them is kept.
FRAMEWORK_NAME = re.compile(r"^(0Harmony|MonoMod(\..+)?|Mono\.Cecil(\..+)?)$")
FRAMEWORK_RULE = "SD-PAYLOAD-002"
KEYS = ["id", "sha256", "name", "version", "origin", "reason", "added", "reportAs"]
NUGET = "https://api.nuget.org/v3-flatcontainer"


def load_pack(path):
    text = open(path, encoding="utf-8").read()
    index = text.find(MARKER)
    if index < 0:
        sys.exit(f'{path}: no "allowlist" block; it must be the last key, starting with {MARKER!r}')
    pack = json.loads(text)
    if list(pack)[-1] != "allowlist":
        sys.exit(f'{path}: "allowlist" must be the last key of the pack')
    return text[:index], pack, {r["id"] for r in pack["rules"]}


def write_pack(path, head, entries):
    entries = sorted(entries, key=lambda e: (e["name"].lower(), e.get("version", ""), e["sha256"]))
    lines = []
    for entry in entries:
        ordered = {k: entry[k] for k in KEYS if k in entry}
        lines.append("    " + json.dumps(ordered, ensure_ascii=False, separators=(", ", ": ")))
    body = ",\n".join(lines)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(head + MARKER + ("\n" + body + "\n  " if body else "") + "]\n}\n")


def check_entries(entries, rule_ids):
    problems, seen = [], set()
    for e in entries:
        sha = e.get("sha256", "")
        if not re.fullmatch(r"[0-9a-f]{64}", sha):
            problems.append(f"{e.get('id')}: sha256 must be 64 lowercase hex digits")
            continue
        if e.get("id") != "AL-" + sha[:12].upper():
            problems.append(f"{e.get('id')}: id must be AL-{sha[:12].upper()}")
        if sha in seen:
            problems.append(f"{e.get('id')}: duplicate sha256")
        seen.add(sha)
        for key in ("name", "origin", "reason"):
            if not str(e.get(key, "")).strip():
                problems.append(f"{e.get('id')}: {key} is empty")
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", e.get("added", "")):
            problems.append(f"{e.get('id')}: added must be yyyy-mm-dd")
        if "reportAs" in e and e["reportAs"] not in rule_ids:
            problems.append(f"{e.get('id')}: reportAs names unknown rule {e['reportAs']}")
    return problems


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def make_entry(sha, name, version, origin, reason, report_as):
    entry = {"id": "AL-" + sha[:12].upper(), "sha256": sha, "name": name}
    if version:
        entry["version"] = version
    entry.update({"origin": origin, "reason": reason, "added": datetime.date.today().isoformat()})
    if report_as:
        entry["reportAs"] = report_as
    return entry


def default_report_as(name):
    return FRAMEWORK_RULE if FRAMEWORK_NAME.match(name) else None


# ---------------------------------------------------------------- NuGet

def http_get(url):
    last = None
    for attempt in range(5):
        try:
            return urllib.request.urlopen(url, timeout=60).read()
        except Exception as ex:  # the network here is not always up
            last = ex
            time.sleep(2 * (attempt + 1))
    raise RuntimeError(f"{url}: {last}")


def version_key(v):
    return [int(x) if x.isdigit() else 0 for x in re.split(r"[.]", v)]


def nuget_hashes(package, cache, min_version=None):
    """sha256 -> list of (version, path inside the package) for every stable version's lib/ DLLs."""
    package = package.lower()
    folder = os.path.join(cache, package)
    os.makedirs(folder, exist_ok=True)
    try:
        index = json.loads(http_get(f"{NUGET}/{package}/index.json"))["versions"]
    except RuntimeError as ex:
        print(f"warning: version list unavailable, using the cache only ({ex})", file=sys.stderr)
        index = [f[:-5] for f in os.listdir(folder) if f.endswith(".json")]
    versions = [v for v in index if "-" not in v and (min_version is None or version_key(v) >= version_key(min_version))]
    out = {}
    for version in versions:
        cached = os.path.join(folder, version + ".json")
        if os.path.exists(cached):
            files = json.load(open(cached))
        else:
            try:
                blob = http_get(f"{NUGET}/{package}/{version}/{package}.{version}.nupkg")
            except RuntimeError as ex:
                print(f"warning: skipped {package} {version}: {ex}", file=sys.stderr)
                continue
            with zipfile.ZipFile(io.BytesIO(blob)) as z:
                files = {n: hashlib.sha256(z.read(n)).hexdigest() for n in z.namelist() if n.lower().startswith("lib/") and n.lower().endswith(".dll")}
            json.dump(files, open(cached, "w"))
        for path, sha in files.items():
            out.setdefault(sha, []).append((version, path))
    return out


# ---------------------------------------------------------------- commands

def cmd_check(args):
    head, pack, rule_ids = load_pack(args.pack)
    problems = check_entries(pack["allowlist"], rule_ids)
    for p in problems:
        print("error:", p)
    print(f"{len(pack['allowlist'])} allowlist entries, {len(problems)} problems")
    return 1 if problems else 0


def cmd_list(args):
    _, pack, _ = load_pack(args.pack)
    for e in pack["allowlist"]:
        print(e["id"], e["name"], e.get("version", "-"), e.get("reportAs", "silent"), e["origin"])
    return 0


def cmd_add(args):
    head, pack, rule_ids = load_pack(args.pack)
    sha = sha256_file(args.file)
    entries = pack["allowlist"]
    if any(e["sha256"] == sha for e in entries):
        sys.exit(f"{args.file} is already on the allowlist")
    report_as = args.report_as if args.report_as is not None else default_report_as(args.name)
    entries.append(make_entry(sha, args.name, args.version, args.origin, args.reason, report_as or None))
    problems = check_entries(entries, rule_ids)
    if problems:
        sys.exit("\n".join(problems))
    write_pack(args.pack, head, entries)
    print("added", entries[-1]["id"], args.name)
    return 0


def add_verified(args, matches, source_label):
    head, pack, rule_ids = load_pack(args.pack)
    entries = pack["allowlist"]
    known = {e["sha256"] for e in entries}
    added = 0
    for sha, (name, version, path, package) in matches.items():
        if sha in known:
            continue
        entries.append(make_entry(
            sha, name, version, f"nuget:{package}/{version}/{path}",
            "Byte-identical to the official NuGet package build; checked by allowlist.py " + source_label,
            default_report_as(name)))
        added += 1
    problems = check_entries(entries, rule_ids)
    if problems:
        sys.exit("\n".join(problems))
    write_pack(args.pack, head, entries)
    print(f"added {added} entries")


def cmd_candidates(args):
    _, pack, _ = load_pack(args.pack)
    allowed = {e["sha256"] for e in pack["allowlist"]}
    seen = {}
    for base in args.dirs:
        for mod in sorted(os.listdir(base)):
            mod_dir = os.path.join(base, mod)
            for dirpath, _, files in os.walk(mod_dir):
                for name in files:
                    if name.lower().endswith(".dll"):
                        sha = sha256_file(os.path.join(dirpath, name))
                        if sha not in allowed:
                            slot = seen.setdefault(sha, {"names": set(), "mods": set()})
                            slot["names"].add(name)
                            slot["mods"].add(mod)
    official = {}
    for package in args.nuget or []:
        for sha, where in nuget_hashes(package, args.cache).items():
            official.setdefault(sha, (package, where))
    verified, unverified = {}, []
    for sha, slot in sorted(seen.items(), key=lambda kv: -len(kv[1]["mods"])):
        if len(slot["mods"]) < args.min_mods:
            continue
        if sha in official:
            package, where = official[sha]
            version, path = sorted(where, key=lambda w: version_key(w[0]))[0]
            name = os.path.splitext(os.path.basename(path))[0]
            verified[sha] = (name, version, path, package)
            print(f"verified    {sha[:12]} {len(slot['mods']):4d} mods  {package} {version} {path}")
        else:
            unverified.append((sha, slot))
    for sha, slot in unverified:
        print(f"unverified  {sha[:12]} {len(slot['mods']):4d} mods  {', '.join(sorted(slot['names']))[:80]}")
    print(f"{len(verified)} verified against NuGet, {len(unverified)} without a checked origin")
    if args.apply and verified:
        add_verified(args, verified, "candidates")
    elif verified:
        print("run again with --apply to add the verified ones")
    return 0


def cmd_add_nuget(args):
    names = {n.lower() for n in args.file or []}
    matches = {}
    for sha, where in nuget_hashes(args.package, args.cache, args.min_version).items():
        for version, path in where:
            base = os.path.basename(path)
            if names and base.lower() not in names:
                continue
            current = matches.get(sha)
            if current is None or version_key(version) < version_key(current[1]):
                matches[sha] = (os.path.splitext(base)[0], version, path, args.package)
    print(f"{len(matches)} official builds match")
    if args.apply:
        add_verified(args, matches, "add-nuget")
    else:
        print("run again with --apply to add them")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--pack", default=DEFAULT_PACK)
    parser.add_argument("--cache", default=os.path.expanduser("~/.cache/hagicode-mod-scanner/nuget"))
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("check").set_defaults(run=cmd_check)
    sub.add_parser("list").set_defaults(run=cmd_list)
    p = sub.add_parser("add")
    p.add_argument("file")
    p.add_argument("--name", required=True)
    p.add_argument("--version")
    p.add_argument("--origin", required=True, help="where the digest was checked, e.g. a release URL or package path")
    p.add_argument("--reason", required=True)
    p.add_argument("--report-as", help="rule id that keeps reporting the component once; '' for silent; default by name")
    p.set_defaults(run=cmd_add)
    p = sub.add_parser("candidates")
    p.add_argument("dirs", nargs="+")
    p.add_argument("--min-mods", type=int, default=3)
    p.add_argument("--nuget", action="append")
    p.add_argument("--apply", action="store_true")
    p.set_defaults(run=cmd_candidates)
    p = sub.add_parser("add-nuget")
    p.add_argument("package")
    p.add_argument("--file", action="append")
    p.add_argument("--min-version")
    p.add_argument("--apply", action="store_true")
    p.set_defaults(run=cmd_add_nuget)
    args = parser.parse_args()
    sys.exit(args.run(args))


if __name__ == "__main__":
    main()
