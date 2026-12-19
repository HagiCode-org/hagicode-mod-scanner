# HagiCode Mod Scanner - Agent Configuration

## Root Configuration

Inherits all behavior from `/AGENTS.md` at the monorepo root. Local rules extend or override the root file for this repository.

## Project Context

An offline static scanner for Unity mods, written in C# on .NET 10. It reads PE metadata and IL from disk and reports the capabilities a mod's code can call. It never runs the mod under analysis. Two NuGet tool packages are built from this repository:

- `HagiCode.ModScanner` (command `hagicode-mod-scanner`): Windows and Linux.
- `HagiCode.ModScanner.Host` (command `hagicode-mod-scanner-host`): Windows only; runs the scanner under a restricted token.

The sources were ported from the SuperDucky working tree (see `docs/development.md`, "Source of the port").

## Working Directory

Run commands from the repository root (the folder that holds `HagiCode.ModScanner.slnx`).

## Key Commands

```bash
dotnet restore HagiCode.ModScanner.slnx --locked-mode
dotnet build HagiCode.ModScanner.slnx -c Release --no-restore
dotnet test HagiCode.ModScanner.slnx -c Release --no-build
```

- The Scanner tests need Microsoft.NETCore.App 10.0.15 on the machine.
- The Host isolation tests skip on Linux and skip (not fail) when `SUPERDUCKY_PROBE_DIR`, `SUPERDUCKY_SCANNER_DIR` or `SUPERDUCKY_SNAPSHOT_DIR` is unset.
- The published-Scanner smoke test needs `SUPERDUCKY_SMOKE_SCANNER_DIR` and `SUPERDUCKY_SMOKE_DOTNET_ROOT`. CI sets all of these in `.github/workflows/pull-request.yml`.
- Packing, the per-RID lock files and the release asset script are described in `docs/development.md`.

## Layout

- `src/SuperDuckyScanner/`: the scanner (`Analysis/`, `Protocol/Wire.cs` for the JSON request and report schema, `Rules/RulePack.cs`, `Snippets/`, `Program.cs`) and the per-RID lock files `packages.<rid>.lock.json`.
- `src/SuperDuckyHost/`: the Windows restricted-token host.
- `src/SuperDuckyProbe/`: the test probe for the host; not packed.
- `tests/HagiCode.ModScanner.Tests/`: scanner tests and golden reports (`golden/`).
- `tests/HagiCode.ModScanner.Host.Tests/`: host isolation and path tests.
- `rules/built-in-rules.v1.json`: the built-in rule pack. `scripts/allowlist.py` maintains its allowlist of verified binaries; `scripts/rulepack.py` and `scripts/import-capa-rules.py` handle the rule pack and its capa-rules import.
- `scripts/`: `package-assets.sh` and `write-release-manifest.mjs` (release assets), `tmod-extract.py` (unpacks tModLoader `.tmod` packages).
- `docs/`: `development.md`, `releasing.md`, `rules.md`, `nuget/` (package pages used as each package's README), `research/`.
- `LICENSE` (Apache-2.0), `NOTICE`, `licenses/`: shipped inside the packages. `PORTED-FROM.sha256` lists the hashes of the files ported from SuperDucky.
- `.github/workflows/`: `pull-request.yml` (build and test on win-x64 and linux-x64), `release-draft.yml`, `release.yml`. `.gitea/workflows/sync-main.yml` is the NAS-side sync of `main` to GitHub.

## Agent Guidelines

- The scanner must stay static. Do not add any code path that executes, loads or runs the mod under analysis.
- Findings describe what code can do, not what it does. Keep rule names, descriptions and reports in that evidence-not-verdict wording (see the README, "Scope and limits").
- The release version is one lockstep version for both packages and both release assets, and it comes from the release tag `vX.Y.Z` (see `docs/releasing.md`). Do not store a release version in `Directory.Build.props`; its `<Version>` is only the `0.0.0-local` fallback.
- Warnings are errors (`TreatWarningsAsErrors` in `Directory.Build.props`). Keep the build warning-free.
- After changing a package reference, restore each RID separately with `--force-evaluate` to refresh its lock file, as described in `docs/development.md`. CI restores with `--locked-mode`.
- Run `tmod-extract.py` with `python3 -I`, writing into an empty directory outside the repository.
- Do not regenerate `PORTED-FROM.sha256`; it records the state of the port.
- Do not store NuGet credentials in the repository. Publishing uses nuget.org Trusted Publishing and the `NUGET_USER` secret.
- Commit subjects in the recent history use the `feat(scanner):`, `fix(scanner):` and `chore(release):` prefixes.
- Do not add a push mirror or a `--force` sync to `.gitea/workflows/sync-main.yml`; it fast-forwards only.

## References

- `README.md`: what the scanner reports and its limits.
- `docs/development.md`: layout, build and test, packing.
- `docs/releasing.md`: stable release and dev channel.
- `docs/rules.md`: the rule pack.
