# Development

This page covers the repository layout, how to build and test the code, and how to pack the release assets and the NuGet tool packages. For how releases are cut and published, see [releasing.md](releasing.md).

## Layout

```
HagiCode.ModScanner.slnx
Directory.Build.props        fallback <Version> (release version comes from the tag), net10.0, runtime pin 10.0.15, warnings as errors
Directory.Build.targets      roll-forward Disable for executables, package metadata, icon, package page, rules/licenses/refs staging
global.json                  SDK 10.0.402 (latestPatch)
assets/                      package icon (icon.png, 128x128) and the README banner (banner.png)
docs/                        this page, releasing.md, and the nuget/ package pages
src/SuperDuckyScanner/       the Scanner (Analysis, Protocol, Rules, Snippets, Program.cs); per-RID lock files
src/SuperDuckyHost/          the Windows restricted-token host (Isolation, Native, Paths, Program.cs)
src/SuperDuckyProbe/         the test probe for the host (not packed)
tests/HagiCode.ModScanner.Tests/           scanner tests and golden reports (golden/)
tests/HagiCode.ModScanner.Host.Tests/      host isolation and path tests (Windows-only checks)
rules/built-in-rules.v1.json               the built-in rule pack
licenses/ICSharpCode.Decompiler.txt        third-party notice
scripts/package-assets.sh                  publishes one RID and packs its release asset
scripts/write-release-manifest.mjs         writes release-manifest.json
scripts/allowlist.py                       maintains the allowlist of verified binaries in the rule pack
scripts/tmod-extract.py                    unpacks the .dll files of a tModLoader .tmod (or lists its entries)
.github/workflows/pull-request.yml         build and test on Windows and Linux
.github/workflows/release-draft.yml        drafts the GitHub release on pushes to main
.github/workflows/release.yml              tag guard, assets, NuGet, GitHub release
PORTED-FROM.sha256                         SHA-256 of every file ported from SuperDucky
```

## Build and test

```bash
dotnet restore HagiCode.ModScanner.slnx --locked-mode
dotnet build HagiCode.ModScanner.slnx -c Release --no-restore
dotnet test HagiCode.ModScanner.slnx -c Release --no-build
```

The Scanner tests need Microsoft.NETCore.App 10.0.15 on the machine (the test host runs on the pinned runtime). The Host isolation tests skip on Linux and run on Windows. They skip rather than fail when `SUPERDUCKY_PROBE_DIR`, `SUPERDUCKY_SCANNER_DIR` or `SUPERDUCKY_SNAPSHOT_DIR` is unset. The published-Scanner smoke test needs `SUPERDUCKY_SMOKE_SCANNER_DIR` (a publish folder) and `SUPERDUCKY_SMOKE_DOTNET_ROOT` (a dotnet root with 10.0.15). CI sets all of them.

## Unpacking tModLoader mods

A tModLoader `.tmod` package is a zip-like file the Scanner cannot read directly. `scripts/tmod-extract.py` (standard library only) writes its `.dll` entries into a new or empty directory, so the Scanner can analyze them as a discovered scope. Entry paths are checked first, and nothing in the package is run:

```bash
python3 -I scripts/tmod-extract.py --list <mod>.tmod              # every entry: stored size, size, kind, path
python3 -I scripts/tmod-extract.py <mod>.tmod <empty-dir>         # write the .dll entries under <empty-dir>
```

Run it with `-I`, and keep the extracted files outside the repository. A package with an unsafe `.dll` path, a truncated entry or a deflate stream that does not match its size exits with status 2 and leaves no files behind.

## Release assets

Publish and pack the release assets for one runtime identifier (`win-x64` or `linux-x64`):

```bash
scripts/package-assets.sh linux-x64 0.1.0 dist
```

Each asset is `hagicode-mod-scanner-<rid>-v<version>.tar.gz`, with a `.sha256` file and a `release-manifest.json`.

## NuGet tool packages

Pack the two tool packages:

```bash
dotnet pack src/SuperDuckyScanner/SuperDuckyScanner.csproj -c Release -o nupkg
dotnet pack src/SuperDuckyHost/SuperDuckyHost.csproj -c Release -o nupkg
```

Each package takes its `README.md` from its own page under `docs/nuget/` (set by `PackageReadmeSource` in the project file), packs `assets/icon.png` as the package icon, and packs `LICENSE` and `NOTICE`. The page is always named `README.md` inside the package. To check what a package contains, list it with `unzip -l nupkg/<id>.<version>.nupkg`.

## Per-RID lock files

Restore the per-RID lock files after changing a package reference. Restore one RID at a time, because each lock file path depends on the RID:

```bash
dotnet restore src/SuperDuckyScanner/SuperDuckyScanner.csproj -r linux-x64 --force-evaluate
dotnet restore src/SuperDuckyScanner/SuperDuckyScanner.csproj -r win-x64 --force-evaluate
```

## Source of the port

The Scanner was ported from the SuperDucky working tree, not from a commit: at the time of the port, SuperDucky `HEAD` was `25690efb`, and the scanner sources, the two per-RID lock files, `scanner/licenses/` and `FileAccessSession.cs` were not yet committed there. `PORTED-FROM.sha256` lists the SHA-256 of every ported file as it was at that point. Verify a copy by running `sha256sum -c` from the SuperDucky `scanner/` folder. The full SuperDucky commit SHA that the port came from is still to be recorded here once those files are committed there.
