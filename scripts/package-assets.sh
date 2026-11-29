#!/usr/bin/env bash
# Publishes the framework-dependent executables for one runtime identifier and packs the release asset:
#   hagicode-mod-scanner-<rid>-v<version>.tar.gz plus its .sha256
# Used by the release workflow and for local checks. Nothing here bundles a .NET runtime.
# Usage: scripts/package-assets.sh <win-x64|linux-x64> <version> [output-dir]
set -euo pipefail

RID="${1:?usage: package-assets.sh <win-x64|linux-x64> <version> [output-dir]}"
VERSION="${2:?usage: package-assets.sh <win-x64|linux-x64> <version> [output-dir]}"
OUT="${3:-dist}"

case "$RID" in
  win-x64|linux-x64) ;;
  *) echo "unsupported runtime identifier: $RID" >&2; exit 1 ;;
esac

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PROPS="$ROOT/Directory.Build.props"
PROPS_VERSION="$(sed -n 's:.*<Version>\(.*\)</Version>.*:\1:p' "$PROPS" | head -n 1)"
RUNTIME="$(sed -n 's:.*<RuntimeFrameworkVersion>\(.*\)</RuntimeFrameworkVersion>.*:\1:p' "$PROPS" | head -n 1)"
if [ "$PROPS_VERSION" != "$VERSION" ]; then
  echo "version $VERSION differs from <Version> $PROPS_VERSION in Directory.Build.props" >&2
  exit 1
fi

NAME="hagicode-mod-scanner-$RID-v$VERSION"
STAGE="$OUT/$NAME"
rm -rf "$STAGE"
mkdir -p "$STAGE"

publish() {
  dotnet publish "$ROOT/$1" -c Release -r "$RID" -p:RestoreLockedMode=true -o "$STAGE"
}
publish src/SuperDuckyScanner/SuperDuckyScanner.csproj
publish src/SuperDuckyProbe/SuperDuckyProbe.csproj
if [ "$RID" = "win-x64" ]; then
  publish src/SuperDuckyHost/SuperDuckyHost.csproj
fi

node "$ROOT/scripts/write-release-manifest.mjs" "$STAGE" "$VERSION" "$RID" "$RUNTIME"
tar -czf "$OUT/$NAME.tar.gz" -C "$OUT" "$NAME"
(cd "$OUT" && sha256sum "$NAME.tar.gz" > "$NAME.tar.gz.sha256")
echo "packed $OUT/$NAME.tar.gz"
