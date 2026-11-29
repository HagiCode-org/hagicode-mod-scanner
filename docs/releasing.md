# Releasing

Every release has one lockstep version, the `<Version>` in `Directory.Build.props`. The NuGet tool packages and the `win-x64` and `linux-x64` release assets are all built from it, and a release tag must be `v<Version>`.

## Stable release

1. Set `<Version>` in `Directory.Build.props`.
2. Draft the release. `release-draft.yml` runs on every push to `main` (and on manual dispatch, with an optional `version`). It calls `HagiCode-org/hagi-release-drafter@v0.1.2`, which derives the version from Conventional Commits and creates or updates one draft release `v<version>`. It never publishes. It needs `contents: write` in that job only.
3. Review the draft notes. Push the tag `v<Version>`, for example `v0.1.0`. It must match the draft's tag and point at the commit the draft was created for.
4. `release.yml` then runs in this order:
   - `verify`: the tag must match `^v[0-9]+\.[0-9]+\.[0-9]+$` and `<Version>`; then restore, build and test.
   - `assets`: one job per runtime identifier, `win-x64` and `linux-x64`.
   - `packages`: pack and push both tool packages to nuget.org.
   - `release`: attach the assets and their checksums to the GitHub release.

## Dev channel

Every push to `main` also runs `release.yml` on the dev channel:

- `verify` restores, builds and tests.
- `packages` pushes `<Version>-dev.<run_number>` (for example `0.1.0-dev.42`) to nuget.org.
- The dev channel creates no GitHub release and no runtime-identifier assets.

Dev versions sort below the stable `<Version>`. Each run publishes new, permanent versions to nuget.org. A version can be unlisted there but not deleted. The dev version uses the same `<Version>` as the next stable release, so bump `<Version>` after a stable release if the dev builds should target the following version.

## One-time setup for nuget.org

Before the first publish, the repository owner creates a Trusted Publishing policy on nuget.org for the repository `HagiCode-org/hagicode-mod-scanner` and the workflow file `release.yml`, then sets the repository secret `NUGET_USER`. No long-lived NuGet API key is stored anywhere. Without `NUGET_USER` the `packages` job fails with an explicit message.
