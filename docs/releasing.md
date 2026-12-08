# Releasing

Every release has one lockstep version, and it comes from the release tag `vX.Y.Z`. No version is stored in the repository: `release.yml` strips the `v` and passes the result as `-p:Version=...`. The NuGet tool packages and the `win-x64` and `linux-x64` release assets are all built from it. `Directory.Build.props` only holds the fallback `0.0.0-local` that local builds report.

## Stable release

1. Draft the release. `release-draft.yml` runs on every push to `main` (and on manual dispatch, with an optional `version`). It calls `HagiCode-org/hagi-release-drafter@v0.1.2`, which derives the version from Conventional Commits and creates or updates one draft release `v<version>`. It never publishes. It needs `contents: write` in that job only.
2. Review the draft notes. Push the tag `v<version>`, for example `v0.1.0`. It must match the draft's tag and point at the commit the draft was created for. There is no file to edit first.
3. `release.yml` then runs in this order:
   - `verify`: the tag must match `^v[0-9]+\.[0-9]+\.[0-9]+$`; then restore, build and test.
   - `assets`: one job per runtime identifier, `win-x64` and `linux-x64`.
   - `packages`: pack and push both tool packages to nuget.org.
   - `release`: attach the assets and their checksums to the GitHub release.

## Dev channel

Every push to `main` also runs `release.yml` on the dev channel:

- `verify` restores, builds and tests.
- `packages` pushes `X.Y.(Z+1)-dev.<run_number>` to nuget.org, where `vX.Y.Z` is the latest stable tag (for example `0.9.2-dev.42` after `v0.9.1`). With no stable tag yet it uses `0.0.1-dev.<run_number>`.
- The dev channel creates no GitHub release and no runtime-identifier assets.

A dev version sorts above the latest stable tag and below the next patch release. A release of a new minor or major version (for example `v0.10.0`) simply makes its tag the new base for later dev versions. Each run publishes new, permanent versions to nuget.org. A version can be unlisted there but not deleted.

## One-time setup for nuget.org

Before the first publish, the repository owner creates a Trusted Publishing policy on nuget.org for the repository `HagiCode-org/hagicode-mod-scanner` and the workflow file `release.yml`, then sets the repository secret `NUGET_USER`. No long-lived NuGet API key is stored anywhere. Without `NUGET_USER` the `packages` job fails with an explicit message.
