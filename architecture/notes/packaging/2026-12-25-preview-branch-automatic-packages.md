# Automatic Preview packages on the preview branch

## Status

Requested on 2026-12-25 and recorded as the current Preview workflow policy.

## Context

Automatic Preview packaging was previously limited to filtered `main` pushes and
explicit manual dispatch so pull-request checks would not compete with package
builds for hosted macOS runners (see
[2026-09-23-pr-checks-without-preview-packages.md](2026-09-23-pr-checks-without-preview-packages.md)).
The `preview` branch is a separate integration branch rather than a PR check, so
building development Preview packages there does not reintroduce that contention.
The request is to let pushes to `preview` produce Preview packages with the same
trigger policy as `main`.

## Evidence

- `.github/workflows/preview-packages.yml` uses `preview_macos_matrix(event_name)`
  from `scripts/ci_plan.py`, which builds Apple Silicon only for `push` events
  and adds Intel macOS only for `workflow_dispatch`.
- For `push` events the workflow resolves `preview_id` from the run/attempt
  numbers, validates packages with `--development-check`, names the artifact
  `development-Pebrel-v<version>-preview.<id>` with 14-day retention, and skips
  the `publish` job unless `workflow_dispatch` requests publication.
- `scripts/tests/test_ci_native_tests.py` asserts the exact trigger set, branch
  list, push notes mode, absence of the Intel runner on push, and the explicit
  dispatch gate for public prereleases.

## Decision

Add `preview` to the `push.branches` list of `preview-packages.yml` →
`[main, preview]`, keeping the existing `paths` filter, conformance jobs,
development asset validation, artifact retention and publication gate unchanged.
Pull requests still run only `Full native tests`; public Preview prereleases
still require an explicit dispatch with `publish=true` and reviewed notes.
Update the CI contract test and `CONTRIBUTING.md` to describe the new branch.

## Rejected alternatives

- Removing the `paths` filter for `preview` so every commit builds packages:
  repeats expensive Linux/macOS builds when package inputs did not change. The
  requester chose to keep the `main` filter behavior.
- Restoring the `pull_request` trigger: reintroduces runner contention with
  required checks documented in the 2026-09-23 decision.
- Publishing a public prerelease on `preview` pushes: would bypass reviewed
  release notes, explicit `preview_id` and the manual publication gate.

## Consequences

Pushes to `preview` that touch package inputs now produce development Preview
artifacts in Actions, validated by the same Linux, macOS and Windows conformance
jobs as `main`, without creating public GitHub Releases. The concurrency group
`preview-${{ github.ref }}` keeps `main` and `preview` runs independent.

## Validation

`python -m unittest scripts.tests.test_ci_native_tests` passes with the updated
exact branch assertion while retaining the PR-exclusion and manual-publication
regressions. No live GitHub Actions run was executed in this workspace.

## Supersedes

[2026-09-23-pr-checks-without-preview-packages.md](2026-09-23-pr-checks-without-preview-packages.md)
only for its `main`-only automatic push scope; its PR exclusion and explicit
publication rules remain in force.

## Revisit when

Runner contention on `preview` becomes significant, or maintainers approve
per-PR artifacts with a bounded platform selection and separate runner budget.
