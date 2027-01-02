# Automatic Preview packages on the preview branch

## Status

Requested on 2026-12-25 and recorded as the current Preview workflow policy.
Revised on 2026-12-31: every push to `preview` builds Preview packages, while
`main` keeps its package-input filter. Revised on 2027-01-02: `preview` pushes
skip macOS packaging; `main` pushes and manual dispatch still build macOS.

## Context

Automatic Preview packaging was previously limited to filtered `main` pushes and
explicit manual dispatch so pull-request checks would not compete with package
builds for hosted macOS runners (see
[2026-09-23-pr-checks-without-preview-packages.md](2026-09-23-pr-checks-without-preview-packages.md)).
The `preview` branch is a separate integration branch rather than a PR check, so
building development Preview packages there does not reintroduce that contention.
The initial request was to let pushes to `preview` produce Preview packages
with the same trigger policy as `main`. That path filter was shared by both
branches, so a push to `preview` that only changed application code (for
example SSH authentication) produced no Preview package. The 2026-12-31 request
is for every `preview` push to build a Preview package.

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
`[main, preview]` (2026-12-25). Remove the shared `paths` filter from the push
trigger and add a lightweight `scope` job: it always selects packaging for
`preview` pushes and non-push events, and for `main` pushes selects packaging
only when `preview_push_builds_packages()` in `scripts/ci_plan.py` matches the
changed files against the former package-input patterns. `prepare` (and thus
all package jobs) runs only when `scope` selects it. Conformance jobs,
development asset validation, artifact retention and the publication gate stay
unchanged. Pull requests still run only `Full native tests`; public Preview
prereleases still require an explicit dispatch with `publish=true` and reviewed
notes. Update the CI contract tests and `CONTRIBUTING.md`.

## Rejected alternatives

- Sharing one `paths` filter for `main` and `preview`: cheaper, but skips
  Preview artifacts for code-only `preview` commits, which the 2026-12-31
  request rejected.
- Waiting for hosted macOS arm64 runners on `preview` pushes: two consecutive
  runs failed with "The job was not acquired by Runner of type hosted even
  after multiple attempts", blocking the aggregate job and all package
  artifacts; the 2027-01-02 request is to keep `preview` packages flowing
  without macOS.
- Skipping macOS by weakening stable-release validation: `--skip-macos` is
  rejected outside non-publishing development checks and outside `preview`
  pushes, so `main` and published previews keep full macOS coverage.
- Removing the `paths` filter for both branches: repeats expensive Linux/macOS
  builds on `main` when package inputs did not change; the scoped decision
  keeps `main` filtered.
- Splitting into a separate workflow for `preview` pushes: duplicates the
  package/conformance graph and concurrency groups; a gating job keeps one
  workflow.
- Restoring the `pull_request` trigger: reintroduces runner contention with
  required checks documented in the 2026-09-23 decision.
- Publishing a public prerelease on `preview` pushes: would bypass reviewed
  release notes, explicit `preview_id` and the manual publication gate.

## Consequences

Every push to `preview` or `release` produces development Preview artifacts in Actions
without creating public GitHub Releases; `main` still builds only when package
inputs change. `main` keeps the Linux, macOS and Windows conformance coverage.
`preview` and `release` pushes skip the macOS job via a job-level `if`, with
`--skip-macos` in `preview_release.py` dropping macOS reports, LaunchServices
smoke tests and DMGs from the development check. On `release` pushes the
Windows job additionally runs `package-release.ps1` and `build-installer.ps1`,
and `--include-windows` adds the Windows ZIP and setup executable to the
verified manifest. Manual dispatch still builds both macOS
architectures. The `scope` job adds a short ubuntu job to every automatic run
(and a skipped prepare on filtered `main` pushes). The concurrency group
`preview-${{ github.ref }}` keeps `main` and `preview` runs independent.

## Validation

`python -m unittest scripts.tests.test_ci_native_tests` covers the trigger
contract, `scripts/tests/test_ci_plan.py` covers
`preview_push_builds_packages` and the branch-aware macOS matrix, and
`scripts/tests/test_preview_release.py` covers `--skip-macos` and
`--include-windows` for evidence, assets and the preview/release-push-only CLI
gates. No live GitHub Actions run was
executed in this workspace.

## Supersedes

[2026-09-23-pr-checks-without-preview-packages.md](2026-09-23-pr-checks-without-preview-packages.md)
only for its `main`-only automatic push scope; its PR exclusion and explicit
publication rules remain in force.

## Revisit when

Runner contention on `preview` becomes significant, or maintainers approve
per-PR artifacts with a bounded platform selection and separate runner budget.
