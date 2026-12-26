# Fixtures

`repositories/` holds small local repositories that are read as data and never executed. `reports/expected.json` records the expected decision, coverage, job states and findings for each one. The expectations were written by hand from `docs/guides/native-report.md`, and `tests/integration/test_fixtures.py` checks the scanner against them.

| Repository | Case | Decision |
|---|---|---|
| `clean` | Workflow `contents: read` | PASS |
| `broad-workflow` | Workflow `write-all` inherited by two jobs | BLOCK |
| `job-override` | Workflow `write-all`; both jobs override, one with `packages: write` | REVIEW |
| `omitted-default` | No declaration anywhere; `pull_request` trigger | REVIEW (repository default unknown) |
| `malformed-yaml` | Unclosed flow sequence | INCOMPLETE (file failed) |
| `unsupported-context` | Reusable-workflow call; expression-valued permissions | INCOMPLETE (partial) |
| `mixed-jobs` | Resolved jobs, one non-mapping job, and a second file whose `jobs` is not a mapping | INCOMPLETE (partial, with one finding) |
| `no-workflows` | No `.github/workflows` | INCOMPLETE (empty) |
| `empty-map` | Workflow `permissions: {}` (upstream scores it Unknown/Medium) | PASS |
| `empty-jobs` | `jobs: {}` | INCOMPLETE (file failed) |
| `invalid-scope` | `id-token: read` and an unknown scope in two jobs; a third job inherits `contents: read` | INCOMPLETE (partial; third job resolved) |
| `upstream-clean`, `upstream-over-privileged` | Copied verbatim from taudit `tests/fixtures/` (MIT; see `src/prism/blackbox/PROVENANCE.md`) | PASS, BLOCK |
| `verify-fix` | Job-level `write-all`, used for the rerun scenarios | BLOCK |
