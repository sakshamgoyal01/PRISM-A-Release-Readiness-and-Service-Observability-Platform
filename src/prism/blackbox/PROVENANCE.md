# BLACKBOX provenance

| Item | Value |
|---|---|
| Upstream | https://github.com/0ryant/taudit |
| Commit | `bb7ae189ffdeb387f55f633ce67b6ef01e817c28` |
| License at that commit | MIT, Copyright (c) 2026 Ryan Tilcock (`LICENSE`; workspace `Cargo.toml` `license = "MIT"`) |
| Notice | Reproduced in `prism/THIRD_PARTY_NOTICES.md`, shipped in the wheel |
| Form | Python port. No Rust source or binary is shipped, and no taudit executable is called. |

## Why a port rather than the upstream Rust

At this commit, `taudit-core` depends on five `axiom-*` crates from `github.com/0ryant/axiom-doctrine-rs`. That repository is not publicly reachable (HTTP 404), so the pinned workspace cannot build as published. B1 also excluded those crates. In addition, `serde_yaml` deserialization discards source positions, which Phase 1 requires for every result. A pure-Python port keeps the behavior below, adds locations, and installs as a platform-independent wheel.

Upstream behavior is still exercised directly. `tools/taudit-oracle/build.sh` copies `taudit-api`, `taudit-core` and `taudit-parse-gha` into a scratch workspace and removes only `axiom_conformance.rs`, which signs receipts and is unused by parsing or rules. It then runs the upstream unit tests (74 parser, 429 core, all passing) and builds a small oracle that `tests/integration/test_reference_differential.py` compares with PRISM on every fixture.

## Incorporated logic

| PRISM file | Upstream source (at the commit above) | What was taken | Local modifications |
|---|---|---|---|
| `blackbox/gha.py` `parse_declaration`, `Declaration` | `crates/taudit-parse-gha/src/lib.rs` 1474–1489, 1635–1644 (`Permissions` enum and `Display`) | `permissions` is a string or a scope map; maps render sorted as `{ a: read, b: write }` | Per-scope source lines. Strings other than `write-all`/`read-all`, run-time expressions, null values, scope names outside GitHub's documented table and levels that table does not allow for the scope (for example `id-token: read`) are rejected as unsupported instead of passed through. |
| `blackbox/gha.py` `parse_workflow` | same file 19–47 (document handling, missing workflow block marker), 124–159 (workflow token, implicit unknown token), 189–210 (job override), 212–220 (reusable workflow marks partial) | Precedence: job block, then workflow block, then implicit unknown default. Reusable-workflow jobs and multiple YAML documents mark the result partial. | PyYAML node composition instead of serde, with a line on every node. Each job carries an explicit state (`resolved`, `default-unknown`, `unsupported`). A non-mapping job, duplicate keys or merge keys make only that job unsupported. Trigger-dependent run-time limits are recorded as unknowns. |
| `blackbox/rules.py` | `crates/taudit-core/src/rules.rs` 289–397 (`over_privileged_identity`, GitHub Actions branch) and 11111–11168 (`no_workflow_level_permissions_block`) | Flag broad declared grants; flag absent declarations | Findings are per affected job, anchored on the supplying declaration's line. Rule IDs, priorities and wording are PRISM's own. |
| `contracts/report.py` `finding_key` | `crates/taudit-core/src/finding.rs` 480–540 (fingerprint v3 contract) | Identity hashes rule, normalized path and a stable anchor, and excludes line and message | Independent implementation: SHA-256, 128-bit truncation, anchor `job=<id>[;scope=<scope>]`. |
| `tests/unit/test_gha_upstream_parity.py` | `crates/taudit-parse-gha/src/lib.rs` tests 1820–1834, 2107–2140, 2287–2322, 2375–2433, 3254–3290, 3885–3917; `crates/taudit-core/src/rules.rs` tests `broad_identity_scope_flagged_as_high`, `constrained_identity_scope_not_flagged`, `unknown_identity_scope_flagged_as_medium` | Test inputs and expectations, restated as job resolutions and findings | Each test names its upstream test. |
| `fixtures/repositories/upstream-clean/.github/workflows/ci.yml` | `tests/fixtures/clean.yml` (sha256 `987ad3d7…d487a4`) | Copied verbatim | None |
| `fixtures/repositories/upstream-over-privileged/.github/workflows/deploy.yml` | `tests/fixtures/over-privileged.yml` (sha256 `80e8872c…99d5ba`) | Copied verbatim | None |

## Intentional differences from upstream

Each difference is asserted in `tests/unit/test_gha_upstream_parity.py` (class `IntentionalDifferences`) and, where the oracle can express it, by `tests/integration/test_reference_differential.py`, which compares the oracle's finding category and severity for every token identity.

1. **`permissions: {}` grants nothing.** The pinned parser's `Display` renders an empty scope map as `"{  }"` (two spaces), which `IdentityScope::from_permissions` (`crates/taudit-api/src/lib.rs` 1301–1313) does not recognize, so the token is Unknown and `over_privileged_identity` reports it at medium severity (fixture `empty-map`). PRISM resolves each scope; `{}` sets every scope to none and produces no finding.
2. **Repository default is unknown, not broad.** Upstream's `no_workflow_level_permissions_block` message asserts the default is `contents: write, packages: write, …`. The actual default is a repository or organization setting that is not in the repository, so PRISM reports it as unknown.
3. **One finding per affected job.** Upstream emits one finding per token identity. A workflow-level grant inherited by two jobs is one upstream finding and two PRISM findings, both pointing at the same declaration line.
4. **Write scopes are medium, `write-all` is high.** Upstream treats any `write` as Broad/High. PRISM separates `write-all` (high, decision BLOCK) from individual write scopes (medium, decision REVIEW). The differential test checks that the set of flagged jobs matches.
5. **Expressions are coverage gaps.** Upstream records `permissions: ${{ … }}` as an Unknown identity with a medium finding and calls the graph complete. PRISM marks the job unsupported and the file partial, with no finding.
6. **Partial files instead of whole-file failure.** Upstream rejects a file when any job is not a mapping. PRISM keeps the jobs it understood and marks the others unsupported.
7. **A workflow without jobs fails the check.** For a missing `jobs` key or an empty `jobs: {}` mapping, upstream builds a graph with no job tokens and no findings (fixture `empty-jobs`). GitHub rejects such a file, so PRISM reports it as failed and never counts it as complete.
8. **Scopes and levels are checked against GitHub's table.** Upstream stores any scope name and level string and classifies `{ id-token: read }` or `{ unknown-review-name: read }` as Constrained with no finding (fixture `invalid-scope`). GitHub does not accept these declarations, so PRISM cannot say what the job receives: the job is unsupported, the file partial, and no finding or resolution is claimed for it. Other jobs in the same file keep their verified results.
9. **Fork pull request tokens are conditional.** Upstream does not model triggers. PRISM records, as an unknown, that for `pull_request` runs from forks the token's write scopes depend on the repository setting for sending write tokens to fork pull requests, which a local scan cannot observe.

## Excluded

`taudit-mcp` and the `mcpact-*` crates (AGPL-3.0-or-later when compiled), the `axiom-*` crates, the other CI parsers (Azure DevOps, GitLab, Bitbucket), authority propagation, exploit paths, SARIF, CloudEvents, suppressions, baselines, custom rules and the taudit CLI. None of this code was copied or ported.
