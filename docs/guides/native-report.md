# Report contract `prism.report.v2`

> Superseded by [`prism.report.v3`](../release-0.3/report-contract.md) in release 0.3. PRISM still opens v2 reports read-only.

Every scan, from the CLI or Streamlit, produces one JSON report written to `$PRISM_HOME/runs/<run_id>/report.json` (default `~/.prism`). Run directories are `0700` and reports are `0600`. A report is written to a temporary file in the run directory, fsynced, renamed over the target and the directory fsynced, so a reader never sees a partial file. Implementation: `src/prism/contracts/report.py`, `src/prism/contracts/compare.py`, `src/prism/storage/runs.py`.

## Top-level fields

| Field | Meaning |
|---|---|
| `schema` | `"prism.report.v2"` |
| `run_id` | 32 lowercase hex characters |
| `created` | UTC ISO-8601 timestamp |
| `scanner` | `name`, `version`, `checks` (check → version) and `rules` (rule → version) |
| `project` | `checkout` (`device`, `inode` and `created` of the scanned folder; `created` is null where the platform does not record it), `id` (SHA-256 of `checkout`, 16 hex, so it does not depend on the path), `root` (local path, never sent to providers), `revision.git_state` (`absent`: no Git metadata at or above the folder; `read`: HEAD read from a `.git` directory without running git, following symbolic refs at most 5 times and accepted only as a 40- or 64-character hexadecimal ID; `unreadable`: a `.git` file or link such as a linked worktree or submodule, an unreadable HEAD, or a folder inside another repository's working tree, with `revision.git_reason`), `revision.git` (the HEAD when `read`, otherwise null) and `revision.snapshot` (SHA-256 over the scanned workflow file digests) |
| `scope` | `checks` (`["gha.permissions@1"]`) and `include` (`.github/workflows/*.yml`, `*.yaml`) |
| `decision`, `decision_rationale` | See decision precedence below |
| `coverage` | `state`, `files[]` and scan-level `gaps[]` |
| `resolutions[]` | One per job: `file`, `job`, `job_line`, `state`, `source` (`job`, `workflow` or `none`), `declaration` (`kind`, `line`, `text`, `scopes` with level and line), `calls`, `reason`, `unknowns` |
| `findings[]` | See below |
| `notes[]` | Includes the declared-versus-runtime statement |
| `baseline_run_id`, `comparison` | Set when the run was compared with a baseline |

## Coverage states

| Level | States |
|---|---|
| Scan | `complete`; `partial` (any file not complete, or a scan-level gap); `failed` (every file failed or was skipped); `empty` (no workflow files) |
| File | Each file entry has `gaps` and `file_gaps` (the subset that affects every job in the file). `complete`; `partial` (some job unsupported, reusable workflow call, several YAML documents); `failed` (unreadable, not UTF-8, over 1 MiB, malformed YAML, not a workflow, no jobs); `skipped` (symbolic link) |
| Job | `resolved` (declared permissions known); `default-unknown` (no declaration anywhere, so the repository default applies); `unsupported` (expression, invalid value, scope outside GitHub's documented table, level the table does not allow for that scope such as `id-token: read`, non-mapping job, duplicate or merge keys). Other jobs in the same file keep their own state. |

## Provider evidence

`advice.providers.evidence()` builds the only data that can leave the machine. Each value comes from a fixed vocabulary: rule IDs and titles from `rules.RULES`, priorities `high`/`medium`, scope names from GitHub's documented table, levels `read`/`write`/`none`, `declared_at` `job`/`workflow`/`none`, and fixed known-limit labels. Any other value is sent as the constant `"unrecognized"`, so text from the scanned repository is never included.

## Findings

| Rule | Priority | When |
|---|---|---|
| `gha.permissions.write-all` | high | The job's effective declaration is `write-all` |
| `gha.permissions.write-scope` | medium | The job's effective map sets a scope to `write`; one finding per scope |
| `gha.permissions.undeclared` | medium | Neither the job nor the workflow declares `permissions` |

Each finding has `key`, `rule`, `rule_version`, `title`, `priority`, `file`, `line` (the line supplying the permission), `job`, `job_line`, `scope`, `level`, `source`, `declaration`, `evidence`, `remedy` and `unknowns`. All values are declared permissions. The token actually issued at run time can be narrower and is never observed.

**Identity.** `key = sha256("prism.finding.v1\0" + rule + "\0" + path + "\0" + anchor)[:32]`, where the path uses forward slashes and the anchor is `job=<id>` or `job=<id>;scope=<scope>`. Line numbers, message text and scanner version are excluded, so moving a declaration keeps its key.

## Decision precedence

1. **BLOCK** when any high-priority finding is confirmed. Coverage gaps are still reported.
2. **INCOMPLETE** when coverage is not `complete`, including when no workflow files exist.
3. **REVIEW** when there are findings.
4. **PASS** otherwise.

CLI exit codes: PASS 0, REVIEW 1, BLOCK 2, INCOMPLETE 3, command error 4.

## Comparison

`compare(baseline, rerun)` checks that both reports are v2, use the same `scope`, and that **repository continuity** is established (`prism.blackbox.repository.continuity`). If not, every baseline finding is `unverified` and `comparable` is false. Continuity requires all of:

1. Both reports carry `project.checkout`, and the values are equal. A folder recreated at the same path, or another copy, is a different checkout. Renaming or moving the same folder keeps it.
2. Neither run's `git_state` is `unreadable` or missing, and either both are `absent`, or both are `read` and the baseline commit equals the rerun commit or is one of its ancestors. Ancestry is read from the rerun checkout's object store (loose objects and version-2 pack files, SHA-1, at most 50,000 commits) without running git. Unrelated or rewritten history, Git added or removed between runs, an unreadable history and a checkout that is no longer present all leave continuity not established.

Otherwise each baseline finding is classified as follows:

| Status | Condition |
|---|---|
| `persistent` | The same key is present. A changed line is reported as a move. |
| `resolved` | The key is absent, the file has no file-wide gap, and the rerun fully resolved that job's permissions, or the job is gone from a fully checked file. |
| `unverified` | The key is absent but the file is missing, failed or skipped; or the file has a file-wide gap (`file_gaps`, for example YAML documents after the first that were not analyzed); or the job is unsupported, now inherits the unknown default, or is missing from a partially checked file; or the rule version changed. |

A gap confined to another job (for example a reusable-workflow call or an unsupported declaration in a different job) marks the file partial but does not prevent other jobs from being resolved.
| `new` | A rerun key that was not in the baseline. |

## Earlier versions

Prototype reports (`"schema": 1`) are read through `upgrade()` into a v2-shaped, read-only view marked `source_schema: 1`. The stored file is not rewritten. These reports cannot be compared or rerun.
