# Report contract `prism.report.v3`

One repository scan, from the CLI or Streamlit, produces one JSON report at `$PRISM_HOME/runs/<run_id>/report.json` (default `~/.prism`). Writing, permissions (`0700` run directories, `0600` reports) and atomic replacement are unchanged from [v2](../phase1/report-contract.md). Implementation: `src/prism/scan/coordinator.py`, `src/prism/contracts/report.py`, `src/prism/contracts/compare.py`.

## Top-level fields

| Field | Meaning |
|---|---|
| `schema` | `"prism.report.v3"` |
| `run_id`, `created` | As in v2 |
| `scanner` | `name`, `version`, `checks` (check → version), `rules` (native rule → version), `tools` (tool → `version`, `license`) |
| `project` | As in v2, except `revision.snapshot` is a SHA-256 over every discovered file's digest |
| `scope` | `checks` (`id@version` of each selected check), `selection` (the requested subset, or null for all), `include` |
| `inventory` | Discovery result; see below |
| `checks[]` | One entry per selected check, in run order; see below |
| `coverage` | `state` (over applicable checks), `files[]` (native GitHub Actions coverage, as in v2), `gaps[]` (every check gap prefixed with its check ID, plus discovery gaps), `incomplete_checks[]` |
| `decision`, `decision_rationale` | See decision precedence |
| `resolutions[]` | Native GitHub Actions job resolutions, as in v2 |
| `findings[]` | See below |
| `notes[]`, `baseline_run_id`, `comparison` | As in v2 |

## Inventory

`file_count`, `files` (relative paths, at most 50,000; `files_truncated` when capped), `languages`, `services` (path → `languages`, `manifests`, `dockerfiles`, `exposes`), `manifests`, `dockerfiles` (including `Dockerfile.*` and `*.Dockerfile`), `compose`, `deployment_manifests`, `ci` (`provider`, `path`), `images` (`ref`, `kinds` of `base`/`deployment`/`built`, `sources` as `path:line`, `consumers`, `dockerfile` for built images, `archive`), `excluded` (`path`, `reason`), `unreadable`, `links`, `config` (prism.toml summary and problems), `gaps`, `image_gaps`, `notes`.

A service is the nearest directory holding a manifest or Dockerfile, so a monorepo yields one service per application. Hidden directories are walked. Version-control metadata, installed dependencies, virtual environments, caches and `.prism` are excluded and listed. Symbolic links are listed but not followed.

## Checks

| ID | Stage | Tool | Applies when |
|---|---|---|---|
| `code.sast` | code | semgrep (PRISM rules: python, javascript/typescript, go, java) | A supported language is present |
| `code.secrets` | code | gitleaks (built-in rules plus PRISM path allowlists) | Always |
| `code.dependencies` | code | trivy fs | A manifest or lockfile is present |
| `containers.config` | containers | trivy config | A Dockerfile, Compose file or Kubernetes manifest is present |
| `containers.images` | containers | trivy image | An image is referenced or a built image is configured |
| `runtime.passive` | runtime | prism-observe (PRISM native rules) | A service exposes a port or prism.toml names a runtime service |
| `gha.permissions` | pipelines | PRISM native | GitHub Actions workflows are present |
| `pipelines.taudit` | pipelines | taudit | Any CI definition is present |

Each entry has `id`, `stage`, `title`, `version`, `tool`, `tool_version`, `state` (`complete`, `partial`, `failed`, `missing-tool`), `outcome` (`clean`, `findings`, `not-applicable`, `incomplete`), `reason`, `gaps[]`, `targets[]` (per file, image or service: `id`, `kind`, `state`, `reason` and kind-specific details such as `digest`, `digest_kind`, `consumers`, `requests`, `endpoints`), `scope` (exactly what was examined and with which rules), `notes[]`, `exit_codes[]`, `finding_count` and `duration_ms`.

A scanner exit code that means "findings found" is not a failure. A missing tool, crash or timeout fails only that check; the remaining checks still run.

## Findings

Common fields: `key`, `check`, `stage`, `tool`, `rule`, `rule_version` (`tool@tool_version/check@version`), `title`, `priority` (`high`, `medium`, `low`), `severity`, `target`, `file`, `line`, `service`, `evidence`, `remedy`. Check-specific fields include `package`, `installed`, `fixed`, `ecosystem` (dependencies), `image`, `image_kind`, `digest`, `layer` (`base` or `application`), `consumers` (images), `config_type` (configuration), `endpoint`, `runtime_service` (runtime) and `provider`, `category` (taudit).

Secret values never appear: Gitleaks writes JSON to a bounded stdout pipe and its diagnostics are discarded, every reported value is removed from the whole report, and the scan aborts if any value would survive.

**Identity.** `key = finding_key(check + ":" + rule, target, anchor)` with an anchor that excludes line numbers: a hash of the matched source text plus its occurrence number (SAST), an HMAC of the secret under a local key in `$PRISM_HOME/keys` (secrets), `pkg=<name>;path=<path>` (dependencies and images), the taudit fingerprint, or `endpoint=...;detail=...` (runtime). Native GitHub Actions findings keep their v2 keys.

## Decision precedence

1. **BLOCK** when any high-priority finding is confirmed. Gaps and incomplete checks are shown in the same rationale.
2. **INCOMPLETE** when any applicable check is not complete.
3. **REVIEW** when there are findings.
4. **PASS** otherwise.

## Comparison

Runs are compared only when both are v3 and repository continuity holds (as in v2). Native findings use the v2 rules. For other checks a baseline finding that is absent from the rerun is:

- `unverified` when the rerun did not run the check, the check did not apply, could not run, used a different tool or rule version, or did not completely cover the finding's file, image or service (including a removed archive or an inaccessible image);
- `resolved` only when the rerun holds positive evidence that the tool examined that target and the finding no longer appears:
  - `code.sast`: the file is in `scope.scanned`, Semgrep's own list of scanned files. Eligible files Semgrep skipped are recorded as targets with `state` `skipped` (size limit, parse failure, repository `.semgrepignore`; also coverage gaps) or `excluded` (Semgrep's built-in ignore list; not a gap). Neither is fix evidence.
  - `code.dependencies`: the lockfile is among the rerun's resolved targets. Coverage gaps are tracked per service and ecosystem.
  - `containers.config`, `pipelines.taudit`, `containers.images`, `runtime.passive`: a `complete` target entry for that file, image or service.
  - `code.secrets`: the file is present, is not a `skipped` target (over Gitleaks' 10 MB limit), and the check completed.

`persistent` (with a moved line when it changed) and `new` are as in v2.

## Earlier versions

v2 and prototype (`schema: 1`) reports are read through `upgrade()` into a read-only v3 view with `source_schema` set and a single `gha.permissions` check. They are not comparable and cannot be rerun.

The dependency adapter records Deno manifests and lockfiles as skipped targets with per-path gaps. A completed check in another ecosystem cannot clear them.

## Phase 2 additions in 0.4.0rc1

The wire schema remains `prism.report.v3`. `findings` and per-check counts record individual observations. `review_items` is the ordered review list. Every item has a key, a component with a display label, severity, priority, confidence, rationale, missing evidence, member finding keys and source observations. Each source references a raw finding with its tool, rule version, project-relative evidence and location. `grouping` records the equivalence rule and its version. For earlier runs, the reader derives this view in memory and sets `review_items_derived`.

The first rule coalesces native `gha.permissions.write-all` and taudit `over_privileged_identity` when the workflow path, single job and write-all permission agree. The group key hashes the rule, component kind, relative path and job under a versioned namespace. It survives line moves and loss of one source. Other items use the observation key. Package observations include installed version in their identity. Image package keys also incorporate the package target and layer. taudit receives a stable relative input argument across extraction locations. The changed adapters record new versions.

Priority follows the strongest contributing priority. Two independent checks yield high confidence. A single precise line, package version, image digest or endpoint gives medium confidence. A single imprecise observation gives low confidence. Partial target coverage and stale advisory data reduce confidence one level. Sorting uses priority, confidence, severity, coordinator check order, location (line sorted numerically) and item key. JSON and CSV findings exports contain one row per selected item. CSV list-valued cells contain JSON.

`project.input` records the kind and original absolute path. ZIP provenance includes SHA-256, compressed source size in bytes, extracted regular-file count, expanded regular-file bytes, root layout and member prefix, skipped entries and configured limits. ZIPs reopen from the original path. A changed ZIP requires comparable Git history for fix verification. A missing source produces a command error. Rerun comparisons saved while the extract exists remain available after cleanup.

`comparison.review_summary` and `comparison.review_items` supplement raw observation statuses. Persistence can coexist with missing sources. Resolution requires affirmative coverage for every baseline member. An incompatible snapshot, changed adapter without comparable evidence, stale advisory evidence or lost source can leave an item unverified. Local triage is stored separately. Accepting risk leaves both scan decision and verification status intact.

## Coverage and privacy corrections in 0.4.0rc3

For each discovered `requirements*.txt`, a complete dependency target carries `pins_verified: true`. PRISM checks the declared package name and exact pin against the packages and versions in Trivy's result for that file. An unresolved range, wildcard, unrecognized directive, unreadable file or omitted package leaves a target-level gap. The first unverified declaration is identified by its logical line where possible. A complete result for a different file in the service cannot cover that target. The comparison requires pin verification before treating the disappearance of a pip advisory as a fix. Historical target records without this evidence cannot supply that proof in a newly computed comparison.

ZIP provenance and comparison rows are assembled before the final matched-value scrub. Redaction covers both field values and mapping keys. A sensitive original input path sets `project.input.path_redacted`. For a ZIP whose parent path is safe, `source_parent` records that directory and the existing archive project ID identifies the original filename by its path fingerprint. A rerun keeps sensitive ZIP provenance redacted even when the match disappears. An unrecoverable source produces an input error and leaves the baseline available. Previously saved report bytes are preserved.

## Historical ZIP provenance on read in 0.4.0rc4

When a saved ZIP report contains a raw project root alongside an already redacted input path, the report reader uses the redacted path throughout the in-memory view and marks the path as redacted. CLI display, exports, run history and Streamlit consume this view. The stored file retains its original bytes. An affected historical report file or an export made with an earlier version can still disclose the original archive path if shared directly.
