# Local team review

In the unified candidate, launch `prism ui` and select **Release reviews**. [Installation and first sign-in](../unified/FIRST-RUN.md).

Install the release candidate on the scanner machine and the team-service machine. For a local demonstration these can be the same Mac.

```sh
python3.13 -m venv .team-venv
.team-venv/bin/pip install dist/prism_platform-0.14.0rc2-py3-none-any.whl
. .team-venv/bin/activate
```

## Set up two reviewers

The team operator runs the following in a private OS account. The SQLite database defaults to ~/.prism-team/team.db. Set PRISM_TEAM_DB to use another private location. Provisioning commands operate directly on that database; filesystem access to it grants administrative authority. Each person command prints a new personal token for delivery to that person. Running it again rotates the credential.

```sh
prism-team person alice
prism-team person ben
prism-team project release widget example/widget
prism-team grant release widget alice owner
prism-team grant release widget ben reviewer
```

Each grant applies to one workspace and project pair. An owner can share, publish, connect or disconnect a repository, and request a rerun. An uploader can share and publish. A reviewer can read, export and explicitly request a rerun. Use `prism-team grant release widget ben revoked` to revoke membership. Other workspaces and projects have independent grants, including when they use the same project name.

On the scanner machine, make or open a Phase 3 policy run. The report's project.id identifies the local checkout or archive locator. Tell the team operator the source run ID and this local project ID. The operator authorizes the specific mapping for the uploader.

```sh
prism show RUN_ID --json
prism-team map release widget alice LOCAL_PROJECT_ID
prism-team serve
```

The service listens on 127.0.0.1:8610. For an internal network deployment, terminate HTTPS at the team's reverse proxy and forward to the loopback WSGI service. Set `prism-team serve --origin https://your-internal-host` and use that same origin when previewing. Protect the service database and backups with the team's OS access controls. The development server processes requests sequentially. The service and the local scanner have separate storage and entry points.

## Preview and share

For the unified local workspace, run `prism ui --run RUN_ID`, sign in at **Team access**, choose the mapped project, and open **Preview shared report**. Inspect the destination and exact JSON before choosing **Approve and share**. Reviewers open the shared copy under **Release reviews**. [First-run guide](../unified/FIRST-RUN.md).

The standalone Streamlit scanner also supports sharing to a separately deployed team site through **Share with team**. Its preview accepts the destination origin, workspace, project, repository and token. The CLI preview and upload commands above continue to support that deployment.

For the command line, set PRISM_TEAM_TOKEN in the uploader's private environment. Inspect the preview and copy its approval digest after confirming the destination.

```sh
prism-team preview RUN_ID release widget example/widget --origin http://127.0.0.1:8610
prism-team upload RUN_ID release widget example/widget --origin http://127.0.0.1:8610 --approve APPROVED_DIGEST
```

The digest binds the full destination origin and canonical UTF-8 JSON bytes. The workspace, project, repository, source run and revision appear inside those bytes. The receiver validates the field set, the digest, the mapped actor and project, and the serialized bytes. A repeated approved upload of the same source by the same actor reopens the existing shared ID.

Ben opens the team origin in a separate browser session, enters his username and personal token as the Basic-auth password, and selects the shared ID. The credential determines the authenticated actor. The page shows the uploader, local decision, redacted rationale, revision, snapshot and coverage. **Export approved JSON** returns the uploaded bytes. Restart the service with the same database to reopen the same URL.

### Shared fields

| Included | Representation |
|---|---|
| Destination and source | Workspace, team project, mapped repository, local project ID, source run ID, creation time |
| Revision and policy | Git SHA when recorded, inventory digest, whole-tree proof when available, policy-document digest |
| Decision | Decision, generated rationale and counts of blocking, review and waived observations |
| Coverage | Overall state, gap and review-item counts, recognized check IDs, outcomes and observation counts |

Local paths, finding text, original rationale, waiver text, environment names, triage notes, provider credentials and source files stay outside the projection. The local findings JSON and CSV downloads serve a different purpose and may contain triage notes. Historical reports use the normal upgrade-on-read path. For a prototype report without a project ID, the operator must map `run-RUN_ID` for that single run. Older reports without a whole-tree proof can be shared for review. A fresh policy scan supplies publication evidence.

## Connect a repository

The local stand-in uses its own SQLite database beside the team database, separate from the review service's checkpoints. With Alice's personal token in PRISM_TEAM_TOKEN, run the following on the team-service machine. Use a trusted fixture Git repository and its full commit ID.

```sh
prism-team connect release widget stand-in
prism-team advance-fixture release widget 17 /path/to/fixture FULL_COMMIT_SHA
```

Open a shared report. Enter 17 and click **Refresh PR**. This polls the provider for the current head, workflows and jobs. The page labels the head with its poll time. **Publish this report for this head** is a separate action available to the owner or uploader. To model a second head, commit the fixture correction, scan and share it, then call advance-fixture with that commit. Previously published checks remain visible in history.

On a published report for a currently failed attempt, Ben can select **Rerun failed jobs for run …, attempt …**. The service records a durable request, checks current authorization and provider state, and dispatches at most once for that repository run/attempt. The audit shows who requested it and the provider execution identity, or the pending state. Refresh the PR for the latest job status. To exercise an ambiguous response in the stand-in, an owner runs `prism-team lose-next-response release widget` before the request. **Reconcile provider history** recovers the result.

`prism-team disconnect release widget` disables new provider access while retaining recorded history. Reconnect with the same repository/provider identity to resume.

### GitHub.com connection

Use the GitHub mode only for a repository whose owner has authorized the installation and the specific publication or rerun. Use a separate project from the fixture. Configure a GitHub App installation restricted to that one repository, with pull-request and contents read access and checks and actions write access. Provide its short-lived installation token as PRISM_GITHUB_INSTALLATION_TOKEN and the numeric app ID as PRISM_GITHUB_APP_ID in the private environment of the owner command and service. The operator supplies refreshed tokens and restarts the service when needed. The local team credential remains separate.

```sh
prism-team connect WORKSPACE PROJECT github
```

The adapter verifies that the installation can access exactly the mapped repository and pins the numeric repository and configured app IDs. It reads the authoritative open, same-repository PR and its immutable Git tree. For eligible reports, publication compares an independently calculated digest of every regular file's path, bytes and Git executable bit to the scan's recorded tree proof. ZIP modes come from archive metadata; extracted files remain data. Missing proof, a conflicting recorded Git HEAD, excluded input, links, unsupported Git entries or different content prevents publication. The proof is computed across both scanner inventory passes. The decision itself is an assertion from the authorized uploader as with any locally produced report.

Polling is on demand. Same-head decisions use the trusted uploader's saved run creation time; equal timestamps do not replace the existing decision. Every check write specifies its head SHA. The service rechecks the head before dispatch; GitHub may advance the PR after that read. A check on the earlier SHA remains a historical check. This implementation does not accept unsolicited webhooks.

The GitHub adapter supports up to 500 tree entries, 8 MB per blob, 32 MB total, 100 workflow runs and 100 jobs per attempt. Fork PRs and unsupported trees require separate review. It uses GitHub's failed-jobs rerun endpoint. GitHub can acknowledge a request before the next attempt appears and does not return a PRISM correlation key for reruns. The audit distinguishes acknowledgement, a later observed attempt and correlated stand-in acceptance. A crash before confirmed dispatch can leave an intent pending indefinitely. Reconciliation reads provider history; it never automatically submits a second execution.

[GitHub installation scope](https://docs.github.com/en/rest/apps/installations) · [Git trees](https://docs.github.com/en/rest/git/trees) · [Check runs](https://docs.github.com/en/rest/checks/runs) · [Workflow runs](https://docs.github.com/en/rest/actions/workflow-runs) · [Workflow jobs](https://docs.github.com/en/rest/actions/workflow-jobs)
