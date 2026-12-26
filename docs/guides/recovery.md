# Recovery management

In the unified candidate, launch `prism ui` and select **Recovery**. [Installation and first sign-in](../unified/FIRST-RUN.md).

Install the wheel on the team host. Set PRISM_TEAM_DB to the private Phase 7 team database. The team site adds tables for versioned plans, recovery reports and corrective actions. Existing project membership controls access. [Team setup and tokens](team.md)

```sh
python3.13 -m venv /tmp/prism-recovery
/tmp/prism-recovery/bin/pip install dist/prism_platform-0.14.0rc2-py3-none-any.whl
export PATH="/tmp/prism-recovery/bin:$PATH"
export PRISM_HOME="$(mktemp -d)"
export PRISM_TEAM_DB=/absolute/private/path/team.db
# On the team host, supply the named project owner's personal PRISM_TEAM_TOKEN.
prism-team register-recovery-plan release widget fixtures/phase8/plan.json fixtures/phase8/data.json
prism-team serve --port 8610 --origin http://127.0.0.1:8610
```

## Register and approve a plan

The example uses Alice as workload owner and operator, and Ben as approver and reviewer. Provision those accounts in release/widget before registration. The register command prints the immutable plan ID. In the browser, sign in as Ben, select **orders v1** under **Recovery plans**, inspect the details and choose **Approve plan version**. Both project membership and the named approver are checked when submitting. A plan becomes usable only after approval.

A plan declares its workload, integer version, owner, approver, allowed operators, dependencies, restore order, validation steps, RTO and RPO targets in minutes, handback criteria and review date. Register a higher version to edit it. Approved versions remain runnable so an earlier exercise can be reproduced. The report includes the full plan, plan digest, approval time, and digest of its immutable synthetic dataset. The review date is a planning field. [Example plan](../../fixtures/phase8/plan.json)

## Perform the orders exercise

Sign in as an approved operator and open the plan. Choose **drill** or **incident**. For incident recovery, enter a Phase 7 incident ID belonging to the same project. Enter the simulated interruption and validated availability timestamps with UTC offsets, select backup A or B, and click **Restore and record run**. The report links back to the associated incident, and the incident page lists its recovery reports.

For the supplied exercise enter `2027-01-02T10:00:00Z` and `2027-01-02T10:47:00Z`. The journal contains five synthetic committed orders, at 09:10, 09:30, 09:42, 09:55 and 09:59. Backup A ends with order-3; backup B adds order-4. The snapshot label, expected terminal order and records are registered with the plan. Each run pins both the selected backup and the authoritative journal by content digest. [Dataset](../../fixtures/phase8/data.json) · [Generator](../../fixtures/phase8/make-fixture.py)

The orders-v1 adapter creates a new, private temporary SQLite target, imports records as data, and calls the restored read-only application's `/orders` and `/orders/EXPECTED_ID` routes in process. It compares the entire ordered prefix to the registered journal and compares the individual response with the expected record. The report keeps the application status codes, response digests, returned order, target ID and actual execution timestamps. It disposes of the isolated target after readback. The registered journal and expected order are operator-supplied ground truth for this synthetic workload.

The simulated RTO is validated availability minus interruption. The simulated RPO is interruption minus the committed timestamp established by application readback. Each observed duration is compared with its own target, including equality as a pass. Actual wall-clock execution time appears separately. Omitting validation, a mismatched prefix or an impossible recovery point leaves the objectives unverified and records a reason. Missing availability or availability before interruption leaves RTO unverified; a valid independently established RPO is retained. A missing interruption or timestamp without a UTC offset is rejected. Neither run type operates on production infrastructure.

## Review, export and retest

A project owner or reviewer can review revision 1 and choose **hold** or **return**. Return requires verified application recovery and both objectives passing. If either target was missed, name a current project member as follow-up owner. **Save review** writes revision 2 and preserves revision 1. The owner, incident ID, reviewer, handback decision, plan, target/observed pairs, real and simulated times, and evidence accompany the report.

For the original exercise, select A, hold handback and assign the 18-minute RPO miss to Alice. As Alice, reopen that report, select B and the same simulated 10:47 availability, and click **Run linked retest**. The server supplies the original approved plan and interruption. The retest gets a new target and report ID. Ben can review the 47-minute RTO and five-minute RPO and return handback. The original page shows the corrective action's resolution and linked retest. The action ledger is separate from the immutable original report revisions.

**Download JSON** and **Download PDF** use authenticated, revision-specific endpoints under `/recovery/runs/RUN_ID/REVISION.json` and `.pdf`. Both recheck project membership on every request. The printable PDF also embeds the exact JSON revision as report.json. To verify a downloaded pair using Poppler:

```sh
pdfdetach -savefile report.json -o attached.json reviewed.pdf
cmp attached.json reviewed.json
pdftotext -layout reviewed.pdf -
```

The current adapter supports the fixed orders-db → orders-api restore sequence and its two implemented validation steps. It accepts bounded synthetic JSON datasets and uses parameterized inserts. Arbitrary restore commands, production backups and externally executed validation scripts are outside this candidate.
