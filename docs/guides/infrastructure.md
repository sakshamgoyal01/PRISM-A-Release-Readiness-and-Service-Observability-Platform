# Infrastructure review

In the unified candidate, launch `prism ui` and select **Infrastructure**. [Installation and first sign-in](../unified/FIRST-RUN.md).

Install the local wheel and choose a private run directory. Run the examples from the submission root, or substitute absolute fixture paths.

```sh
python3.13 -m venv /tmp/prism5
/tmp/prism5/bin/pip install dist/prism_platform-0.14.0rc2-py3-none-any.whl
export PATH="/tmp/prism5/bin:$PATH"
export PRISM_HOME="$(mktemp -d)"
prism scan fixtures/phase5/inputs/plan.json --policy fixtures/phase5/policy.json --environment production
prism scan fixtures/phase5/inputs/workloads.yaml --policy fixtures/phase5/policy.json --environment production
prism scan fixtures/phase5/inputs --infrastructure --policy fixtures/phase5/policy.json --environment production --inventory-config fixtures/phase5/inventory.json
prism show RUN_ID
prism ui --run RUN_ID
```

The fixture's BLOCK exit code is 2. In the sidebar choose **Infrastructure review**, set **Local policy JSON path** and **Target environment**, and choose a plan, manifest, folder or local ZIP. A saved run opens by ID. The optional inventory field takes a separate configuration file. A folder or ZIP needs the CLI switch `--infrastructure`. Existing repository scans use their original scope. Keep policy and inventory configuration outside the selected input folder.

### Inputs and report contract

Supply existing Terraform plan JSON (format major 1, `resource_changes` array). Both create/delete orderings mean replacement. Supported single actions are create, update, delete, read and no-op. The reader records a boolean for unknown future values. It reads ordinary resource addresses, modules and numeric indexes. Unsupported string-keyed addresses produce coverage gaps. Syntax follows the [Terraform plan JSON representation](https://developer.hashicorp.com/terraform/internals/json-format).

Kubernetes inputs are YAML. Supported objects are core v1 Pod, Secret, ConfigMap and Service and apps/v1 Deployment, StatefulSet and DaemonSet. Object keys include API version, kind, namespace (default when omitted) and name. Source locations are the first content line and the one-based document number. The privileged check covers regular, init and ephemeral containers. An unsupported object, alias, duplicate key, malformed or unreadable input produces a gap. Other reviewable inputs remain visible. This is a review of declared resources and selected policy rules. It does not validate the complete Kubernetes schema.

The local report adds an `infrastructure` array. Each row includes resource identity, relative file, line when available, document or change index, intended action, unknown-values flag, selected environment, owner, plan revision, policy version, reason, approver, approval status and drift. The snapshot hashes the reviewed relative names and content digests, including inputs with syntax errors. The parser discards free-form payloads, Secret data and stringData, unselected attributes and raw parser diagnostics. Allowed identifiers, owner names and scoped RDS ARNs are visible to reviewers. Limits are 16 MiB per file, 2,000 matching files and 256 MiB per review, in addition to existing ZIP safety limits. Folder traversal skips .git and .terraform. ZIP inputs use the existing extraction and cleanup path. A Git revision, if available, is additional context. The plan digest identifies the actual input bytes.

### Environment and approval

Copy the [example policy](../../fixtures/phase5/policy.json). Define a dedicated environment with the two exact rule selectors `infra.review:destructive` and `infra.review:privileged`. Each requires a version and a BLOCK or REVIEW effect. The environment's `infrastructure.owners` maps exact resource keys to display names. An absent entry displays “unknown”. The `infrastructure.approvers` object names a team actor for each of `destructive` and `privileged`. Destructive means deletion or replacement. These two rules require named approval and do not accept Phase 3 waivers.

Use the Phase 4 operator commands to create the actors, project and grants and map the local project ID to the uploader. Run the team service on loopback. The following example assumes an owner named alice and a reviewer named ben on release/widget. The reviewer uses their own token to open the shared URL. [Team setup and authentication](team.md)

```sh
prism-team project release widget example/widget
prism-team grant release widget alice owner
prism-team grant release widget ben reviewer
prism-team map release widget alice LOCAL_PROJECT_ID
prism-team serve
# In a separate shell, inspect the exact destination, bytes and displayed approval digest.
prism-team preview RUN_ID release widget example/widget
# With Alice's PRISM_TEAM_TOKEN set, use the digest from the inspected preview.
prism-team upload RUN_ID release widget example/widget --approve PREVIEW_DIGEST
```

The team page at `/r/SHARED_ID` shows **Approve this change** for the named actor with current reviewer or owner access. It checks membership, actor, form confirmation and specific change again on submission. Approval is idempotent and survives a service restart. The change key binds workspace, project, source run, policy digest, environment, snapshot and reviewed row. A new run requires a new approval. The team page displays the resulting history at `/r/SHARED_ID/approvals`. The original export at `/r/SHARED_ID/export` preserves the exact preview, including the initial pending status and scanner decision. A team approval records a human decision about the change; the original scan and local triage history remain available. Sharing supports up to 500 resource rows and a 1 MiB payload. Full local paths, source documents, triage notes and raw provider responses are excluded from the shared projection.

### Optional read-only inventory

With no connection, drift is unknown. For the fixture connection above, the cloud source is explicitly labeled `aws-rds-fixture`. For a separately authorized AWS scope, use AWS CLI v2, a configured read-only profile with permission for `rds:DescribeDBInstances`, and a local JSON configuration such as the following. Replace each example field with the approved scope before running.

```json
{"mode":"aws-rds","account":"123456789012","region":"us-east-1","resource":"orders","profile":"prism-readonly"}
```

The adapter calls DescribeDBInstances for the exact matching pre-change DB instance ARN, using the specified region and profile. It records UTC observation time, source, account/region/DB scope, coverage, expected values and observations. It compares only allocated storage and storage encryption to known, unmasked Terraform **before** values. A complete, single matching observation can establish match or difference for those two attributes. A missing attribute, pagination, wrong identity, inaccessible source or unavailable configuration leaves drift unknown. Out-of-scope resources retain their offline findings. An explicit config requests observation for that scan; connect again on a new scan to refresh it. `prism rerun` defaults to offline review. Inventory has no deployment operation. [AWS DescribeDBInstances](https://docs.aws.amazon.com/cli/latest/reference/rds/describe-db-instances.html)
