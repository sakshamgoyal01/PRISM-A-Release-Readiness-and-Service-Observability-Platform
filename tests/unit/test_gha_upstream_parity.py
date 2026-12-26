"""Upstream behavior, ported from taudit at bb7ae189 (MIT).

Each test names the upstream test it ports. Assertions are restated in PRISM
terms (job resolutions and findings instead of graph identity nodes). Cases
where PRISM intentionally differs assert the PRISM behavior and say so; the
full list is in src/prism/blackbox/PROVENANCE.md.
"""
import unittest

from prism.blackbox import gha, rules


def resolve(text):
    workflow = gha.parse_workflow(text)
    return workflow, rules.evaluate("test.yml", workflow)


class UpstreamParserParity(unittest.TestCase):
    def test_parses_simple_workflow(self):
        # taudit-parse-gha tests::parses_simple_workflow
        workflow, _ = resolve("permissions: write-all\njobs:\n  build:\n    steps:\n"
                              "      - name: Checkout\n        uses: actions/checkout@v4\n")
        self.assertEqual(workflow.state, "complete")
        self.assertEqual([j.job for j in workflow.jobs], ["build"])

    def test_workflow_level_permissions_create_identity(self):
        # taudit-parse-gha tests::workflow_level_permissions_create_identity
        workflow, _ = resolve("permissions: write-all\njobs:\n  ci:\n    steps:\n      - run: echo hi\n")
        job = workflow.jobs[0]
        self.assertEqual((job.source, job.declaration.text), ("workflow", "write-all"))

    def test_identity_scope_set_on_token(self):
        # taudit-parse-gha tests::identity_scope_set_on_token (write-all is broad)
        _, findings = resolve("permissions: write-all\njobs:\n  ci:\n    steps:\n      - run: echo hi\n")
        self.assertEqual([(f["rule"], f["priority"]) for f in findings], [("gha.permissions.write-all", "high")])

    def test_constrained_identity_scope(self):
        # taudit-parse-gha tests::constrained_identity_scope; taudit-core constrained_identity_scope_not_flagged
        workflow, findings = resolve("permissions:\n  contents: read\njobs:\n  ci:\n    steps:\n      - run: echo hi\n")
        self.assertEqual(workflow.jobs[0].declaration.text, "{ contents: read }")
        self.assertEqual(findings, [])

    def test_omitted_workflow_permissions_create_unknown_implicit_identity(self):
        # taudit-parse-gha tests::omitted_workflow_permissions_create_unknown_implicit_identity;
        # taudit-core unknown_identity_scope_flagged_as_medium
        workflow, findings = resolve("jobs:\n  ci:\n    steps:\n      - run: echo hi\n")
        self.assertEqual((workflow.jobs[0].state, workflow.jobs[0].source), ("default-unknown", "none"))
        self.assertEqual([(f["rule"], f["priority"]) for f in findings], [("gha.permissions.undeclared", "medium")])

    def test_job_level_permissions_override_workflow_level(self):
        # taudit-parse-gha lib.rs 189-210: job-level permissions override workflow-level
        workflow, findings = resolve("permissions: write-all\njobs:\n  ci:\n    permissions:\n      contents: read\n"
                                     "    steps:\n      - run: echo hi\n")
        job = workflow.jobs[0]
        self.assertEqual((job.source, job.declaration.text, job.declaration.line), ("job", "{ contents: read }", 4))
        self.assertEqual(findings, [])

    def test_oidc_permission_tags_identity(self):
        # taudit-parse-gha tests::oidc_permission_tags_identity_with_meta_oidc
        _, findings = resolve("permissions:\n  id-token: write\n  contents: read\njobs:\n  ci:\n    steps:\n"
                              "      - run: echo hi\n")
        self.assertEqual([(f["scope"], f["line"]) for f in findings], [("id-token", 2)])

    def test_contents_write_without_id_token(self):
        # taudit-parse-gha tests::contents_write_without_id_token_does_not_tag_oidc
        _, findings = resolve("permissions:\n  contents: write\njobs:\n  ci:\n    steps:\n      - run: echo hi\n")
        self.assertEqual([f["scope"] for f in findings], ["contents"])

    def test_reusable_workflow_marks_partial(self):
        # taudit-parse-gha tests::reusable_workflow_creates_image_and_marks_partial
        workflow, findings = resolve("jobs:\n  call:\n    uses: org/repo/.github/workflows/deploy.yml@main\n")
        self.assertEqual(workflow.state, "partial")
        self.assertEqual(workflow.jobs[0].calls, "org/repo/.github/workflows/deploy.yml@main")
        self.assertEqual([f["rule"] for f in findings], ["gha.permissions.undeclared"])

    def test_permissions_rendering_is_deterministic(self):
        # taudit-parse-gha tests::gha_meta_permissions_is_deterministic_across_runs
        text = ("permissions:\n  contents: read\n  id-token: write\n  packages: write\n  actions: read\n"
                "  pull-requests: write\njobs:\n  ci:\n    steps:\n      - run: echo hi\n")
        rendered = {gha.parse_workflow(text).jobs[0].declaration.text for _ in range(9)}
        self.assertEqual(rendered, {"{ actions: read, contents: read, id-token: write, packages: write, "
                                    "pull-requests: write }"})

    def test_multiple_documents_mark_partial(self):
        # taudit-parse-gha lib.rs 42-47: only the first YAML document is analyzed
        workflow, _ = resolve("jobs:\n  ci:\n    permissions: read-all\n---\njobs: {}\n")
        self.assertEqual(workflow.state, "partial")
        self.assertIn("several YAML documents", workflow.gaps[0])


class IntentionalDifferences(unittest.TestCase):
    def test_empty_permissions_map_grants_nothing(self):
        # taudit IdentityScope::from_permissions("{}") is Broad; GitHub treats {} as no permissions.
        workflow, findings = resolve("permissions: {}\njobs:\n  ci:\n    steps:\n      - run: echo hi\n")
        self.assertEqual(workflow.jobs[0].declaration.text, "{}")
        self.assertEqual(findings, [])

    def test_expression_permissions_are_unsupported_not_a_finding(self):
        # taudit records an Unknown identity and a medium finding; PRISM reports a coverage gap.
        workflow, findings = resolve("jobs:\n  ci:\n    permissions: ${{ inputs.p }}\n    steps:\n      - run: x\n")
        self.assertEqual((workflow.state, workflow.jobs[0].state), ("partial", "unsupported"))
        self.assertEqual(findings, [])

    def test_non_mapping_job_does_not_fail_the_whole_file(self):
        # taudit rejects the file; PRISM keeps the jobs it understood.
        workflow, findings = resolve("permissions:\n  contents: write\njobs:\n  ok:\n    steps: []\n  bad: ./x.sh\n")
        self.assertEqual([(j.job, j.state) for j in workflow.jobs], [("ok", "resolved"), ("bad", "unsupported")])
        self.assertEqual(len(findings), 1)

    def test_single_write_scope_is_medium(self):
        # taudit marks any write scope Broad/High; PRISM reserves high for write-all.
        _, findings = resolve("permissions:\n  packages: write\njobs:\n  ci:\n    steps: []\n")
        self.assertEqual(findings[0]["priority"], "medium")

    def test_workflow_without_jobs_is_not_checked(self):
        # taudit parses it as an empty graph; GitHub rejects it, so PRISM reports a failed check.
        workflow, _ = resolve("name: empty\non:\n  push:\n")
        self.assertEqual(workflow.state, "failed")


if __name__ == "__main__":
    unittest.main()
