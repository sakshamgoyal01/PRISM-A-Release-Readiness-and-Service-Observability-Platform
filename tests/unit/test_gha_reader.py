import unittest

from prism.blackbox import gha, rules


class ReaderLocationsAndUnknowns(unittest.TestCase):
    def test_line_of_each_supplying_declaration(self):
        text = ("on: push\n"                      # 1
                "permissions:\n"                  # 2
                "  contents: read\n"              # 3
                "jobs:\n"                         # 4
                "  a:\n"                          # 5
                "    steps: []\n"                 # 6
                "  b:\n"                          # 7
                "    permissions:\n"              # 8
                "      contents: read\n"          # 9
                "      packages: write\n"         # 10
                "    steps: []\n")
        workflow = gha.parse_workflow(text)
        a, b = workflow.jobs
        self.assertEqual((a.line, a.source, a.declaration.line), (5, "workflow", 2))
        self.assertEqual((b.line, b.source, b.declaration.line), (7, "job", 8))
        self.assertEqual(b.declaration.scopes["packages"], {"level": "write", "line": 10})
        finding, = rules.evaluate("ci.yml", workflow)
        self.assertEqual((finding["job"], finding["line"], finding["source"]), ("b", 10, "job"))

    def test_read_all_is_resolved_without_finding(self):
        workflow = gha.parse_workflow("permissions: read-all\njobs:\n  a:\n    steps: []\n")
        self.assertEqual(rules.evaluate("ci.yml", workflow), [])

    def test_unsupported_values(self):
        cases = {
            "permissions:\njobs:\n  a: {steps: []}\n": "has no value",
            "permissions: admin\njobs:\n  a: {steps: []}\n": "is not write-all, read-all",
            "permissions: [contents]\njobs:\n  a: {steps: []}\n": "is a list",
            "permissions:\n  contents: admin\njobs:\n  a: {steps: []}\n": "level 'admin'; GitHub accepts none, read, write",
            "permissions:\n  id-token: read\njobs:\n  a: {steps: []}\n": "level 'read'; GitHub accepts none, write",
            "permissions:\n  vulnerability-alerts: write\njobs:\n  a: {steps: []}\n": "GitHub accepts none, read",
            "permissions:\n  wiki: write\njobs:\n  a: {steps: []}\n": "'wiki' is not a recognized GITHUB_TOKEN scope",
            "permissions:\n  contents: ${{ x }}\njobs:\n  a: {steps: []}\n": "run-time expression",
        }
        for text, reason in cases.items():
            with self.subTest(text=text):
                workflow = gha.parse_workflow(text)
                self.assertEqual(workflow.state, "partial")
                self.assertEqual(workflow.jobs[0].state, "unsupported")
                self.assertIn("inherits an unsupported workflow-level declaration", workflow.jobs[0].reason)
                self.assertEqual(workflow.jobs[0].source, "workflow")
                self.assertEqual(workflow.jobs[0].reason,
                                 f"inherits an unsupported workflow-level declaration "
                                 f"(line {workflow.declaration_error.line})")
                self.assertTrue(any(reason in gap for gap in workflow.gaps), workflow.gaps)

    def test_unresolvable_job_declaration_leaves_other_jobs_verified(self):
        workflow = gha.parse_workflow("permissions: read-all\njobs:\n"
                                      "  sign:\n    permissions: {id-token: read}\n"
                                      "  label:\n    permissions: {local-canary-path: read}\n"
                                      "  test: {steps: []}\n")
        self.assertEqual(workflow.state, "partial")
        states = {job.job: job.state for job in workflow.jobs}
        self.assertEqual(states, {"sign": "unsupported", "label": "unsupported", "test": "resolved"})
        self.assertEqual({job.job: job.source for job in workflow.jobs},
                         {"sign": "job", "label": "job", "test": "workflow"})
        self.assertEqual(rules.evaluate("ci.yml", workflow), [])

    def test_every_documented_scope_and_level_resolves(self):
        for scope, levels in gha.SCOPE_LEVELS.items():
            for level in levels:
                with self.subTest(scope=scope, level=level):
                    workflow = gha.parse_workflow(f"permissions: {{{scope}: {level}}}\njobs:\n  a: {{steps: []}}\n")
                    self.assertEqual(workflow.jobs[0].state, "resolved")

    def test_duplicate_and_merge_keys_are_not_guessed(self):
        duplicate = gha.parse_workflow("jobs:\n  a:\n    permissions: read-all\n    permissions: write-all\n")
        self.assertEqual(duplicate.jobs[0].state, "unsupported")
        self.assertIn("repeats the key 'permissions'", duplicate.jobs[0].reason)
        merged = gha.parse_workflow("x: &p {permissions: write-all}\njobs:\n  a:\n    <<: *p\n")
        self.assertIn("merge key", merged.jobs[0].reason)

    def test_failed_files(self):
        cases = {"": "no YAML document", "- a\n- b\n": "is not a mapping", "on: push\n": "no jobs mapping",
                 "on: push\njobs: {}\n": "defines no jobs (line 2)",
                 "jobs: [a\n": "could not be parsed", "a: *missing\n": "could not be parsed"}
        for text, reason in cases.items():
            with self.subTest(text=text):
                workflow = gha.parse_workflow(text)
                self.assertEqual(workflow.state, "failed")
                self.assertIn(reason, workflow.reason)

    def test_deep_nesting_fails_safely(self):
        workflow = gha.parse_workflow("jobs: " + "[" * 20000 + "]" * 20000 + "\n")
        self.assertEqual(workflow.state, "failed")

    def test_alias_expansion_is_not_materialized(self):
        bomb = "a: &a [x, x, x, x, x, x, x, x]\n" + "".join(
            f"{chr(98 + i)}: &{chr(98 + i)} [*{chr(97 + i)}, *{chr(97 + i)}, *{chr(97 + i)}, *{chr(97 + i)}]\n"
            for i in range(12)) + "jobs:\n  a:\n    permissions: read-all\n"
        workflow = gha.parse_workflow(bomb)
        self.assertEqual(workflow.jobs[0].state, "resolved")

    def test_python_tags_are_not_constructed(self):
        workflow = gha.parse_workflow("x: !!python/object/apply:os.system ['echo pwned']\n"
                                      "jobs:\n  a:\n    permissions: read-all\n")
        self.assertEqual(workflow.jobs[0].state, "resolved")

    def test_runtime_context_unknowns(self):
        workflow = gha.parse_workflow("on: [pull_request, workflow_call]\npermissions: read-all\n"
                                      "jobs:\n  a: {steps: []}\n")
        notes = " ".join(workflow.jobs[0].unknowns)
        self.assertIn("depends on the repository setting for sending write tokens to fork pull requests", notes)
        self.assertNotIn("regardless", notes)
        self.assertIn("caller's permissions cap", notes)


if __name__ == "__main__":
    unittest.main()
