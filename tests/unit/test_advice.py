"""Recommendation paths against an in-process fake opener. No socket is opened and no provider is contacted."""
import io
import json
import os
import unittest
from unittest import mock
from urllib.error import HTTPError, URLError

from prism.advice import providers
from prism.blackbox import engine
from tests.helpers import FIXTURES, isolated_home, workflow

CANARY = "/tmp/ONLY-SYNTHETIC-CREDENTIAL"


class FakeOpener:
    """Stands in for urllib's opener: records each request and replays a scripted outcome."""

    def __init__(self, outcome=None):
        self.requests, self.outcome, self.handlers = [], outcome, None

    def __call__(self, *handlers):
        self.handlers = handlers
        return self

    def open(self, request, timeout=None):
        self.requests.append(dict(url=request.full_url, headers=dict(request.header_items()),
                                  body=json.loads(request.data), timeout=timeout))
        if isinstance(self.outcome, Exception):
            raise self.outcome
        if isinstance(self.outcome, bytes):
            return io.BytesIO(self.outcome)
        reply = ({"content": [{"type": "text", "text": "Set packages: read."}]} if "anthropic" in request.full_url
                 else {"choices": [{"message": {"content": "Set packages: read."}}]})
        return io.BytesIO(json.dumps(reply).encode())


class Advice(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = engine.scan(FIXTURES / "unsupported-context")

    def send(self, report, provider="openai", outcome=None, env=None):
        key_env = providers.PROVIDERS[provider].key_env
        fake = FakeOpener(outcome)
        with isolated_home(), mock.patch.dict(os.environ, {key_env: "sk-test", **(env or {})}), \
                mock.patch.object(providers, "build_opener", fake):
            body = providers.request_body(report, provider, "model-x")
            answer = providers.recommend(report, provider, "model-x", providers.approval_token(body))
        return answer, body, fake

    def test_missing_key_sends_nothing(self):
        fake = FakeOpener()
        with isolated_home(), mock.patch.dict(os.environ, {"OPENAI_API_KEY": "", "ANTHROPIC_API_KEY": ""}), \
                mock.patch.object(providers, "build_opener", fake):
            for provider in providers.PROVIDERS:
                body = providers.request_body(self.report, provider, "model-x")
                with self.assertRaises(providers.AdviceError) as raised:
                    providers.recommend(self.report, provider, "model-x", providers.approval_token(body))
                self.assertEqual(str(raised.exception), providers.MISSING_KEY)
        self.assertEqual(fake.requests, [])
        self.assertEqual(providers.MISSING_KEY, "No API key configured for the selected provider. "
                                                "Recommendations and solutions cannot be generated.")

    def test_redacted_evidence_excludes_local_identifiers(self):
        text = json.dumps(providers.request_body(self.report, "openai", "m"))
        for secret in ("unsupported-context", "deploy.yml", "octo-org", "shared", "dynamic", self.report["project"]["root"],
                       ".github"):
            self.assertNotIn(secret, text)
        item, = providers.evidence(self.report)
        self.assertEqual(set(item), {"finding", "check", "rule", "title", "priority", "scope", "level",
                                     "declared_at", "known_limits"})
        self.assertEqual(item["check"], "gha.permissions")
        self.assertEqual(item["known_limits"], ["calls a reusable workflow that was not analyzed"])

    def test_values_outside_the_vocabulary_become_constants(self):
        finding = dict(self.report["findings"][0], rule="gha.permissions.write-scope", scope=CANARY,
                       level=CANARY, priority=CANARY, source=CANARY, title=CANARY, unknowns=[CANARY])
        item, = providers.evidence(dict(self.report, findings=[finding]))
        self.assertEqual((item["scope"], item["level"], item["priority"], item["declared_at"]),
                         (providers.UNRECOGNIZED,) * 4)
        self.assertNotIn("ONLY-SYNTHETIC", json.dumps(providers.request_body(dict(self.report, findings=[finding]),
                                                                             "openai", "m")))

    def test_unrecognized_scope_from_a_scan_never_reaches_the_wire(self):
        with isolated_home() as home:
            repo = home / "repo"
            workflow(repo, "on: pull_request\n"
                                  f'permissions: {{"{CANARY}": write, contents: write}}\n'
                                  "jobs:\n  release:\n    runs-on: ubuntu-latest\n"
                                  '    steps: [{run: "echo OFFLINE_SOURCE_CANARY"}]\n')
            report = engine.scan(repo)
        self.assertEqual(report["findings"], [])
        self.assertEqual(report["resolutions"][0]["state"], "unsupported")
        with self.assertRaisesRegex(providers.AdviceError, "no findings"):
            self.send(report)

    def test_approved_request_contains_only_previewed_body(self):
        for provider in providers.PROVIDERS:
            with self.subTest(provider=provider):
                answer, body, fake = self.send(self.report, provider,
                                               env={"PRISM_PROVIDER_ENDPOINT": f"http://127.0.0.1:1/{provider}"})
                self.assertEqual(answer, "Set packages: read.")
                sent, = fake.requests
                self.assertEqual(sent["body"], body)
                headers = {k.lower(): v for k, v in sent["headers"].items()}
                self.assertIn("sk-test", headers.get("authorization") or headers["x-api-key"])
                self.assertTrue(any(isinstance(h, providers._NoRedirect) for h in fake.handlers))

    def test_default_endpoints_are_the_public_provider_apis(self):
        for provider, url in (("openai", "https://api.openai.com/v1/chat/completions"),
                              ("anthropic", "https://api.anthropic.com/v1/messages")):
            with mock.patch.dict(os.environ, {"PRISM_PROVIDER_ENDPOINT": ""}):
                _, _, fake = self.send(self.report, provider)
            self.assertEqual(fake.requests[0]["url"], url)

    def test_unapproved_or_changed_evidence_is_not_sent(self):
        fake = FakeOpener()
        with isolated_home(), mock.patch.dict(os.environ, {"OPENAI_API_KEY": "sk-test"}), \
                mock.patch.object(providers, "build_opener", fake):
            stale = providers.approval_token(providers.request_body(self.report, "openai", "other-model"))
            for token in (None, "", stale):
                with self.assertRaisesRegex(providers.AdviceError, "not approved"):
                    providers.recommend(self.report, "openai", "model-x", token)
        self.assertEqual(fake.requests, [])

    def test_provider_errors_are_explained(self):
        cases = (
            (HTTPError("https://x", 401, "Unauthorized", {}, None), "HTTP 401.*Scan results are unaffected"),
            (URLError("connection refused"), "Could not reach OpenAI: connection refused"),
            (b"not json", "could not read"),
            (b"x" * (providers.MAX_RESPONSE_BYTES + 1), "oversized"),
            (b'{"choices": [{"message": {"content": "  "}}]}', "empty response"),
        )
        for outcome, message in cases:
            with self.subTest(message=message), self.assertRaisesRegex(providers.AdviceError, message):
                self.send(self.report, outcome=outcome)

    def test_endpoint_override_is_loopback_only(self):
        with self.assertRaisesRegex(providers.AdviceError, "loopback"):
            self.send(self.report, env={"PRISM_PROVIDER_ENDPOINT": "https://evil.example/x"})

    def test_model_and_provider_validation(self):
        with self.assertRaisesRegex(providers.AdviceError, "model ID"):
            providers.request_body(self.report, "openai", " ")
        with self.assertRaisesRegex(providers.AdviceError, "Unsupported provider"):
            providers.request_body(self.report, "acme", "m")


if __name__ == "__main__":
    unittest.main()
