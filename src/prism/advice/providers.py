"""Provider selection, redacted evidence preview and approval-gated requests.

Only the fields built by `evidence()` leave the machine, and every value in them
is drawn from a fixed PRISM vocabulary or validated against a strict identifier
pattern: check and rule IDs (PRISM rules, advisory IDs such as CVE/GHSA,
Trivy check IDs, Gitleaks and taudit rule names), titles of PRISM's own rules,
priorities, severities, ecosystem and image classifications, GitHub's
documented scope and level names, declaration level and limit categories.
Anything else is replaced by a constant, so text from the scanned repository
(file paths, package and image names, endpoints, job names, messages, source
and secret values) is never sent. API keys come from the environment or the current UI session and
are never written to disk.
"""
import hashlib
import json
import os
import re
from dataclasses import dataclass
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener

from prism.blackbox.gha import SCOPE_LEVELS
from prism.blackbox.rules import RULES
from prism.scan.checks.runtime import RULES as RUNTIME_RULES

MISSING_KEY = ("No API key configured for the selected provider. "
               "Recommendations and solutions cannot be generated.")
ENDPOINT_OVERRIDE = "PRISM_PROVIDER_ENDPOINT"
MAX_RESPONSE_BYTES = 1_048_576
UNKNOWN_CATEGORIES = (
    ("repository or organization default", "token scope set by repository or organization default"),
    ("write tokens to fork pull requests",
     "fork pull request token scope depends on an unobserved repository setting"),
    ("caller's permissions cap", "reusable-workflow caller caps permissions"),
    ("calls reusable workflow", "calls a reusable workflow that was not analyzed"),
)
UNRECOGNIZED = "unrecognized"
_PRIORITIES = frozenset({"high", "medium", "low"})
_CHECKS = frozenset({"code.sast", "code.secrets", "code.dependencies", "containers.config", "containers.images",
                     "runtime.passive", "gha.permissions", "pipelines.taudit", "pipelines.trial", "gha.references"})
_SEVERITIES = frozenset({"CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN", "ERROR", "WARNING", "INFO"})
_ECOSYSTEMS = frozenset({"pip", "pipenv", "poetry", "uv", "npm", "yarn", "pnpm", "gomod", "gobinary", "pom", "gradle",
                         "jar", "bundler", "gemspec", "composer", "cargo", "nuget", "dotnet-core", "conan", "pub",
                         "swift", "cocoapods", "hex", "os-pkgs", "lang-pkgs"})
_CONFIG_TYPES = frozenset({"dockerfile", "kubernetes", "helm", "terraform", "cloudformation", "azure-arm"})
_PROVIDERS = frozenset({"github-actions", "gitlab-ci", "azure-pipelines", "bitbucket-pipelines"})
_RULE_PATTERNS = {
    "pipelines.trial": re.compile(r"local-step-failed"),
    "gha.references": re.compile(r"missing-(action|script)"),
    "code.secrets": re.compile(r"[a-z0-9][a-z0-9-]{0,63}"),
    "code.dependencies": re.compile(r"(CVE-\d{4}-\d{4,7}|GHSA(-[23456789cfghjmpqrvwx]{4}){3}|[A-Z]{2,12}-[A-Z0-9-]{2,24})"),
    "containers.images": re.compile(r"(CVE-\d{4}-\d{4,7}|GHSA(-[23456789cfghjmpqrvwx]{4}){3}|[A-Z]{2,12}-[A-Z0-9-]{2,24})"),
    "containers.config": re.compile(r"(DS|KSV|AVD|AWS|AZU|GCP|TF)-?[A-Z0-9-]{2,24}"),
    "pipelines.taudit": re.compile(r"[a-z][a-z0-9_]{1,80}"),
}
_SAST_CACHE = None
_LEVELS = frozenset({"read", "write", "none"})
_DECLARED_AT = {"job": "job", "workflow": "workflow", "none": "none"}


@dataclass(frozen=True)
class Provider:
    label: str
    key_env: str
    endpoint: str


PROVIDERS = {
    "openai": Provider("OpenAI", "OPENAI_API_KEY", "https://api.openai.com/v1/chat/completions"),
    "anthropic": Provider("Anthropic", "ANTHROPIC_API_KEY", "https://api.anthropic.com/v1/messages"),
}


class AdviceError(Exception):
    pass


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def resolve_key(provider, session_key=None):
    return (session_key or os.getenv(PROVIDERS[provider].key_env) or "").strip()


def _allowed(value, vocabulary):
    if value is None:
        return None
    return value if value in vocabulary else UNRECOGNIZED


def _external_rule(finding):
    """Validated identifier for a non-native finding, or UNRECOGNIZED. Never free text from the repository."""
    rule, check = str(finding.get("rule") or ""), finding.get("check")
    if check == "code.sast":
        return rule if rule in _sast_rules() else UNRECOGNIZED
    if check == "runtime.passive":
        return rule if rule in RUNTIME_RULES else UNRECOGNIZED
    pattern = _RULE_PATTERNS.get(check)
    return rule if pattern and pattern.fullmatch(rule) else UNRECOGNIZED


def _sast_rules():
    global _SAST_CACHE
    if _SAST_CACHE is None:
        from prism.scan.checks.sast import rule_catalog
        _SAST_CACHE = rule_catalog()
    return _SAST_CACHE


def evidence(report):
    items = []
    for number, finding in enumerate(report["findings"], 1):
        check = finding.get("check", "gha.permissions")
        if check == "gha.permissions":
            rule = _allowed(finding.get("rule"), RULES)
            unknowns = sorted({label for text in finding.get("unknowns", ())
                               for needle, label in UNKNOWN_CATEGORIES if needle in str(text)})
            items.append(dict(finding=number, check=check, rule=rule,
                              title=RULES[rule]["title"] if rule in RULES else UNRECOGNIZED,
                              priority=_allowed(finding.get("priority"), _PRIORITIES),
                              scope=_allowed(finding.get("scope"), SCOPE_LEVELS),
                              level=_allowed(finding.get("level"), _LEVELS),
                              declared_at=_DECLARED_AT.get(finding.get("source"), UNRECOGNIZED),
                              known_limits=unknowns))
            continue
        rule = _external_rule(finding)
        item = dict(finding=number, check=_allowed(check, _CHECKS), rule=rule,
                    priority=_allowed(finding.get("priority"), _PRIORITIES),
                    severity=_allowed(str(finding.get("severity") or "").upper() or None, _SEVERITIES))
        if check == "code.sast" and rule in _sast_rules():
            item["title"] = _sast_rules()[rule]["message"]
        elif check == "runtime.passive" and rule in RUNTIME_RULES:
            item["title"] = RUNTIME_RULES[rule]["title"]
        if check in ("code.dependencies", "containers.images"):
            item["ecosystem"] = _allowed(finding.get("ecosystem") or finding.get("package_class"), _ECOSYSTEMS)
            item["fix_available"] = bool(finding.get("fixed"))
        if check == "containers.images":
            item["image_kind"] = _allowed(finding.get("image_kind"), {"base", "deployment", "built"})
            item["layer"] = _allowed(finding.get("layer"), {"base", "application", "image"})
        if check == "containers.config":
            item["config_type"] = _allowed(finding.get("config_type"), _CONFIG_TYPES)
        if check == "pipelines.taudit":
            item["provider"] = _allowed(finding.get("provider"), _PROVIDERS)
        items.append(item)
    return items


def _prompt(items):
    return ("You are reviewing findings from a local repository security scan (static analysis, secret detection, "
            "dependency and container vulnerabilities, passive runtime checks and CI/CD permissions). For each "
            "numbered finding, explain the risk in two sentences, propose a minimal defensive change, and state how "
            "the engineer can verify it by rerunning the scan. Source code, file paths, package names and secret "
            "values are not available to you. Do not claim any fix is verified.\n" + json.dumps(items, indent=2))


def request_body(report, provider, model):
    if provider not in PROVIDERS:
        raise AdviceError(f"Unsupported provider {provider!r}. Choose one of: {', '.join(PROVIDERS)}.")
    if not model or not model.strip():
        raise AdviceError("Enter a model ID for the selected provider.")
    body = dict(model=model.strip(), messages=[dict(role="user", content=_prompt(evidence(report)))])
    if provider == "anthropic":
        body["max_tokens"] = 1500
    return body


def approval_token(body):
    return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()[:16]


def _endpoint(provider):
    override = os.getenv(ENDPOINT_OVERRIDE, "").strip()
    if not override:
        return PROVIDERS[provider].endpoint
    parsed = urlparse(override)
    if parsed.scheme != "http" or parsed.hostname not in ("127.0.0.1", "localhost", "::1"):
        raise AdviceError(f"{ENDPOINT_OVERRIDE} may only point to a loopback http address.")
    return override


def recommend(report, provider, model, approved_token, session_key=None, timeout=45):
    """Send the previewed evidence only if the caller approved exactly this request body."""
    key = resolve_key(provider, session_key)
    if not key:
        raise AdviceError(MISSING_KEY)
    if not report["findings"]:
        raise AdviceError("There are no findings to send.")
    body = request_body(report, provider, model)
    if approved_token != approval_token(body):
        raise AdviceError("The evidence was not approved, or it changed after approval. Preview it again.")
    headers = {"Content-Type": "application/json"}
    if provider == "anthropic":
        headers.update({"x-api-key": key, "anthropic-version": "2023-06-01"})
    else:
        headers["Authorization"] = "Bearer " + key
    label = PROVIDERS[provider].label
    request = Request(_endpoint(provider), json.dumps(body).encode(), headers, method="POST")
    try:
        with build_opener(_NoRedirect()).open(request, timeout=timeout) as response:
            raw = response.read(MAX_RESPONSE_BYTES + 1)
        if len(raw) > MAX_RESPONSE_BYTES:
            raise AdviceError(f"{label} returned an oversized response.")
        result = json.loads(raw)
        if provider == "anthropic":
            answer = "\n".join(b.get("text", "") for b in result["content"] if b.get("type") == "text")
        else:
            answer = result["choices"][0]["message"]["content"]
    except HTTPError as error:
        raise AdviceError(f"{label} returned HTTP {error.code}. Check the API key, model ID and provider limits. "
                          "Scan results are unaffected.") from None
    except AdviceError:
        raise
    except (URLError, OSError) as error:
        reason = getattr(error, "reason", error)
        raise AdviceError(f"Could not reach {label}: {reason}. Scan results are unaffected.") from None
    except (ValueError, KeyError, IndexError, TypeError, AttributeError):
        raise AdviceError(f"{label} returned a response PRISM could not read. Scan results are unaffected.") from None
    if not isinstance(answer, str) or not answer.strip():
        raise AdviceError(f"{label} returned an empty response.")
    return answer.strip()
