"""`prism` command line. Every command goes through prism.service or prism.advice."""
import argparse
import json
import os
import shlex
import sys
from pathlib import Path

from prism import __version__, policy, service
from prism.advice import providers
from prism.contracts import groups
from prism.contracts.report import EXIT_CODES
from prism.storage import runs, triage

ERROR_EXIT = 4
DEFAULT_PORT = 8501


def _where(finding):
    if finding.get("check") == "containers.images":
        return f"image {finding.get('image')} ({finding.get('image_kind')}, {finding.get('layer')} layer)"
    if finding.get("check") == "runtime.passive":
        return f"{finding.get('runtime_service')} {finding.get('endpoint')}"
    location = finding.get("file") or finding.get("target") or "?"
    return f"{location}:{finding['line']}" if finding.get("line") else location


def _print_report(report):
    print(f"PRISM {report['decision']}  run {report['run_id']}")
    print(f"  {report['decision_rationale']}")
    from prism.infra.review import describe
    for line in policy.describe(report) + describe(report):
        print(f"  {line}")
    if report.get("source_schema") is not None:
        print("  Earlier report format: shown read-only.")
    root = report["project"].get("root")
    if root:
        print(f"  Project: {root}")
    inventory = report.get("inventory")
    if inventory:
        print(f"  Discovered: {inventory['file_count']} files; {len(inventory['services'])} service(s); "
              f"languages {', '.join(inventory['languages']) or 'none'}; {len(inventory['dockerfiles'])} Dockerfile(s); "
              f"{len(inventory['images'])} image(s); {len(inventory['ci'])} CI file(s)")
        for path, service in inventory["services"].items():
            print(f"    service {path}: {', '.join(service['languages']) or 'no source'}"
                  + (f"; Dockerfiles {', '.join(service['dockerfiles'])}" if service["dockerfiles"] else ""))
    coverage = report["coverage"]
    print(f"  Coverage: {coverage['state']}")
    for check in report.get("checks", []):
        tool = f"{check['tool']} {check['tool_version'] or ''}".strip()
        detail = f": {check['reason']}" if check.get("reason") else ""
        print(f"    {check['outcome'].upper():14} {check['id']:18} ({tool}) {check['finding_count']} finding(s){detail}")
        if check["id"] == "gha.permissions":
            for entry in coverage.get("files", []):
                if entry["state"] != "complete":
                    detail = entry.get("reason") or "; ".join(entry.get("gaps", []))
                    print(f"      {entry['state'].upper():9} {entry['path']}" + (f": {detail}" if detail else ""))
                for job in entry.get("jobs", []):
                    if job["state"] == "unsupported":
                        print(f"      UNKNOWN   {entry['path']} job '{job['job']}': {job['reason']}")
            continue
        for gap in check.get("gaps", []):
            print(f"      gap: {gap}")
        for note in check.get("notes", []):
            print(f"      note: {note}")
    for gap in coverage.get("gaps", []):
        if gap.startswith("discovery: "):
            print(f"    GAP       {gap}")
    source = report["project"].get("input") or {}
    if source.get("kind") == "zip":
        print(f"  Input: ZIP {source['path']} ({source['layout']}, {source['entries']} files, sha256 "
              f"{source['sha256'][:16]}…)")
        for skipped in source.get("skipped", []):
            print(f"    not extracted: {skipped['path']}: {skipped['reason']}")
    items = groups.items_of(report)
    if report["findings"]:
        print(f"  Review items ({len(items)} from {len(report['findings'])} findings):")
    for number, item in enumerate(items, 1):
        observed = item.get("sources") or [item]
        print(f"  {number}. {item['priority'].upper():6} [{', '.join(item.get('checks') or [item.get('check')])}] "
              f"{_where(item)}  {item['rule']}"
              + (f"  ({len(observed)} sources, confidence {item.get('confidence')})" if len(observed) > 1 else ""))
        print(f"     {item['evidence']}")
        if item.get("rationale"):
            print(f"     why: {item['rationale']}")
        for missing in item.get("missing_evidence") or []:
            print(f"     missing evidence: {missing}")
        for unknown in item.get("unknowns") or []:
            print(f"     unknown: {unknown}")
        for extra in observed[1:]:
            print(f"     also: {extra.get('tool')} {extra.get('rule')}: {extra.get('evidence')}")
        if item.get("key"):
            print(f"     key: {item['key']}")
    comparison = report.get("comparison")
    if comparison:
        _print_comparison(comparison)
    for note in report.get("notes", []):
        print(f"  Note: {note}")
    print(f"  Open saved run: PRISM_HOME={shlex.quote(str(runs.home()))} prism ui --run {report['run_id']} --port 0")


def _print_comparison(comparison):
    for name, decision in comparison.get("policy_decisions", {}).items():
        if name == "changed_outcomes":
            for change in decision:
                before, after = change["before"], change["after"]
                waivers = ", ".join(w["status"] for w in after["waivers"])
                print(f"  {change['selector']} {change['fingerprint']}: {before['effect']} -> {after['effect']}"
                      + (f" ({waivers} waiver)" if waivers else ""))
            continue
        print(f"  {name}: {decision['decision']} — {decision['rationale']} ({decision['evaluated_at']})")
    summary = ", ".join(f"{n} {s}" for s, n in comparison["summary"].items())
    print(f"  Compared with baseline {comparison['baseline_run_id']}: {summary}")
    for reason in comparison["incompatibility"]:
        print(f"    not comparable: {reason}")
    if comparison.get("review_items") is not None:
        print("  Review items: " + ", ".join(f"{n} {s}" for s, n in comparison["review_summary"].items()))
        for entry in comparison["review_items"]:
            print(f"    {entry['status'].upper():10} {entry.get('component') or '?'}  {entry.get('title')}  "
                  f"{entry['reason']}")
        print("  Findings:")
    for entry in comparison["findings"]:
        line = entry["current_line"] or entry["baseline_line"]
        where = entry.get("target") or entry.get("file")
        where = f"{where}:{line}" if line else where
        print(f"    {entry['status'].upper():10} [{entry.get('check', 'gha.permissions')}] {where}  {entry['rule']}  "
              f"{entry['reason']}")


def _emit(report, as_json):
    if as_json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        _print_report(report)
    return EXIT_CODES.get(report["decision"], ERROR_EXIT)


def _recommend(args):
    report = service.read(args.run_id)
    key = providers.resolve_key(args.provider)
    if not key:
        print(providers.MISSING_KEY, file=sys.stderr)
        print(f"Set {providers.PROVIDERS[args.provider].key_env} to enable them. Scanning is unaffected.",
              file=sys.stderr)
        return ERROR_EXIT
    if not report["findings"]:
        print("There are no findings to send.")
        return 0
    body = providers.request_body(report, args.provider, args.model)
    token = providers.approval_token(body)
    if not args.send:
        label = providers.PROVIDERS[args.provider].label
        print(f"Evidence that would be sent to {label} (model {body['model']}). Nothing has been sent.")
        print(json.dumps(providers.evidence(report), indent=2))
        print(f"\nApproval token: {token}")
        print(f"To send exactly this evidence: prism recommend {args.run_id} --provider {args.provider} "
              f"--model {body['model']} --send --approve {token}")
        return 0
    answer = providers.recommend(report, args.provider, args.model, approved_token=args.approve)
    print("AI suggestions (not verified; rerun the scan to verify any change):\n")
    print(answer)
    return 0


def _values(groups, allowed, what, normalize=lambda v: v):
    """Flatten repeatable, comma-separated options and reject anything not in `allowed`."""
    values = [normalize(v.strip()) for group in groups for v in group.split(",") if v.strip()]
    unknown = [v for v in values if v not in allowed]
    if unknown:
        raise ValueError(f"Unknown {what}: {', '.join(unknown)}. Choose from: {', '.join(allowed)}.")
    return values


def _status_name(value):
    return value.lower().replace("-", " ").replace("_", " ")


def _selection(args):
    from prism import findings
    from prism.contracts.report import PRIORITIES
    from prism.scan.coordinator import CHECK_IDS
    report = service.read(args.run_id)
    project_id = report["project"].get("id")
    triaged = triage.load(project_id) if project_id else {}
    shown = findings.select(
        findings.items(report), triaged,
        priorities=_values(args.priority, PRIORITIES, "priority", str.lower),
        checks=_values(args.check, CHECK_IDS, "check"),
        statuses=_values(args.status, triage.STATUSES, "triage status", _status_name),
        hide=[h for group in args.hide for h in group.split(",") if h.strip()],
        search=args.search, sort=args.sort)
    return report, triaged, shown


def _findings(args):
    from prism import findings
    report, triaged, shown = _selection(args)
    listed = shown[:args.limit] if args.limit else shown
    if args.format == "json":
        print(json.dumps(findings.export_rows(listed, triaged), indent=2))
        return 0
    if args.format == "csv":
        sys.stdout.write(findings.to_csv(findings.export_rows(listed, triaged)))
        return 0
    total = len(findings.items(report))
    print(f"{len(shown)} of {total} review items ({len(report['findings'])} findings) in run {report['run_id']}"
          + (f", first {len(listed)} listed" if len(listed) < len(shown) else ""), file=sys.stderr)
    for number, item in listed:
        status = findings.status_of(item, triaged)
        observed = findings.sources(item)
        title = item["title"] if args.detail or len(item["title"]) <= 90 else item["title"][:87] + "..."
        check = findings.check_of(item) + (f" +{len(observed) - 1}" if len(observed) > 1 else "")
        print(f"{number:>5}  {item['priority'].upper():6}  {(item.get('confidence') or '-'):6}  {status:14}  "
              f"{check:20}  {findings.location(item)}  {title}")
        if args.detail:
            print(f"       {item['evidence']}")
            if item.get("rationale"):
                print(f"       component: {item['component']['label']}")
                print(f"       why: {item['rationale']}")
            for missing in item.get("missing_evidence") or []:
                print(f"       missing evidence: {missing}")
            if item.get("remedy"):
                print(f"       fix: {item['remedy']}")
            if findings.note_of(item, triaged):
                print(f"       note: {findings.note_of(item, triaged)}")
            for source in observed:
                where = findings.location(dict(source, check=source.get("check")))
                print(f"       source: {source.get('tool')} {source.get('rule')} ({source.get('severity') or '-'}) "
                      f"at {where}  [{source.get('rule_version')}]  finding {source.get('key')}")
                if len(observed) > 1:
                    print(f"         {source.get('evidence')}")
            print(f"       rule: {item.get('rule')}  cwe: {item.get('cwe') or '-'}  key: {item.get('key')}")
    sys.stdout.flush()
    if shown:
        folders = " · ".join(f"{name} {count}" for name, count in
                             findings.folder_counts([f for _, f in shown]).items())
        print(f"By folder (narrow with --hide FOLDER): {folders}", file=sys.stderr)
    return 0


def _finding_by_reference(report, reference):
    """A review item by its number in `prism findings`, or by a key prefix of the item or one of its findings."""
    entries = groups.items_of(report)
    if reference.isdigit():
        number = int(reference)
        if not 1 <= number <= len(entries):
            raise ValueError(f"Run {report['run_id']} has review items 1 to {len(entries)}, not {number}.")
        return entries[number - 1]
    prefix = reference.lower()
    matches = [i for i in entries if any(k and k.startswith(prefix) for k in [i.get("key"), *(i.get("members") or [])])]
    if len(reference) < 6 or len(matches) != 1:
        raise ValueError(f"{reference!r} does not identify exactly one review item; use the number from "
                         f"`prism findings {report['run_id']}` or at least 6 characters of its key.")
    return matches[0]


def _triage(args):
    report, _, shown = _selection(args)
    project_id = report["project"].get("id")
    if not project_id:
        raise ValueError("This run was written by an earlier PRISM format and cannot be triaged.")
    filtered = any([args.priority, args.check, args.status, args.hide, args.search])
    if args.all_matching and args.findings:
        raise ValueError("Give finding numbers or keys, or --all-matching with filters, not both.")
    if args.all_matching:
        targets = [f for _, f in shown]
    elif filtered:
        raise ValueError("Filters select findings only together with --all-matching.")
    elif args.findings:
        targets = [_finding_by_reference(report, reference) for reference in args.findings]
    else:
        raise ValueError(f"Name the findings to triage by number (see `prism findings {report['run_id']}`) "
                         "or use --all-matching with filters.")
    from prism.findings import set_status
    if not targets:
        raise ValueError("No review items matched.")
    status = _values([args.set], triage.STATUSES, "triage status", _status_name)[0]
    set_status(project_id, targets, status, args.note)
    print(f"Marked {len(targets)} review item(s) as {status}. Triage is a local label: it does not change the "
          "decision; rerun the checks to show an issue is fixed.")
    return 0


def _add_filters(command):
    command.add_argument("run_id")
    command.add_argument("--priority", action="append", default=[], metavar="P",
                         help="high, medium or low (repeatable or comma-separated).")
    command.add_argument("--check", action="append", default=[], metavar="ID",
                         help="Check ID such as code.sast (repeatable or comma-separated).")
    command.add_argument("--status", action="append", default=[], metavar="STATUS",
                         help="Triage status: open, in-progress, accepted-risk or false-positive.")
    command.add_argument("--hide", action="append", default=[], metavar="FOLDER",
                         help="Leave out findings under this folder, for example build/ (repeatable).")
    command.add_argument("--search", default="", metavar="TEXT",
                         help="Keep findings whose title, location, rule, CWE or evidence contains TEXT.")
    command.add_argument("--sort", choices=("priority", "check", "location", "rule", "status"), default="priority")


def _progress(check_id):
    print(f"prism: running {check_id}", file=sys.stderr, flush=True)


def _checks(value):
    return [c for c in value.split(",") if c.strip()] if value else None


def _tools(args):
    from prism.scan import tools
    from prism.scan.checks import trivy
    for name in tools.TOOLS:
        located = tools.locate(name)
        status = f"{located.version} ({located.path})" if located.usable else located.problem
        print(f"{name:9} {'OK     ' if located.usable else 'MISSING'} {status}")
    engine, path = tools.engine()
    print(f"{'engine':9} {'OK     ' if engine else 'NONE   '} "
          + (f"{engine} ({path})" if engine else "no docker or podman CLI; built images are read from archives"))
    trivy_tool = tools.locate("trivy")
    if not trivy_tool.usable:
        return 0
    if args.update:
        import tempfile
        print(f"Downloading Trivy advisory data into {trivy.cache_dir()} ...", flush=True)
        with tempfile.TemporaryDirectory(prefix="prism-trivy-") as tmp:
            empty = Path(tmp) / "docker-config"
            empty.mkdir()
            result = tools.run([trivy_tool.path, "image", "--download-db-only", "--no-progress", "--cache-dir",
                                trivy.cache_dir()], Path(tmp), 1800, dict(DOCKER_CONFIG=str(empty)))
        if result.exit_code != 0:
            print(f"prism: advisory update failed: {tools.first_error_line(result.stderr)}", file=sys.stderr)
            return ERROR_EXIT
    import tempfile
    with tempfile.TemporaryDirectory(prefix="prism-trivy-") as tmp:
        advisory, problem, stale = trivy.advisory_status(trivy_tool, Path(tmp))
    if problem:
        print(f"advisories MISSING {problem}")
    else:
        print(f"advisories {'STALE  ' if stale else 'OK     '} trivy-db updated {advisory['updated_at']} "
              f"({advisory.get('age_days')} days old) in {trivy.cache_dir()}")
    return 0


def _observe(args):
    from prism.blackbox import repository
    from prism.scan import config as project_config
    from prism.scan import observe
    root = Path(args.project).expanduser().resolve(strict=True)
    config = project_config.load(root)
    for problem in config.problems:
        print(f"prism: {problem}", file=sys.stderr)
    service = next((s for s in config.runtime if s.name == args.service), None)
    if service is None:
        names = ", ".join(s.name for s in config.runtime) or "none"
        raise ValueError(f"prism.toml in {root} authorizes no runtime service named {args.service!r} "
                         f"(configured: {names}).")
    project_id = repository.project_id(repository.checkout_identity(root))

    def ready(port, path):
        print(f"PRISM observe: send {service.name} test traffic to http://127.0.0.1:{port}/ "
              f"(forwarding to {service.target}). Recording to {path}. Press Ctrl+C to stop.", flush=True)

    observe.serve(project_id, service.name, service.target, args.port, ready)
    return 0


def _ui(args):
    from prism.ui.workspace import serve
    if args.run:
        service.read(args.run)
    return serve(args.port, args.run, args.no_browser, args.db)


def build_parser():
    parser = argparse.ArgumentParser(prog="prism", description="PRISM repository security scan (BLACKBOX).")
    parser.add_argument("--version", action="version", version=f"prism {__version__}")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("init", help="Create the private PRISM data folder.")
    scan = commands.add_parser("scan", help="Discover a local folder or ZIP archive, run every applicable check "
                                            "and save the run.")
    scan.add_argument("folder", metavar="PATH", help="A local repository folder or .zip archive.")
    scan.add_argument("--inventory-config", metavar="FILE", help="Explicit read-only RDS configuration for this review.")
    scan.add_argument("--infrastructure", action="store_true", help="Review Terraform JSON and Kubernetes YAML inputs.")
    scan.add_argument("--policy", help="Versioned local policy JSON.")
    scan.add_argument("--environment", help="Environment in the selected policy.")
    scan.add_argument("--snapshot", help="Require this inventory snapshot SHA-256.")
    scan.add_argument("--evaluated-at", help="Replay policy evaluation at an ISO 8601 timestamp.")
    scan.add_argument("--baseline", metavar="RUN_ID", help="Compare with an earlier run of the same project.")
    scan.add_argument("--checks", metavar="IDS", help="Comma-separated subset of checks (default: all applicable).")
    scan.add_argument("--json", action="store_true")
    rerun = commands.add_parser("rerun", help="Scan the project of RUN_ID again and compare with it.")
    rerun.add_argument("run_id")
    rerun.add_argument("--evaluated-at", help="Replay the stored policy at this timestamp.")
    rerun.add_argument("--json", action="store_true")
    tools_cmd = commands.add_parser("tools", help="Show scanner availability, versions and advisory freshness.")
    tools_cmd.add_argument("--update", action="store_true",
                           help="Download Trivy advisory data into PRISM's cache (needs network access).")
    observe_cmd = commands.add_parser("observe", help="Record test traffic of an authorized local service.")
    observe_cmd.add_argument("service", help="Name of a runtime.services entry in the project's prism.toml.")
    observe_cmd.add_argument("--project", default=".", help="Repository folder (default: current directory).")
    observe_cmd.add_argument("--port", type=int, default=0, help="Local port for the recording proxy.")
    commands.add_parser("runs", help="List saved runs, newest first.")
    show = commands.add_parser("show", help="Show a saved run.")
    show.add_argument("run_id")
    show.add_argument("--json", action="store_true")
    findings_cmd = commands.add_parser("findings", help="List a run's findings with filters and sorting.")
    _add_filters(findings_cmd)
    findings_cmd.add_argument("--limit", type=int, default=0, metavar="N", help="List at most N findings.")
    findings_cmd.add_argument("--detail", action="store_true", help="Also print evidence, fix, note and key.")
    findings_cmd.add_argument("--format", choices=("table", "csv", "json"), default="table")
    triage_cmd = commands.add_parser(
        "triage", help="Label findings open, in progress, accepted risk or false positive (local only).")
    _add_filters(triage_cmd)
    triage_cmd.add_argument("findings", nargs="*", metavar="FINDING",
                            help="Finding number from `prism findings`, or at least 6 characters of its key.")
    triage_cmd.add_argument("--set", required=True, metavar="STATUS",
                            help="open, in-progress, accepted-risk or false-positive.")
    triage_cmd.add_argument("--note", help="Short note kept with the label on this machine.")
    triage_cmd.add_argument("--all-matching", action="store_true",
                            help="Label every finding that passes the filters.")
    compare = commands.add_parser("compare", help="Compare a baseline run with a later run.")
    compare.add_argument("baseline_run_id")
    compare.add_argument("rerun_run_id")
    compare.add_argument("--json", action="store_true")
    recommend = commands.add_parser("recommend", help="Preview, then optionally send, redacted evidence for advice.")
    recommend.add_argument("run_id")
    recommend.add_argument("--provider", choices=sorted(providers.PROVIDERS), required=True)
    recommend.add_argument("--model", required=True, help="Model ID offered by the selected provider.")
    recommend.add_argument("--send", action="store_true", help="Send the previewed evidence.")
    recommend.add_argument("--approve", metavar="TOKEN", help="Approval token printed by the preview.")
    commands.add_parser("providers", help="List supported AI providers and whether a key is configured.")
    ui = commands.add_parser("ui", help="Open the local PRISM workspace on 127.0.0.1.")
    ui.add_argument("--run", metavar="RUN_ID", help="Open this saved run.")
    ui.add_argument("--port", type=int, default=DEFAULT_PORT)
    ui.add_argument("--db", default=os.getenv("PRISM_TEAM_DB", str(Path.home()/".prism-team"/"team.db")), help="Existing or new local team database.")
    ui.add_argument("--no-browser", action="store_true")
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        if args.command == "init":
            (runs.home() / "runs").mkdir(mode=0o700, parents=True, exist_ok=True)
            print(runs.home())
        elif args.command == "scan":
            return _emit(service.scan(args.folder, baseline_run_id=args.baseline, checks=_checks(args.checks),
                                      progress=_progress, policy=args.policy, environment=args.environment,
                                      evaluated_at=args.evaluated_at, snapshot=args.snapshot, infrastructure=args.infrastructure,
                                      inventory_config=args.inventory_config), args.json)
        elif args.command == "rerun":
            return _emit(service.rerun(args.run_id, progress=_progress, evaluated_at=args.evaluated_at), args.json)
        elif args.command == "tools":
            return _tools(args)
        elif args.command == "observe":
            return _observe(args)
        elif args.command == "runs":
            for run in service.list_runs():
                print(f"{run['run_id']}  {run['created']}  {run['decision']:10}  {run['root'] or '(earlier format)'}"
                      + (f"  baseline {run['baseline_run_id']}" if run["baseline_run_id"] else ""))
        elif args.command == "show":
            return _emit(service.read(args.run_id), args.json)
        elif args.command == "findings":
            return _findings(args)
        elif args.command == "triage":
            return _triage(args)
        elif args.command == "compare":
            comparison = service.compare_runs(args.baseline_run_id, args.rerun_run_id)
            if args.json:
                print(json.dumps(comparison, indent=2, sort_keys=True))
            else:
                _print_comparison(comparison)
        elif args.command == "recommend":
            return _recommend(args)
        elif args.command == "providers":
            for name, provider in providers.PROVIDERS.items():
                state = "key configured" if providers.resolve_key(name) else "no key"
                print(f"{name:10} {provider.label:10} {provider.key_env:18} {state}")
        elif args.command == "ui":
            _ui(args)
    except BrokenPipeError:
        # The reader (for example `head`) closed the pipe; stop quietly like other command-line tools.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 0
    except (ValueError, OSError, providers.AdviceError) as error:
        print(f"prism: {error}", file=sys.stderr)
        return ERROR_EXIT
    return 0
