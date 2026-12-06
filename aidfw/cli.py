import argparse
import json
import re
import sqlite3
import sys
from pathlib import Path

from .discovery import detect_model
from .firewall import DEFAULT_POLICY, Firewall
from .inspection import verify_workflow_evidence, workflow_evidence, workflow_report
from .permission_controls import controls
from .policy import LOCAL_ENDPOINT, Refusal, positive_int
from .records import compare_record_versions, record_history, record_listing, record_name, record_version
from .recovery import inspect_plan, recent_plans
from .scenario import CASES, resume_scenario, run_scenario
from .state import now_ms, private_file


def configuration(directory):
    path = directory / "config.json"
    if not path.is_file():
        return {"policy": DEFAULT_POLICY}
    config = json.loads(path.read_text(encoding="utf-8"))
    legacy = {key: DEFAULT_POLICY[key] for key in ("max_depth", "max_ttl_ms", "approval_ttl_ms", "max_workflow_actions")}
    legacy["roles"] = {
        name: [scope for scope in grants if scope["resource"] != LOCAL_ENDPOINT]
        for name, grants in DEFAULT_POLICY["roles"].items()
    }
    if config["policy"] == legacy:
        config["policy"] = DEFAULT_POLICY
    return config


def app(directory, *, discover=False, disabled=False):
    config = configuration(directory)
    if not discover and "model" not in config:
        return Firewall(directory, config["policy"])

    def load():
        return detect_model(directory, configuration(directory).get("model"), disabled=disabled)

    model, report = load()
    return Firewall(directory, config["policy"], model, model_setup=report, model_loader=load if discover and not disabled else None)


def build_parser():
    parser = argparse.ArgumentParser(prog="aidfw", description="Local agent identity and delegation firewall")
    parser.add_argument("--state", type=Path, default=Path(".aidfw"), help="Local state directory")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("init")
    configure = sub.add_parser("model-configure")
    configure.add_argument("--ollama", type=Path)
    configure.add_argument("--store", type=Path)
    configure.add_argument("--timeout-ms", type=int, default=60000)
    configure.add_argument("--memory-mib", type=int, default=8192)
    sub.add_parser("model-check")
    sub.add_parser("doctor", help="Check Ollama and local weights without starting inference")
    for command in ("mint", "delegate", "execute", "batch", "scenario-resume", "approval-status"):
        call = sub.add_parser(command)
        call.add_argument("request", help="Path to JSON request, or - for stdin")
    revoke = sub.add_parser("revoke")
    revoke.add_argument("id")
    rotate = sub.add_parser("rotate")
    rotate.add_argument("--grace-ms", type=int, default=0)
    decide = sub.add_parser("approve")
    decide.add_argument("id")
    decide.add_argument("decision", choices=("approved", "denied"))
    decide.add_argument("--operator", help="Override the local operator ID")
    decide.add_argument("--delay-ms", type=int, default=0, help="Wait before the approved action may execute")
    decide.add_argument("--execution-window-ms", type=int, help="Limit how long the approval can be used after activation")
    sub.add_parser("operator-id", help="Show the automatically assigned local operator ID")
    access = sub.add_parser("access-link", help="Print the persistent operator dashboard link")
    access.add_argument("--port", type=int, help="Override the last dashboard port")
    access.add_argument("--rotate", action="store_true", help="Replace the saved key and revoke its previous link")
    audit = sub.add_parser("audit-verify")
    audit.add_argument("--checkpoint", type=Path, help="Compare against a previously saved verification report")
    inspect = sub.add_parser("inspect")
    inspect.add_argument("workflow")
    inspect.add_argument("run")
    evidence = sub.add_parser("workflow-evidence", help="Export the signed report for a workflow")
    evidence.add_argument("workflow")
    evidence.add_argument("run")
    verify_evidence = sub.add_parser("evidence-verify", help="Verify an exported report against this workspace")
    verify_evidence.add_argument("file", type=Path)
    control = sub.add_parser("workflow-state")
    control.add_argument("workflow")
    control.add_argument("run")
    control.add_argument("desired_state", choices=("active", "paused"), metavar="STATE")
    control.add_argument("--operator", help="Override the local operator ID")
    control.add_argument("--reason", required=True)
    lockdown = sub.add_parser("workspace-lockdown", help="Suspend or resume agent activity")
    lockdown.add_argument("action", choices=("lock", "resume"))
    lockdown.add_argument("--reason", required=True)
    budget = sub.add_parser("workflow-budget", help="Set a run's total successful tool call limit")
    budget.add_argument("workflow")
    budget.add_argument("run")
    budget.add_argument("--limit", type=int, help="Omit to remove the limit")
    budget.add_argument("--reason", required=True)
    withdraw = sub.add_parser("withdraw-approval", help="Withdraw an approved request before it is used")
    withdraw.add_argument("approval_id")
    withdraw.add_argument("--reason", required=True)
    dismiss = sub.add_parser("dismiss-approval", help="Close a pending request and allow it to be submitted again")
    dismiss.add_argument("approval_id")
    dismiss.add_argument("--reason", required=True)
    cancel = sub.add_parser("cancel-approval", help="Cancel a pending request using its scoped agent token")
    cancel.add_argument("request", help="Request JSON file, or - for stdin")
    hold = sub.add_parser("resource-hold", help="Block tool calls for a resource")
    hold.add_argument("target")
    hold.add_argument("--verb", choices=("read", "write", "delete", "execute"))
    hold.add_argument("--subtree", action="store_true")
    hold.add_argument("--minutes", type=int, help="Omit to keep the hold in place until released")
    hold.add_argument("--reason", required=True)
    release = sub.add_parser("release-resource-hold", help="Release an active resource hold")
    release.add_argument("hold_id")
    release.add_argument("--reason", required=True)
    sub.add_parser("resource-holds", help="List active resource holds")
    records = sub.add_parser("records", help="List local records and deleted records with saved history")
    records.add_argument("--search", default="")
    records.add_argument("--after")
    records.add_argument("--limit", type=int, default=30)
    history = sub.add_parser("record-history", help="List the signed versions of a record")
    history.add_argument("target")
    history.add_argument("--before", type=int, default=2**63 - 1)
    history.add_argument("--limit", type=int, default=30)
    version = sub.add_parser("record-version", help="Read verified historical record content")
    version.add_argument("target")
    version.add_argument("revision", type=int)
    compare = sub.add_parser("record-compare", help="Compare two signed record versions")
    compare.add_argument("target")
    compare.add_argument("left", type=int)
    compare.add_argument("right", type=int)
    restore = sub.add_parser("record-restore", help="Restore saved content as a new version")
    restore.add_argument("target")
    restore.add_argument("revision", type=int)
    restore.add_argument("--expected-revision", type=int, required=True)
    restore.add_argument("--confirm", required=True, metavar="TARGET")
    restore.add_argument("--reason", required=True)
    prepare_recovery = sub.add_parser("prepare-recovery", help="Prepare an atomic recovery plan from JSON")
    prepare_recovery.add_argument("request", help="Request JSON file, or - for stdin")
    plan = sub.add_parser("recovery-plan", help="Inspect a plan and validate it against current records")
    plan.add_argument("plan_id")
    plans = sub.add_parser("recovery-plans", help="List recent recovery plans")
    plans.add_argument("--limit", type=int, default=20)
    apply_recovery = sub.add_parser("apply-recovery", help="Apply a prepared plan as one transaction")
    apply_recovery.add_argument("plan_id")
    apply_recovery.add_argument("--confirm", required=True, metavar="PLAN_ID")
    cancel_recovery = sub.add_parser("cancel-recovery", help="Cancel a prepared recovery plan")
    cancel_recovery.add_argument("plan_id")
    cancel_recovery.add_argument("--reason", required=True)
    suspend = sub.add_parser("suspend-identity", help="Suspend an identity and its descendants")
    suspend.add_argument("identity_id")
    suspend.add_argument("--minutes", type=int, help="Omit to suspend until released")
    suspend.add_argument("--reason", required=True)
    restrict = sub.add_parser("restrict-identity", help="Block selected permissions for an identity branch")
    restrict.add_argument("identity_id")
    restrict.add_argument("target")
    restrict.add_argument("--verb", choices=("read", "write", "delete", "execute"))
    restrict.add_argument("--subtree", action="store_true")
    restrict.add_argument("--operation", choices=("execute", "delegate", "both"), default="both")
    restrict.add_argument("--minutes", type=int)
    restrict.add_argument("--reason", required=True)
    freeze = sub.add_parser("freeze-delegation", help="Block all new child credentials for an identity branch")
    freeze.add_argument("identity_id")
    freeze.add_argument("--minutes", type=int)
    freeze.add_argument("--reason", required=True)
    step_up = sub.add_parser("step-up-rule", help="Require approval for matching tool calls or delegations")
    step_up.add_argument("target")
    step_up.add_argument("--verb", choices=("read", "write", "delete", "execute"))
    step_up.add_argument("--subtree", action="store_true")
    step_up.add_argument("--role")
    step_up.add_argument("--operation", choices=("execute", "delegate"), default="execute")
    step_up.add_argument("--minutes", type=int, help="Omit to retain the rule until released")
    step_up.add_argument("--reason", required=True)
    release_control = sub.add_parser("release-permission-control", help="Release an active permission control")
    release_control.add_argument("control_type", choices=("identity_suspension", "identity_restriction", "step_up_rule"))
    release_control.add_argument("control_id")
    release_control.add_argument("--reason", required=True)
    sub.add_parser("permission-controls", help="List active suspensions, restrictions, and step-up rules")
    scene = sub.add_parser("scenario")
    scene.add_argument("case", choices=CASES)
    scene.add_argument("--note")
    serve = sub.add_parser("serve")
    serve.add_argument("--port", type=int, help="Dashboard port; use 0 for an available port")
    serve.add_argument("--open", action="store_true", help="Open the dashboard in the default browser")
    serve.add_argument("--no-model", action="store_true", help="Start with conservative approval rules and skip discovery")
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    command, directory = args.command, args.state.resolve()
    firewall = None
    try:
        if command == "access-link":
            from .state import State
            from .web import operator_url

            state = State(directory)
            port = args.port if args.port is not None else state.dashboard_port()
            if not 1 <= port <= 65535:
                raise ValueError("Choose a dashboard port between 1 and 65535.")
            print(operator_url(port, state.operator_access(rotate=args.rotate)))
            return 0
        elif command == "doctor":
            _, result = detect_model(directory, configuration(directory).get("model"))
        elif command == "model-configure":
            directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            config = configuration(directory)
            settings = {**config.get("model", {}), "timeout_ms": args.timeout_ms, "memory_mib": args.memory_mib}
            if args.ollama is not None:
                settings["executable"] = str(args.ollama)
            if args.store is not None:
                settings["source_store"] = str(args.store)
            model, report = detect_model(directory, settings)
            if model is None:
                print(json.dumps(report, indent=2))
                return 2
            result = {"status": "configured", "model": model.verify_weights()}
            config["model"] = {**settings, "executable": str(model.exe), "source_store": str(model.source)}
            path = directory / "config.json"
            from .state import new_id

            pending = directory / ("config." + new_id() + ".json")
            try:
                private_file(pending, (json.dumps(config, indent=2) + "\n").encode())
                pending.replace(path)
            finally:
                pending.unlink(missing_ok=True)
        elif command == "audit-verify":
            from .state import State

            state = State(directory, initialize=False)
            anchor = json.loads(args.checkpoint.read_text(encoding="utf-8-sig")) if args.checkpoint else None
            if args.checkpoint and (
                not isinstance(anchor, dict) or anchor.get("valid") is not True
                or type(anchor.get("entries")) is not int or anchor["entries"] < 0
                or not isinstance(anchor.get("head"), str) or not re.fullmatch(r"[a-f0-9]{64}", anchor["head"])
            ):
                raise ValueError("Provide a successful audit verification report as the checkpoint.")
            with state.transaction(check_audit=False) as db:
                result = state.inspect_audit(db, anchor=anchor)
        elif command == "evidence-verify":
            from .state import State

            state = State(directory, initialize=False)
            evidence = json.loads(args.file.read_text(encoding="utf-8-sig"))
            with state.transaction(check_audit=False) as db:
                result = verify_workflow_evidence(state, db, evidence)
        else:
            discover = command in {"serve", "model-check", "delegate", "execute", "batch", "scenario", "scenario-resume"}
            firewall = app(directory, discover=discover, disabled=getattr(args, "no_model", False))
            if command == "init":
                result = {"status": "initialized", "state": str(directory), "policy": firewall.policy_id}
            elif command == "model-check":
                if firewall.model is None:
                    result = firewall.model_setup
                else:
                    result = firewall.model.evaluate({"action": "read", "resource": "record:workspace/sundial",
                                                      "intent": "Read the engraving catalogue", "role": "worker"})
            elif command in {"mint", "delegate", "execute", "batch", "scenario-resume", "cancel-approval", "approval-status"}:
                payload = json.load(sys.stdin) if args.request == "-" else json.loads(Path(args.request).read_text(encoding="utf-8-sig"))
                if not isinstance(payload, dict):
                    raise ValueError("Supply a JSON object.")
                result = (resume_scenario(firewall, **payload) if command == "scenario-resume"
                          else getattr(firewall, command.replace("-", "_"))(**payload))
            elif command == "revoke":
                result = firewall.revoke(args.id)
            elif command == "rotate":
                result = firewall.rotate(args.grace_ms)
            elif command == "approve":
                operator = args.operator if args.operator is not None else firewall.state.local_operator()
                result = firewall.decide_approval(args.id, args.decision, operator, args.delay_ms, args.execution_window_ms)
            elif command == "operator-id":
                result = {"operator_id": firewall.state.local_operator()}
            elif command == "scenario":
                result = run_scenario(firewall, args.case, args.note)
            elif command == "inspect":
                with firewall.state.transaction() as db:
                    result = workflow_report(db, args.workflow, args.run)
            elif command == "workflow-evidence":
                with firewall.state.transaction() as db:
                    result = workflow_evidence(firewall.state, db, args.workflow, args.run)
            elif command == "workflow-state":
                operator = args.operator if args.operator is not None else firewall.state.local_operator()
                result = firewall.set_workflow_state(args.workflow, args.run, args.desired_state, operator, args.reason)
            elif command == "workspace-lockdown":
                result = firewall.set_workspace_lockdown(args.action == "lock", firewall.state.local_operator(), args.reason)
            elif command == "workflow-budget":
                result = firewall.set_workflow_budget(args.workflow, args.run, args.limit, firewall.state.local_operator(), args.reason)
            elif command == "withdraw-approval":
                result = firewall.withdraw_approval(args.approval_id, firewall.state.local_operator(), args.reason)
            elif command == "dismiss-approval":
                result = firewall.dismiss_approval(args.approval_id, firewall.state.local_operator(), args.reason)
            elif command == "resource-hold":
                result = firewall.create_resource_hold(args.target, args.verb, args.subtree, args.minutes,
                                                       firewall.state.local_operator(), args.reason)
            elif command == "release-resource-hold":
                result = firewall.release_resource_hold(args.hold_id, firewall.state.local_operator(), args.reason)
            elif command == "resource-holds":
                from .holds import resource_holds

                with firewall.state.transaction() as db:
                    result = resource_holds(db, now_ms())
            elif command in {"records", "record-history", "record-version", "record-compare"}:
                with firewall.state.transaction() as db:
                    if command == "records":
                        after = record_name(args.after) if args.after else ""
                        result = record_listing(db, after, positive_int(args.limit, "page size", 200), args.search)
                    else:
                        target = record_name(args.target)
                        if command == "record-history":
                            before = positive_int(args.before, "record cursor", 2**63 - 1)
                            result = record_history(db, target, before, positive_int(args.limit, "page size", 200))
                        elif command == "record-version":
                            result = record_version(db, target, positive_int(args.revision, "record version", 2**63 - 1))
                        else:
                            left, right = (positive_int(value, "record version", 2**63 - 1) for value in (args.left, args.right))
                            result = compare_record_versions(db, target, left, right)
            elif command == "record-restore":
                result = firewall.restore_record(args.target, args.revision, args.expected_revision, args.confirm,
                                                 firewall.state.local_operator(), args.reason)
            elif command == "prepare-recovery":
                payload = json.load(sys.stdin) if args.request == "-" else json.loads(Path(args.request).read_text(encoding="utf-8-sig"))
                if not isinstance(payload, dict) or "operator" in payload:
                    raise ValueError("Provide a JSON object with the recovery selection and a reason.")
                result = firewall.prepare_recovery(operator=firewall.state.local_operator(), **payload)
            elif command in {"recovery-plan", "recovery-plans"}:
                with firewall.state.transaction() as db:
                    if command == "recovery-plan":
                        result = inspect_plan(db, args.plan_id, now_ms())
                    else:
                        result = recent_plans(db, positive_int(args.limit, "page size", 200), now_ms())
            elif command == "apply-recovery":
                result = firewall.apply_recovery(args.plan_id, args.confirm, firewall.state.local_operator())
            elif command == "cancel-recovery":
                result = firewall.cancel_recovery(args.plan_id, firewall.state.local_operator(), args.reason)
            elif command == "suspend-identity":
                result = firewall.suspend_identity(args.identity_id, firewall.state.local_operator(), args.reason, args.minutes)
            elif command in {"restrict-identity", "freeze-delegation"}:
                options = ({"target": args.target, "verb": args.verb, "subtree": args.subtree, "operation": args.operation}
                           if command == "restrict-identity" else {"operation": "delegate"})
                result = firewall.restrict_identity(args.identity_id, firewall.state.local_operator(), args.reason,
                                                    duration_minutes=args.minutes, **options)
            elif command == "step-up-rule":
                result = firewall.create_step_up_rule(args.target, firewall.state.local_operator(), args.reason,
                                                      verb=args.verb, subtree=args.subtree, role=args.role,
                                                      duration_minutes=args.minutes, operation=args.operation)
            elif command == "release-permission-control":
                result = firewall.release_permission_control(args.control_type, args.control_id,
                                                             firewall.state.local_operator(), args.reason)
            elif command == "permission-controls":
                with firewall.state.transaction() as db:
                    timestamp = now_ms()
                    result = {"identity_suspensions": controls(db, "identity_suspension", timestamp)["active"],
                              "identity_restrictions": controls(db, "identity_restriction", timestamp)["active"],
                              "step_up_rules": controls(db, "step_up_rule", timestamp)["active"]}
            else:
                from .web import serve

                serve(firewall, args.port, open_browser=args.open)
                return 0
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, sqlite3.Error) as error:
        result = error.payload if isinstance(error, Refusal) else {"status": "error", "message": str(error)}
    except KeyboardInterrupt:
        return 130
    finally:
        if firewall is not None and firewall.model is not None:
            firewall.model.close()
    print(json.dumps(result, indent=2))
    if result.get("status") == "approval_required":
        return 3
    return 2 if result.get("valid") is False or result.get("status") in {"error", "denied", "fallback", "needs_setup"} else 0
