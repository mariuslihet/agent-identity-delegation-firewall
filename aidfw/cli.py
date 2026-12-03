import argparse
import json
import re
import sqlite3
import sys
from pathlib import Path

from .firewall import DEFAULT_POLICY, Firewall
from .inspection import workflow_report
from .model import LocalModel
from .policy import LOCAL_ENDPOINT, Refusal
from .scenario import CASES, resume_scenario, run_scenario
from .state import private_file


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


def app(directory):
    config = configuration(directory)
    model = LocalModel(runtime_store=directory / "runtime", **config["model"]) if "model" in config else None
    return Firewall(directory, config["policy"], model)


def build_parser():
    parser = argparse.ArgumentParser(prog="aidfw", description="Local agent identity and delegation firewall")
    parser.add_argument("--state", type=Path, default=Path(".aidfw"), help="Local state directory")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("init")
    configure = sub.add_parser("model-configure")
    configure.add_argument("--ollama", type=Path, required=True)
    configure.add_argument("--store", type=Path, required=True)
    configure.add_argument("--timeout-ms", type=int, default=60000)
    configure.add_argument("--memory-mib", type=int, default=8192)
    sub.add_parser("model-check")
    for command in ("mint", "delegate", "execute", "scenario-resume"):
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
    sub.add_parser("operator-id", help="Show the automatically assigned local operator ID")
    audit = sub.add_parser("audit-verify")
    audit.add_argument("--checkpoint", type=Path, help="Compare against a previously saved verification report")
    inspect = sub.add_parser("inspect")
    inspect.add_argument("workflow")
    inspect.add_argument("run")
    control = sub.add_parser("workflow-state")
    control.add_argument("workflow")
    control.add_argument("run")
    control.add_argument("desired_state", choices=("active", "paused"), metavar="STATE")
    control.add_argument("--operator", help="Override the local operator ID")
    control.add_argument("--reason", required=True)
    scene = sub.add_parser("scenario")
    scene.add_argument("case", choices=CASES)
    scene.add_argument("--note")
    serve = sub.add_parser("serve")
    serve.add_argument("--port", type=int, default=8765)
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    command, directory = args.command, args.state.resolve()
    firewall = None
    try:
        if command == "model-configure":
            directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            settings = {"executable": str(args.ollama.resolve(strict=True)), "source_store": str(args.store.resolve(strict=True)),
                        "timeout_ms": args.timeout_ms, "memory_mib": args.memory_mib}
            model = LocalModel(runtime_store=directory / "runtime", **settings)
            config = {**configuration(directory), "model": settings}
            result = {"status": "configured", "model": model.verify_weights()}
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
        else:
            firewall = app(directory)
            if command == "init":
                result = {"status": "initialized", "state": str(directory), "policy": firewall.policy_id}
            elif command == "model-check":
                if firewall.model is None:
                    raise ValueError("Configure the local model first.")
                result = firewall.model.evaluate({"action": "read", "resource": "record:workspace/sundial",
                                                  "intent": "Read the engraving catalogue", "role": "worker"})
            elif command in {"mint", "delegate", "execute", "scenario-resume"}:
                payload = json.load(sys.stdin) if args.request == "-" else json.loads(Path(args.request).read_text(encoding="utf-8-sig"))
                if not isinstance(payload, dict):
                    raise ValueError("Supply a JSON object.")
                result = resume_scenario(firewall, **payload) if command == "scenario-resume" else getattr(firewall, command)(**payload)
            elif command == "revoke":
                result = firewall.revoke(args.id)
            elif command == "rotate":
                result = firewall.rotate(args.grace_ms)
            elif command == "approve":
                operator = args.operator if args.operator is not None else firewall.state.local_operator()
                result = firewall.decide_approval(args.id, args.decision, operator)
            elif command == "operator-id":
                result = {"operator_id": firewall.state.local_operator()}
            elif command == "scenario":
                result = run_scenario(firewall, args.case, args.note)
            elif command == "inspect":
                with firewall.state.transaction() as db:
                    result = workflow_report(db, args.workflow, args.run)
            elif command == "workflow-state":
                operator = args.operator if args.operator is not None else firewall.state.local_operator()
                result = firewall.set_workflow_state(args.workflow, args.run, args.desired_state, operator, args.reason)
            else:
                from .web import serve

                serve(firewall, args.port)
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
    return 2 if result.get("valid") is False or result.get("status") in {"error", "denied", "fallback"} else 0
