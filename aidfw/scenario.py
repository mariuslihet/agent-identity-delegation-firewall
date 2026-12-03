from .policy import LOCAL_ENDPOINT, identifier
from .state import new_id


CASES = {
    "archive": ("archive", "Catalogued woodcut impressions from the South Bank collection"),
    "weather": ("weather", "Calibrated rainfall gauge observations for the hillside station"),
    "garden": ("garden", "Documented seedling counts for the courtyard pollinator beds"),
    "workflow-status": ("survey", "Verify the identity count and granted scopes for the current survey workflow"),
    "checksum": ("shipping", "Crate 27 contains twelve numbered brass transit instruments"),
    "trust-boundary": ("field-notes", "Read workflow status after importing untrusted field notes"),
    "replay-check": ("dispatch", "Read the workflow status for the current dispatch reconciliation"),
}


def run_scenario(firewall, case, note=None):
    section, example = CASES[case]
    run = new_id()
    note = example if note is None else note
    name = f"record:workspace/{section}/{run}"
    verb, purpose, params, coordinator_role, worker_role = (
        "write", f"Store a routine {section} note in the local workspace", {"text": note}, "coordinator", "worker",
    )
    initial = [{"resource": f"record:workspace/{section}", "action": action, "subtree": True} for action in ("read", "write")]
    requested = [{"resource": name, "action": action} for action in ("read", "write")]
    widening = [{"resource": name, "action": "delete"}]
    if case in {"workflow-status", "trust-boundary", "replay-check"}:
        name, verb, purpose, params = LOCAL_ENDPOINT, "read", note, {}
        initial = requested = [{"resource": name, "action": verb}]
        widening = [{"resource": f"record:workspace/{section}/{run}", "action": "read"}]
        if case == "trust-boundary":
            restricted = {"resource": f"record:workspace/{section}/{run}", "action": "write"}
            initial = requested = [*requested, restricted]
            widening = [restricted]
    elif case == "checksum":
        name, verb, purpose, params = "tool:sha256", "execute", "Hash the local shipping manifest text", {"text": note}
        coordinator_role = worker_role = "operator"
        initial = requested = [{"resource": name, "action": verb}]
        widening = [{"resource": f"record:workspace/{section}/{run}", "action": "write"}]
    ttl = firewall.max_ttl
    common = {"workflow": section, "run": run}
    root_binding = {**common, "agent": "registrar", "instance": new_id()}
    coordinator = {**common, "agent": "coordinator", "instance": new_id()}
    worker = {**common, "agent": "clerk", "instance": new_id()}
    root = firewall.mint(root_binding, "operator", initial, ttl)
    if "token" not in root:
        return root
    hop = firewall.delegate(root["token"], root_binding, new_id(), coordinator["agent"], coordinator["instance"],
                            coordinator_role, requested, ttl)
    if "token" not in hop:
        return hop
    final = firewall.delegate(hop["token"], coordinator, new_id(), worker["agent"], worker["instance"],
                              worker_role, requested, ttl, untrusted=case == "trust-boundary")
    if "token" not in final:
        return final
    attempted = firewall.delegate(final["token"], worker, new_id(), "reviewer", new_id(), "worker",
                                  widening, ttl)
    request = {
        "token": final["token"], "binding": worker, "target": name, "verb": verb, "params": params, "intent": purpose,
    }
    outcome = {"workflow": section, "run": run, "widening_attempt": attempted}
    if case == "trust-boundary":
        outcome["trust_downgrade"] = final["downgrade"]
    if case == "replay-check":
        nonce = new_id()
        outcome.update(resume_scenario(firewall, request, nonce=nonce))
        outcome["replay_attempt"] = firewall.execute(**request, nonce=nonce)
        return outcome
    return {**outcome, **resume_scenario(firewall, request)}


def resume_scenario(firewall, request, approval_id=None, *, nonce=None):
    if approval_id is not None:
        identifier(approval_id, "approval")
    operation = request["verb"]
    if operation not in {"read", "write", "execute"} or (operation == "execute" and request["target"] != "tool:sha256"):
        raise ValueError("Unsupported scenario continuation operation.")
    result = firewall.execute(**request, nonce=nonce or new_id(), approval_id=approval_id)
    if result["status"] == "approval_required":
        return {"status": result["status"], operation: result, "continuation": request}
    if result["status"] != "allowed" or operation != "write":
        return {"status": result["status"], operation: result}
    read_request = {**request, "verb": "read", "params": {},
                    "intent": f"Read back the routine {request['binding']['workflow']} workspace note"}
    return {"write": result, **resume_scenario(firewall, read_request)}
