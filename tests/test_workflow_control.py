import json

import pytest

from aidfw.firewall import Firewall
from aidfw.inspection import approval_page, workflow_report
from aidfw.scenario import resume_scenario, run_scenario
from test_firewall import binding, capability, execute, hop, mint
from test_integration import cli


def test_pause_blocks_delegated_actions_and_survives_a_restart(tmp_path):
    firewall = Firewall(tmp_path)
    owner = binding("cabinet_inventory")
    target = "record:workspace/cabinets/drawers"
    grant = capability(target)
    root = mint(firewall, owner, grant)
    worker, worker_ctx = hop(firewall, root["token"], owner, "inventory_reader", grant)
    other_owner = binding("cabinet_inventory")
    other = mint(firewall, other_owner, grant)

    paused = firewall.set_workflow_state(owner["workflow"], owner["run"], "paused", "desk_supervisor",
                                         "Reconcile the cabinet inventory before reading further")
    assert paused["status"] == "changed"
    restarted = Firewall(tmp_path)
    assert execute(restarted, worker, worker_ctx, target)["code"] == "WORKFLOW_PAUSED"
    assert hop(restarted, root["token"], owner, "relief_reader", grant)[0]["code"] == "WORKFLOW_PAUSED"
    assert execute(restarted, other, other_owner, target)["status"] == "approval_required"
    with restarted.state.transaction() as db:
        control = workflow_report(db, owner["workflow"], owner["run"])["control"]
        assert control["state"] == "paused" and control["operator"] == "desk_supervisor"
        assert control["revision"] > 0
    assert restarted.set_workflow_state(owner["workflow"], owner["run"], "paused", "desk_supervisor",
                                        "Confirm the current workflow hold")["status"] == "unchanged"
    with restarted.state.transaction() as db:
        assert workflow_report(db, owner["workflow"], owner["run"])["control"]["revision"] == control["revision"]


def test_resume_requires_fresh_approval_and_never_uses_old_grant(tmp_path):
    firewall = Firewall(tmp_path)
    owner = binding("cabinet_repairs")
    target = "record:workspace/cabinets/repairs"
    root = mint(firewall, owner, capability(target, "write"))
    params = {"text": "Replacement hinges signed off by the cabinet maker"}
    before = execute(firewall, root, owner, target, "write", params)
    assert before["status"] == "approval_required"
    before_approval = before["approval_id"]
    assert firewall.decide_approval(before_approval, "approved", "facilities_lead")["status"] == "approved"
    firewall.set_workflow_state(owner["workflow"], owner["run"], "paused", "facilities_lead", "Review intake discrepancies")
    blocked = execute(firewall, root, owner, target, "write", params, approval_id=before_approval)
    assert blocked["code"] == "WORKFLOW_PAUSED"
    firewall.set_workflow_state(owner["workflow"], owner["run"], "active", "facilities_lead", "Finished checking the intake ledger")
    assert execute(firewall, root, owner, target, "write", params, approval_id=before_approval)["code"] == "STEP_UP_REQUIRED"
    after = execute(firewall, root, owner, target, "write", params)
    assert after["status"] == "approval_required"
    after_approval = after["approval_id"]
    assert before_approval != after_approval and after["workflow_revision"] > 0
    with firewall.state.transaction() as db:
        pages = approval_page(firewall, db, None, 2**63 - 1, 10)["approvals"]
        assert {row["id"]: row["review_state"] for row in pages} == {before_approval: "stale", after_approval: "ready"}
        assert db.execute("SELECT COUNT(*) FROM records").fetchone()[0] == 0
    assert firewall.decide_approval(after_approval, "approved", "facilities_lead")["status"] == "approved"
    assert execute(firewall, root, owner, target, "write", params, approval_id=after_approval)["status"] == "allowed"


def test_paused_pending_request_can_be_denied_and_cannot_be_approved(tmp_path):
    firewall = Firewall(tmp_path)
    owner = binding("bound_references")
    target = "record:workspace/references/accession"
    root = mint(firewall, owner, capability(target, "write"))
    waiting = execute(firewall, root, owner, target, "write", {"text": "Binders moved to stack B"})
    approval = waiting["approval_id"]
    firewall.set_workflow_state(owner["workflow"], owner["run"], "paused", "reference_manager",
                                "Verify the destination stack before changing the accession")
    assert firewall.decide_approval(approval, "approved", "reference_manager")["code"] == "WORKFLOW_PAUSED"
    assert firewall.decide_approval(approval, "denied", "reference_manager")["status"] == "denied"


@pytest.mark.parametrize("case", ["trust-boundary", "replay-check"])
def test_new_scenarios_demonstrate_enforcement_and_complete_after_approval(tmp_path, case):
    firewall = Firewall(tmp_path)
    result = run_scenario(firewall, case)
    assert result["widening_attempt"]["code"] == "SCOPE_WIDENING" and result["status"] == "approval_required"
    if case == "trust-boundary":
        assert result["trust_downgrade"]["removed"][0]["action"] == "write"
        assert result["read"]["untrusted"]
    else:
        assert result["replay_attempt"]["code"] == "REPLAY"
    approval_id = result["read"]["approval_id"]
    assert firewall.decide_approval(approval_id, "approved", "field_supervisor")["status"] == "approved"
    completed = resume_scenario(firewall, result["continuation"], approval_id)
    assert completed["read"]["output"]["identities"] == 3


def test_cli_can_pause_resume_and_inspect_workflow(tmp_path):
    firewall = Firewall(tmp_path)
    owner = binding("circulation")
    mint(firewall, owner, capability("record:workspace/circulation"))
    args = (owner["workflow"], owner["run"])
    pause = cli(tmp_path, "workflow-state", *args, "paused", "--operator", "catalogue_lead",
                "--reason", "Confirm the revised catalogue export")
    assert pause.returncode == 0 and json.loads(pause.stdout)["status"] == "changed"
    inspection = cli(tmp_path, "inspect", *args)
    assert json.loads(inspection.stdout)["control"]["state"] == "paused"
    resume = cli(tmp_path, "workflow-state", *args, "active", "--operator", "catalogue_lead",
                 "--reason", "Catalogue export verified")
    assert resume.returncode == 0 and json.loads(resume.stdout)["previous_state"] == "paused"
