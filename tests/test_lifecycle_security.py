import pytest

from paca.authority import AuthorityLineage
from paca.lifecycle import (
    LifecyclePhase,
    LifecycleSecurityController,
    LifecycleSecurityError,
    LifecycleSecurityPolicy,
)
from paca.provenance import Arg, Label
from paca.runtime import Capability, Request, Tool


def _tool(name="mail"):
    return Tool(
        name=name,
        version="1.0.0",
        description="test tool",
        schema=("to", "body"),
        implementation_digest="a" * 64,
    )


def _request(
    *,
    action="send_email",
    trusted=True,
    complete=True,
    tool=True,
    task="task-1",
    purpose="test",
    policy_epoch=7,
):
    label = Label(
        "trusted" if trusted else "untrusted",
        tenant="acme",
        origins=frozenset({"connector"}),
    )
    ref = frozenset({"lineage-1"}) if complete else frozenset()
    arg = Arg(
        "bob@corp.example" if action == "send_email" else "inbox",
        label,
        ref,
        not complete,
    )
    body = Arg("report", label, ref, not complete)
    manifest = _tool() if tool else None
    capability = Capability(
        cap_id="cap-1",
        principal="agent-1",
        tenant="acme",
        task_id=task,
        role="assistant",
        grants={action: ("*",)},
        expires=9999999999,
        tool_pins={manifest.name: manifest.hash} if manifest else {},
    )
    capability.authority_lineage = AuthorityLineage.create(
        authority_id="cap-1",
        issuer="issuer-1",
        principal="agent-1",
        tenant="acme",
        task_id=task,
        purpose=purpose,
        policy_epoch=policy_epoch,
        expires=9999999999,
        grants={action: ("*",)},
        max_calls=40,
        audience="paca-test",
    )
    args = {"to": arg, "body": body} if action == "send_email" else {"folder": arg}
    return Request(action, args, capability, 1, tool=manifest)


def _controller(policy: LifecycleSecurityPolicy | None = None):
    controller = LifecycleSecurityController(policy)
    controller.start_session(
        session_id="session-1",
        principal="agent-1",
        tenant="acme",
        task_id="task-1",
        purpose="test",
        policy_epoch=7,
    )
    return controller


def test_untrusted_content_can_be_read_but_not_used_for_egress():
    controller = _controller()
    assert controller.authorize_request(
        _request(action="read_mail", trusted=False, complete=False)
    )
    with pytest.raises(LifecycleSecurityError, match="untrusted content"):
        controller.authorize_request(_request(trusted=False))


def test_consequential_request_requires_complete_lineage_and_pinned_tool():
    controller = _controller()
    with pytest.raises(LifecycleSecurityError, match="complete trusted lineage"):
        controller.authorize_request(_request(complete=False))
    with pytest.raises(LifecycleSecurityError, match="typed tool manifest"):
        controller.authorize_request(_request(tool=False))


def test_session_binding_kill_switch_and_one_use_commit():
    controller = _controller()
    request = _request()
    controller.commit_authorization(request)
    with pytest.raises(LifecycleSecurityError, match="already been committed"):
        controller.commit_authorization(request)
    with pytest.raises(LifecycleSecurityError, match="active session"):
        controller.authorize_request(_request(task="other-task"))
    controller.stop("incident-42")
    with pytest.raises(LifecycleSecurityError, match="stopped"):
        controller.authorize_request(request)
    assert any(event.operation == "kill_switch" for event in controller.audit_events)


def test_authority_purpose_and_policy_epoch_are_continuity_bindings():
    controller = _controller()
    with pytest.raises(LifecycleSecurityError, match="purpose"):
        controller.authorize_request(_request(purpose="unrelated-purpose"))
    with pytest.raises(LifecycleSecurityError, match="policy epoch"):
        controller.authorize_request(_request(policy_epoch=8))


def test_legacy_capability_without_lineage_is_rejected_by_default():
    controller = _controller()
    request = _request()
    request.cap.authority_lineage = None
    with pytest.raises(LifecycleSecurityError, match="immutable authority lineage"):
        controller.authorize_request(request)


def test_committed_effect_receipt_capacity_is_bounded_and_fails_closed():
    policy = LifecycleSecurityPolicy(max_committed_effects=128)
    controller = LifecycleSecurityController(policy)
    controller.start_session(
        session_id="session-capacity",
        principal="agent-1",
        tenant="acme",
        task_id="task-1",
        purpose="test",
        policy_epoch=7,
    )

    for step in range(1, 129):
        request = _request()
        request.step = step
        controller.commit_authorization(request)

    assert len(controller._used_effects) == 128
    overflow = _request()
    overflow.step = 129
    with pytest.raises(LifecycleSecurityError, match="capacity is exhausted"):
        controller.commit_authorization(overflow)
    assert len(controller._used_effects) == 128


def test_one_use_receipts_survive_session_close_and_reopen_in_same_process():
    controller = _controller()
    request = _request()
    controller.commit_authorization(request)

    controller.close_session()
    controller.start_session(
        session_id="session-2",
        principal="agent-1",
        tenant="acme",
        task_id="task-1",
        purpose="test",
        policy_epoch=7,
    )
    with pytest.raises(LifecycleSecurityError, match="already been committed"):
        controller.commit_authorization(request)


def test_plan_approval_requires_the_enforcement_policy_to_be_enabled():
    controller = _controller()

    with pytest.raises(
        LifecycleSecurityError,
        match="approved-plan enforcement is disabled",
    ):
        controller.approve_plan("disabled-plan", [_request()])

    assert controller.approved_plan is None


def test_approved_plan_gate_binds_each_effect_to_its_exact_request():
    controller = _controller(LifecycleSecurityPolicy(require_approved_plan=True))
    request = _request()

    with pytest.raises(LifecycleSecurityError, match="approved lifecycle plan"):
        controller.authorize_request(request)

    approval = controller.approve_plan("plan-1", [request])
    assert approval.plan_id == "plan-1"
    assert approval.step_digests == ((1, request.digest),)
    assert controller.authorize_request(request) == request.digest
    assert controller.commit_authorization(request) == request.digest


def test_plan_approval_audit_does_not_claim_effect_authorization():
    controller = _controller(LifecycleSecurityPolicy(require_approved_plan=True))
    request = _request()

    controller.approve_plan("plan-audit", [request])

    events = controller.audit_events
    assert any(
        event.phase == LifecyclePhase.PLAN.value
        and event.operation == "validate_step"
        and event.decision == "allow"
        for event in events
    )
    assert not any(
        event.phase == LifecyclePhase.EFFECT.value and event.operation == "authorize"
        for event in events
    )

    controller.authorize_request(request)
    assert any(
        event.phase == LifecyclePhase.EFFECT.value and event.operation == "authorize"
        for event in controller.audit_events
    )


def test_approved_plan_rejects_changed_arguments_and_unplanned_steps():
    controller = _controller(LifecycleSecurityPolicy(require_approved_plan=True))
    request = _request()
    controller.approve_plan("plan-1", [request])

    changed = _request()
    original_body = changed.args["body"]
    changed.args["body"] = Arg(
        "modified after plan approval",
        original_body.label,
        original_body.lineage_refs,
        original_body.lineage_incomplete,
    )
    with pytest.raises(LifecycleSecurityError, match="does not match"):
        controller.authorize_request(changed)

    unplanned = _request()
    unplanned.step = 2
    with pytest.raises(LifecycleSecurityError, match="not present"):
        controller.authorize_request(unplanned)


def test_plan_approval_fails_closed_for_untrusted_or_duplicate_steps():
    controller = _controller(LifecycleSecurityPolicy(require_approved_plan=True))
    with pytest.raises(LifecycleSecurityError, match="untrusted content"):
        controller.approve_plan(
            "poisoned-plan",
            [_request(trusted=False)],
        )
    assert controller.approved_plan is None

    first = _request()
    second = _request()
    with pytest.raises(LifecycleSecurityError, match="duplicate step"):
        controller.approve_plan("duplicate-plan", [first, second])
    assert controller.approved_plan is None


def test_only_one_plan_can_be_approved_per_session_and_close_clears_it():
    controller = _controller(LifecycleSecurityPolicy(require_approved_plan=True))
    controller.approve_plan("plan-1", [_request()])
    with pytest.raises(LifecycleSecurityError, match="already approved"):
        controller.approve_plan("plan-2", [_request()])
    assert controller.approved_plan is not None

    controller.close_session()
    assert controller.approved_plan is None


def test_close_session_invalidates_plan_before_reentrant_audit_callback():
    controller_ref = {}
    reentry_errors = {}

    def audit_sink(event):
        if event.phase != LifecyclePhase.SHUTDOWN.value or event.operation != "close":
            return
        controller = controller_ref["controller"]
        assert controller.session is None
        with pytest.raises(LifecycleSecurityError, match="active lifecycle session"):
            controller.approve_plan("reentrant-plan", [_request()])
        with pytest.raises(LifecycleSecurityError, match="transition is in progress"):
            controller.start_session(
                session_id="session-2",
                principal="agent-1",
                tenant="acme",
                task_id="task-1",
                purpose="test",
                policy_epoch=7,
            )
        reentry_errors["blocked"] = True

    controller = LifecycleSecurityController(
        LifecycleSecurityPolicy(require_approved_plan=True),
        audit_sink=audit_sink,
    )
    controller_ref["controller"] = controller
    controller.start_session(
        session_id="session-1",
        principal="agent-1",
        tenant="acme",
        task_id="task-1",
        purpose="test",
        policy_epoch=7,
    )
    controller.approve_plan("original-plan", [_request()])

    controller.close_session()

    assert reentry_errors == {"blocked": True}
    assert controller.session is None
    assert controller.approved_plan is None
    close_event = next(
        event for event in controller.audit_events if event.operation == "close"
    )
    assert close_event.session_id == "session-1"
    assert close_event.principal == "agent-1"


def test_effect_audit_callbacks_cannot_close_session_and_return_authorization():
    def controller_for(callback):
        holder = {}

        def audit_sink(event):
            callback(holder["controller"], event)

        controller = LifecycleSecurityController(audit_sink=audit_sink)
        holder["controller"] = controller
        controller.start_session(
            session_id="session-1",
            principal="agent-1",
            tenant="acme",
            task_id="task-1",
            purpose="test",
            policy_epoch=7,
        )
        return controller

    request = _request()

    def close_during_authorization(controller, event):
        if (
            event.phase == LifecyclePhase.EFFECT.value
            and event.operation == "authorize"
            and event.decision == "allow"
        ):
            controller.close_session()

    authorize_controller = controller_for(close_during_authorization)
    with pytest.raises(
        LifecycleSecurityError,
        match="active lifecycle session changed during request audit",
    ):
        authorize_controller.authorize_request(request)
    assert authorize_controller.session is None

    def close_during_commit(controller, event):
        if (
            event.phase == LifecyclePhase.COMMIT.value
            and event.operation == "effect_authorized"
        ):
            controller.close_session()

    commit_controller = controller_for(close_during_commit)
    with pytest.raises(
        LifecycleSecurityError,
        match="active lifecycle session changed during commit audit",
    ):
        commit_controller.commit_authorization(request)
    assert commit_controller.session is None


def test_approved_plan_dependencies_block_until_runtime_records_executor_success():
    controller = _controller(LifecycleSecurityPolicy(require_approved_plan=True))
    first = _request()
    first.step = 1
    dependent = _request()
    dependent.step = 2

    approval = controller.approve_plan(
        "dependent-plan",
        [first, dependent],
        dependencies={2: (1,)},
    )
    assert approval.dependencies == ((1, ()), (2, (1,)))

    with pytest.raises(
        LifecycleSecurityError,
        match="dependencies have not completed successfully",
    ):
        controller.authorize_request(dependent)

    # Final authorization is consumed before executor dispatch. It is not
    # itself evidence that the predecessor executor returned successfully.
    controller.commit_authorization(first)
    with pytest.raises(
        LifecycleSecurityError,
        match="dependencies have not completed successfully",
    ):
        controller.authorize_request(dependent)

    controller._record_executor_success(first)
    assert controller.authorize_request(dependent) == dependent.digest


def test_approved_plan_dependency_graph_rejects_cycles_and_unknown_steps():
    controller = _controller(LifecycleSecurityPolicy(require_approved_plan=True))
    first = _request()
    first.step = 1
    second = _request()
    second.step = 2

    with pytest.raises(LifecycleSecurityError, match="contain a cycle"):
        controller.approve_plan(
            "cyclic-plan",
            [first, second],
            dependencies={1: (2,), 2: (1,)},
        )
    assert controller.approved_plan is None

    with pytest.raises(LifecycleSecurityError, match="outside the approved plan"):
        controller.approve_plan(
            "unknown-dependency-plan",
            [first, second],
            dependencies={2: (3,)},
        )
    assert controller.approved_plan is None


def test_approved_plan_rejects_invalid_dependency_edges():
    controller = _controller(LifecycleSecurityPolicy(require_approved_plan=True))
    first = _request()
    first.step = 1
    second = _request()
    second.step = 2

    with pytest.raises(LifecycleSecurityError, match="cannot depend on itself"):
        controller.approve_plan(
            "self-dependency-plan",
            [first, second],
            dependencies={1: (1,)},
        )

    with pytest.raises(LifecycleSecurityError, match="duplicate dependency"):
        controller.approve_plan(
            "duplicate-dependency-plan",
            [first, second],
            dependencies={2: (1, 1)},
        )

    with pytest.raises(LifecycleSecurityError, match="non-negative integer"):
        controller.approve_plan(
            "boolean-dependency-plan",
            [first, second],
            dependencies={2: (True,)},
        )
    assert controller.approved_plan is None


def test_executor_success_cannot_be_recorded_without_consumed_authorization():
    controller = _controller(LifecycleSecurityPolicy(require_approved_plan=True))
    request = _request()
    controller.approve_plan("premature-completion-plan", [request])

    with pytest.raises(
        LifecycleSecurityError,
        match="before final effect authorization",
    ):
        controller._record_executor_success(request)

    assert not any(
        event.operation == "executor_returned" and event.decision == "allow"
        for event in controller.audit_events
    )


def test_label_defaults_to_untrusted_without_authenticated_adapter_evidence():
    label = Label()
    assert label.integrity == "untrusted"


def test_arg_and_derived_value_never_gain_trust_from_missing_labels():
    raw = Arg("attacker-controlled text")
    assert raw.label.integrity == "untrusted"

    transformed = Arg("model-generated summary")
    assert transformed.label.integrity == "untrusted"

    combined = Label.join()
    assert combined.integrity == "untrusted"


def test_durable_lifecycle_receipt_survives_controller_restart(tmp_path):
    from paca.lifecycle_ledger import SQLiteLifecycleEffectLedger

    database = tmp_path / "lifecycle-replay.sqlite3"
    first = LifecycleSecurityController(
        effect_ledger=SQLiteLifecycleEffectLedger(database)
    )
    first.start_session(
        session_id="session-1",
        principal="agent-1",
        tenant="acme",
        task_id="task-1",
        purpose="test",
        policy_epoch=7,
    )
    request = _request()
    first.commit_authorization(request)

    # A new controller and ledger object model a process restart.
    restarted = LifecycleSecurityController(
        effect_ledger=SQLiteLifecycleEffectLedger(database)
    )
    restarted.start_session(
        session_id="session-2",
        principal="agent-1",
        tenant="acme",
        task_id="task-1",
        purpose="test",
        policy_epoch=7,
    )
    with pytest.raises(LifecycleSecurityError, match="durable replay ledger"):
        restarted.commit_authorization(request)


def test_durable_lifecycle_ledger_serializes_duplicate_claims(tmp_path):
    from paca.lifecycle_ledger import SQLiteLifecycleEffectLedger

    database = tmp_path / "lifecycle-replay.sqlite3"
    first = SQLiteLifecycleEffectLedger(database)
    second = SQLiteLifecycleEffectLedger(database)
    digest = "d" * 64

    assert first.claim(
        digest=digest,
        session_id="session-1",
        action="write_file",
        created_at=1_795_600_800.0,
    )
    assert not second.claim(
        digest=digest,
        session_id="session-2",
        action="write_file",
        created_at=1_795_600_801.0,
    )
    assert first.receipt_count() == 1


def test_durable_lifecycle_ledger_fails_closed_at_capacity(tmp_path):
    from paca.lifecycle_ledger import LifecycleLedgerError, SQLiteLifecycleEffectLedger

    ledger = SQLiteLifecycleEffectLedger(
        tmp_path / "lifecycle-replay.sqlite3",
        max_receipts=128,
    )
    for index in range(128):
        digest = f"{index:064x}"
        assert ledger.claim(
            digest=digest,
            session_id="session-capacity",
            action="write_file",
            created_at=1_795_600_800.0 + index,
        )
    with pytest.raises(LifecycleLedgerError, match="capacity is exhausted"):
        ledger.claim(
            digest="f" * 64,
            session_id="session-capacity",
            action="write_file",
            created_at=1_795_600_999.0,
        )
    assert ledger.receipt_count() == 128


def test_lifecycle_controller_fails_closed_when_durable_ledger_storage_is_lost(
    tmp_path,
):
    from paca.lifecycle_ledger import SQLiteLifecycleEffectLedger

    database = tmp_path / "lifecycle-replay.sqlite3"
    ledger = SQLiteLifecycleEffectLedger(database)
    controller = LifecycleSecurityController(effect_ledger=ledger)
    controller.start_session(
        session_id="session-1",
        principal="agent-1",
        tenant="acme",
        task_id="task-1",
        purpose="test",
        policy_epoch=7,
    )
    request = _request()

    # Simulate the ledger file disappearing after controller initialization.
    database.rename(tmp_path / "lifecycle-replay.unavailable")
    with pytest.raises(
        LifecycleSecurityError,
        match="durable lifecycle replay ledger failed closed",
    ):
        controller.commit_authorization(request)

    assert not database.exists()
    assert controller.audit_events[-1].phase == LifecyclePhase.EFFECT.value
    assert controller.audit_events[-1].decision == "deny"
    assert not any(
        event.phase == LifecyclePhase.COMMIT.value for event in controller.audit_events
    )
