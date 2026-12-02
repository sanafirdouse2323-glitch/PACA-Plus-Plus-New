from __future__ import annotations

import asyncio
import hashlib
import json
import os
import sqlite3
import sys
import threading
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from paca.authority_runtime import (
    CapabilityAuthenticationError,
    Ed25519CapabilityAuthority,
    HMACCapabilityAuthority,
    SQLiteAuthorityRegistry,
)
from paca.durable import SQLiteProvenanceRepository
from paca.filesystem_commit import FilesystemFencedResourceExecutor
from paca.memory import (
    HMACAgentMessageCodec,
    MemoryAccessDenied,
    PACAAgentRuntime,
    SQLiteMemoryValueStore,
    TrustedConnectorAdapter,
    TrustedMemoryAdapter,
    canonical_value_bytes,
)
from paca.resource_commit import (
    FencedResourceExecutor,
    ResourceCommitDenied,
    SQLiteFencedResourceExecutor,
)
from paca.runtime import Decision, Request, Tool
from paca.secure_io import SecurePathUnavailable


def _write_tool() -> Tool:
    return Tool(
        "write_file", "1.0", "Write a file to the workspace", ("path", "content")
    )


def _environment(
    tmp_path,
    *,
    max_calls=40,
    asymmetric=False,
    resource_path="/acme/reports/report.txt",
    task_id="task-fence",
    content_text="approved report body",
):
    now = [1_000]

    def clock():
        return now[0]

    registry = SQLiteAuthorityRegistry(tmp_path / "authority.sqlite3", clock=clock)
    callbacks = {
        "identity_verifier": lambda principal, tenant: bool(
            principal and tenant == "acme"
        ),
        "task_context_verifier": lambda principal, tenant, requested_task_id, purpose: (
            principal == "agent-a"
            and tenant == "acme"
            and requested_task_id == task_id
            and purpose == "write-report"
        ),
        "clock": clock,
    }
    verifier = None
    if asymmetric:
        private_seed = b"E" * 32
        private = Ed25519PrivateKey.from_private_bytes(private_seed)
        public_key = private.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        issuer = Ed25519CapabilityAuthority(
            registry,
            issuer_id="fenced-test-issuer",
            key_id="ed-fenced-test-key",
            audience="fenced-test-runtime",
            private_key=private_seed,
            **callbacks,
        )
        verifier = Ed25519CapabilityAuthority(
            registry,
            issuer_id="fenced-test-issuer",
            key_id="ed-fenced-test-key",
            audience="fenced-test-runtime",
            public_key=public_key,
            **callbacks,
        )
        resource_authority = verifier
    else:
        issuer = HMACCapabilityAuthority(
            registry,
            issuer_id="fenced-test-issuer",
            key_id="fenced-test-key",
            key=b"R" * 32,
            audience="fenced-test-runtime",
            **callbacks,
        )
        resource_authority = issuer
    tool = _write_tool()
    signed = issuer.issue(
        principal="agent-a",
        tenant="acme",
        task_id=task_id,
        purpose="write-report",
        grants={
            "mem_read": ("mem/*",),
            "mem_write": ("mem/*",),
            "write_file": ("/acme/*",),
        },
        expires_at=2_000,
        max_calls=max_calls,
        max_fanout=2,
        tool_pins={"write_file": tool.hash},
    )
    repository = SQLiteProvenanceRepository(tmp_path / "lineage.sqlite3")
    values = SQLiteMemoryValueStore(tmp_path / "values.sqlite3")
    memory = TrustedMemoryAdapter(
        repository,
        values,
        issuer,
        authorize=lambda _context, _node: True,
        clock=clock,
    )
    messages = HMACAgentMessageCodec(
        b"S" * 32,
        issuer,
        repository,
        memory=memory,
        clock=clock,
    )
    connector = TrustedConnectorAdapter(
        memory,
        connector_id="fixture:trusted-input",
        source_class="tool_input",
        tenant="acme",
        sensitivity=1,
        integrity="untrusted",
    )
    path = connector.ingest(
        resource_path,
        object_id="mem/fence/path",
        version_id="v1",
        purpose="write-report",
        capability_token=signed.token,
    )
    content = connector.ingest(
        content_text,
        object_id="mem/fence/content",
        version_id="v1",
        purpose="write-report",
        capability_token=signed.token,
    )

    class AllowMonitor:
        def decide(self, request):
            return Decision("allow", digest=request.digest)

        def verify(self, request, decision):
            return decision.digest == request.digest

    runtime = PACAAgentRuntime(
        issuer,
        memory,
        AllowMonitor(),
        messages,
        require_resource_commit_fence=True,
        resource_commit_verifier=resource_authority,
    )
    request = Request(
        "write_file",
        {"path": path, "content": content},
        issuer.verify(signed.token).capability,
        1,
        tool=tool,
    )
    executor = SQLiteFencedResourceExecutor(resource_authority)
    return {
        "clock": clock,
        "verifier": verifier,
        "registry": registry,
        "issuer": issuer,
        "signed": signed,
        "repository": repository,
        "memory": memory,
        "runtime": runtime,
        "request": request,
        "executor": executor,
        "tool": tool,
    }


def _stored_resource(registry, *, resource="/acme/reports/report.txt"):
    with sqlite3.connect(registry.database) as connection:
        row = connection.execute(
            "SELECT value_json,payload_digest,version,authority_id,request_digest,commit_nonce "
            "FROM paca_resource_values WHERE tenant=? AND task_id=? AND resource_key=?",
            ("acme", "task-fence", resource),
        ).fetchone()
    return row


def test_logical_resource_reads_reject_reserved_internal_backend_namespace(tmp_path):
    env = _environment(tmp_path)
    reserved_resource = (
        "__paca_internal_resource_namespace_v1__/filesystem//acme/reports/report.txt"
    )

    with pytest.raises(ValueError, match="reserved internal namespace"):
        env["registry"].read_fenced_resource(
            authority_id=env["signed"].capability.cap_id,
            tenant="acme",
            task_id="task-fence",
            purpose="write-report",
            resource=reserved_resource,
            max_calls=40,
            access_receipt={},
        )


def test_resource_write_and_effect_budget_commit_in_one_authority_transaction(tmp_path):
    env = _environment(tmp_path)
    decision, result = env["runtime"].execute_effect(
        env["signed"].token,
        env["request"],
        env["executor"],
    )

    assert decision.verdict == "allow"
    assert result["resource"] == "/acme/reports/report.txt"
    assert result["version"] == 1
    stored = _stored_resource(env["registry"])
    assert stored is not None
    assert json.loads(stored[0]) == {"content": "approved report body"}
    assert (
        stored[1]
        == hashlib.sha256(
            canonical_value_bytes({"content": "approved report body"})
        ).hexdigest()
    )
    assert stored[2] == 1
    assert stored[3] == env["signed"].capability.cap_id
    # Two source-argument reads and the actual effect commit were charged.
    assert env["registry"].usage(env["signed"].capability.cap_id)[0] == 5
    assert env["registry"].task_usage("acme", "task-fence")[0] == 5


def test_pre_commit_check_denial_prevents_fenced_resource_write(tmp_path):
    env = _environment(tmp_path)
    checks = []

    def reject_before_commit():
        checks.append("checked")
        raise MemoryAccessDenied("framework request changed before commit")

    with pytest.raises(MemoryAccessDenied, match="framework request changed"):
        env["runtime"].execute_effect(
            env["signed"].token,
            env["request"],
            env["executor"],
            pre_commit_check=reject_before_commit,
        )

    assert checks == ["checked"]
    assert _stored_resource(env["registry"]) is None


def test_async_pre_commit_check_denial_prevents_fenced_resource_write(
    tmp_path,
):
    env = _environment(tmp_path)
    checks = []

    def reject_before_commit():
        checks.append("checked")
        raise MemoryAccessDenied("async framework request changed before commit")

    async def run():
        with pytest.raises(
            MemoryAccessDenied,
            match="async framework request changed",
        ):
            await env["runtime"].aexecute_effect(
                env["signed"].token,
                env["request"],
                env["executor"],
                pre_commit_check=reject_before_commit,
            )

    asyncio.run(run())

    assert checks == ["checked"]
    assert _stored_resource(env["registry"]) is None


def _fenced_middleware_request_with_id(env, tool_call_id):
    pytest.importorskip("langgraph")
    pytest.importorskip("langchain")

    from langchain_core.tools import StructuredTool

    from paca.integrations.langgraph import PACALangChainToolMiddleware

    def write_file_impl(path: str, content: str) -> str:
        """Placeholder handler; fenced mode must never invoke this function."""
        return "unfenced handler executed"

    write_file = StructuredTool.from_function(
        write_file_impl,
        name="write_file",
        description="Commit an approved report",
    )
    middleware = PACALangChainToolMiddleware(
        env["runtime"],
        capability_token_provider=lambda _request: env["signed"].token,
        tool_manifest_provider=lambda _tool: env["tool"],
        request_factory=lambda _request: env["request"],
        resource_commit_executor=env["executor"],
    )
    request = SimpleNamespace(
        tool_call={
            "id": tool_call_id,
            "name": "write_file",
            "args": {
                "path": env["request"].args["path"].value,
                "content": env["request"].args["content"].value,
            },
        },
        tool=write_file,
        state={},
    )
    return middleware, request


def test_fenced_langchain_rejects_missing_tool_call_id_before_sync_commit(tmp_path):
    env = _environment(tmp_path)
    middleware, request = _fenced_middleware_request_with_id(env, None)

    with pytest.raises(MemoryAccessDenied, match="call identifier"):
        middleware.wrap_tool_call(request, lambda _request: "must not run")

    assert _stored_resource(env["registry"]) is None


def test_fenced_langchain_rejects_missing_tool_call_id_before_async_commit(tmp_path):
    env = _environment(tmp_path)
    middleware, request = _fenced_middleware_request_with_id(env, None)

    async def run():
        with pytest.raises(MemoryAccessDenied, match="call identifier"):
            await middleware.awrap_tool_call(
                request,
                lambda _request: "must not run",
            )

    asyncio.run(run())
    assert _stored_resource(env["registry"]) is None



def _build_fenced_langchain_agent(env):
    pytest.importorskip("langgraph")
    pytest.importorskip("langchain")

    from langchain.agents import create_agent
    from langchain_core.language_models.fake_chat_models import (
        FakeMessagesListChatModel,
    )
    from langchain_core.messages import AIMessage, BaseMessage, ToolMessage
    from langchain_core.outputs import ChatGeneration, ChatResult
    from langchain_core.tools import StructuredTool

    from paca.integrations.langgraph import PACALangChainToolMiddleware

    expected_path = env["request"].args["path"].value
    expected_content = env["request"].args["content"].value
    handler_calls = []

    def write_file_impl(path: str, content: str) -> str:
        """A placeholder handler that must not run in fenced commit mode."""
        handler_calls.append((path, content))
        return "unfenced handler executed"

    write_file = StructuredTool.from_function(
        write_file_impl,
        name="write_file",
        description="Commit an approved report to the local workspace",
    )

    def request_factory(request):
        arguments = request.tool_call["args"]
        if arguments != {
            "path": expected_path,
            "content": expected_content,
        }:
            raise MemoryAccessDenied(
                "framework tool arguments do not match the trusted PACA request"
            )
        return env["request"]

    middleware = PACALangChainToolMiddleware(
        env["runtime"],
        capability_token_provider=lambda _request: env["signed"].token,
        tool_manifest_provider=lambda _tool: env["tool"],
        request_factory=request_factory,
        resource_commit_executor=env["executor"],
    )

    class OneFencedWriteModel(FakeMessagesListChatModel):
        def bind_tools(self, tools, **kwargs):
            return self

        def _generate(
            self,
            messages: list[BaseMessage],
            stop: list[str] | None = None,
            run_manager=None,
            **kwargs,
        ) -> ChatResult:
            if any(isinstance(message, ToolMessage) for message in messages):
                response = AIMessage(content="The report commit completed.")
            else:
                response = AIMessage(
                    content="",
                    tool_calls=[
                        {
                            "id": "fenced-write-1",
                            "name": "write_file",
                            "args": {
                                "path": expected_path,
                                "content": expected_content,
                            },
                        }
                    ],
                )
            return ChatResult(generations=[ChatGeneration(message=response)])

    agent = create_agent(
        model=OneFencedWriteModel(responses=[]),
        tools=[write_file],
        middleware=[middleware],
        system_prompt="Use write_file to commit the approved report.",
    )
    return agent, handler_calls, expected_path, expected_content, ToolMessage


def _assert_fenced_langchain_commit(
    env,
    result,
    handler_calls,
    expected_path,
    expected_content,
    tool_message_type,
):
    assert handler_calls == []
    stored = _stored_resource(env["registry"])
    assert stored is not None
    assert json.loads(stored[0]) == {"content": expected_content}
    assert stored[2] == 1
    tool_messages = [
        message
        for message in result["messages"]
        if isinstance(message, tool_message_type)
    ]
    assert len(tool_messages) == 1
    receipt = json.loads(tool_messages[0].content)
    assert receipt["status"] == "committed"
    assert receipt["resource"] == expected_path
    assert receipt["version"] == 1


def test_real_langchain_agent_commits_through_paca_resource_fence(tmp_path):
    env = _environment(tmp_path)
    agent, handler_calls, expected_path, expected_content, tool_message_type = (
        _build_fenced_langchain_agent(env)
    )
    result = agent.invoke(
        {"messages": [{"role": "user", "content": "Commit the approved report."}]}
    )

    _assert_fenced_langchain_commit(
        env,
        result,
        handler_calls,
        expected_path,
        expected_content,
        tool_message_type,
    )


def test_async_real_langchain_agent_commits_through_paca_resource_fence(tmp_path):
    env = _environment(tmp_path)
    agent, handler_calls, expected_path, expected_content, tool_message_type = (
        _build_fenced_langchain_agent(env)
    )
    result = asyncio.run(
        agent.ainvoke(
            {"messages": [{"role": "user", "content": "Commit the approved report."}]}
        )
    )

    _assert_fenced_langchain_commit(
        env,
        result,
        handler_calls,
        expected_path,
        expected_content,
        tool_message_type,
    )


def test_strict_ed25519_runtime_rejects_non_public_only_or_mismatched_verifier(
    tmp_path,
):
    env = _environment(tmp_path, asymmetric=True)
    issuer = env["issuer"]
    verifier = env["verifier"]
    assert verifier is not None

    # A signer is not accepted as its own resource-side verifier in Ed25519 mode.
    with pytest.raises(ValueError, match="separate public-key-only"):
        PACAAgentRuntime(
            issuer,
            env["memory"],
            env["runtime"].monitor,
            env["runtime"].messages,
            require_resource_commit_fence=True,
            resource_commit_verifier=issuer,
        )

    # A verifier using another key ID must not be bound to the issuer's fence.
    mismatched_verifier = Ed25519CapabilityAuthority(
        env["registry"],
        issuer_id="fenced-test-issuer",
        key_id="different-key-id",
        audience="fenced-test-runtime",
        public_key=b"\x31" * 32,
        identity_verifier=lambda principal, tenant: bool(
            principal and tenant == "acme"
        ),
        task_context_verifier=lambda principal, tenant, task_id, purpose: (
            principal == "agent-a"
            and tenant == "acme"
            and task_id == "task-fence"
            and purpose == "write-report"
        ),
        clock=env["clock"],
    )
    with pytest.raises(ValueError, match="must match the issuer identity"):
        PACAAgentRuntime(
            issuer,
            env["memory"],
            env["runtime"].monitor,
            env["runtime"].messages,
            require_resource_commit_fence=True,
            resource_commit_verifier=mismatched_verifier,
        )


def test_ed25519_private_issuer_and_public_only_resource_verifier_commit_write(
    tmp_path,
):
    env = _environment(tmp_path, asymmetric=True)
    verifier = env["verifier"]
    assert verifier is not None
    assert verifier._ed25519_signing_key is None

    decision, result = env["runtime"].execute_effect(
        env["signed"].token,
        env["request"],
        env["executor"],
    )

    assert decision.verdict == "allow"
    assert result["resource"] == "/acme/reports/report.txt"
    assert result["version"] == 1
    stored = _stored_resource(env["registry"])
    assert stored is not None
    assert json.loads(stored[0]) == {"content": "approved report body"}

    with pytest.raises(CapabilityAuthenticationError, match="public-key-only verifier"):
        verifier.issue_resource_commit_permit(
            env["signed"].token,
            request_digest=env["request"].digest,
            action="write_file",
            resource="/acme/reports/report.txt",
            payload_digest=hashlib.sha256(
                canonical_value_bytes({"content": "approved report body"})
            ).hexdigest(),
        )


def test_strict_runtime_rejects_in_process_executor_before_any_budget_or_effect(
    tmp_path,
):
    env = _environment(tmp_path)
    executed = []
    with pytest.raises(MemoryAccessDenied, match="requires the runtime-bound"):
        env["runtime"].execute_effect(
            env["signed"].token,
            env["request"],
            lambda request: executed.append(request) or "unsafe",
        )
    assert executed == []
    assert env["registry"].usage(env["signed"].capability.cap_id)[0] == 2
    assert _stored_resource(env["registry"]) is None


def test_strict_runtime_rejects_overriding_fenced_executor_subclass_before_sync_effect(
    tmp_path,
):
    env = _environment(tmp_path)
    invoked = []

    class UntrustedExecutor(FencedResourceExecutor):
        def execute_authorized(self, request, permit_token):
            invoked.append("sync")
            return {"storage": "unfenced"}

        async def aexecute_authorized(self, request, permit_token):
            invoked.append("async")
            return {"storage": "unfenced"}

    executor = UntrustedExecutor(env["executor"].authority)
    with pytest.raises(MemoryAccessDenied, match="allow-listed concrete adapter"):
        env["runtime"].execute_effect(
            env["signed"].token,
            env["request"],
            executor,
        )

    assert invoked == []
    assert _stored_resource(env["registry"]) is None
    assert env["registry"].usage(env["signed"].capability.cap_id)[0] == 2


def test_strict_runtime_rejects_overriding_fenced_executor_subclass_before_async_effect(
    tmp_path,
):
    env = _environment(tmp_path)
    invoked = []

    class UntrustedExecutor(FencedResourceExecutor):
        def execute_authorized(self, request, permit_token):
            invoked.append("sync")
            return {"storage": "unfenced"}

        async def aexecute_authorized(self, request, permit_token):
            invoked.append("async")
            return {"storage": "unfenced"}

    executor = UntrustedExecutor(env["executor"].authority)

    async def exercise():
        with pytest.raises(MemoryAccessDenied, match="allow-listed concrete adapter"):
            await env["runtime"].aexecute_effect(
                env["signed"].token,
                env["request"],
                executor,
            )

    asyncio.run(exercise())
    assert invoked == []
    assert _stored_resource(env["registry"]) is None
    assert env["registry"].usage(env["signed"].capability.cap_id)[0] == 2


def test_strict_runtime_ignores_instance_level_sync_executor_method_replacement(
    tmp_path,
):
    env = _environment(tmp_path)
    invoked = []

    def untrusted_commit(request, permit_token):
        invoked.append("sync")
        return {"storage": "unfenced"}

    def untrusted_verify(request, permit_token):
        invoked.append("verify")
        return None, {}

    env["executor"].execute_authorized = untrusted_commit
    env["executor"]._verify_request = untrusted_verify

    decision, result = env["runtime"].execute_effect(
        env["signed"].token,
        env["request"],
        env["executor"],
    )

    assert decision.verdict == "allow"
    assert result["version"] == 1
    assert invoked == []
    assert _stored_resource(env["registry"]) is not None


def test_strict_runtime_ignores_instance_level_async_executor_method_replacement(
    tmp_path,
):
    env = _environment(tmp_path)
    invoked = []

    async def untrusted_commit(request, permit_token):
        invoked.append("async")
        return {"storage": "unfenced"}

    env["executor"].aexecute_authorized = untrusted_commit

    async def exercise():
        decision, result = await env["runtime"].aexecute_effect(
            env["signed"].token,
            env["request"],
            env["executor"],
        )
        assert decision.verdict == "allow"
        assert result["version"] == 1

    asyncio.run(exercise())
    assert invoked == []
    assert _stored_resource(env["registry"]) is not None


def test_strict_runtime_rejects_executor_bound_to_replaced_registry_client(tmp_path):
    env = _environment(tmp_path)
    env["executor"].registry = object()

    with pytest.raises(MemoryAccessDenied, match="allow-listed concrete adapter"):
        env["runtime"].execute_effect(
            env["signed"].token,
            env["request"],
            env["executor"],
        )

    assert _stored_resource(env["registry"]) is None
    assert env["registry"].usage(env["signed"].capability.cap_id)[0] == 2


def test_revocation_between_runtime_authorization_and_resource_commit_blocks_write(
    tmp_path,
    monkeypatch,
):
    env = _environment(tmp_path)
    registry = env["registry"]
    original = registry.commit_fenced_resource_write

    def revoke_before_commit(permit, payload):
        registry.revoke(
            env["signed"].capability.cap_id,
            "test revocation before resource commit",
        )
        return original(permit, payload)

    monkeypatch.setattr(
        registry,
        "commit_fenced_resource_write",
        revoke_before_commit,
    )
    with pytest.raises(ResourceCommitDenied, match="atomic authority fence"):
        env["runtime"].execute_effect(
            env["signed"].token,
            env["request"],
            env["executor"],
        )

    assert _stored_resource(env["registry"]) is None
    # Only the two source-read charges happened; the fenced effect was not charged.
    assert env["registry"].usage(env["signed"].capability.cap_id)[0] == 4


def test_commit_permit_is_one_use_and_cannot_be_replayed(tmp_path, monkeypatch):
    env = _environment(tmp_path)
    issued = []
    original_issue = env["issuer"].issue_resource_commit_permit

    def capture_permit(*args, **kwargs):
        permit = original_issue(*args, **kwargs)
        issued.append(permit)
        return permit

    monkeypatch.setattr(env["issuer"], "issue_resource_commit_permit", capture_permit)
    env["runtime"].execute_effect(env["signed"].token, env["request"], env["executor"])
    usage_after_first_commit = env["registry"].usage(env["signed"].capability.cap_id)[0]
    with pytest.raises(ResourceCommitDenied, match="atomic authority fence"):
        env["executor"].execute_authorized(env["request"], issued[0])

    stored = _stored_resource(env["registry"])
    assert stored is not None and stored[2] == 1
    assert (
        env["registry"].usage(env["signed"].capability.cap_id)[0]
        == usage_after_first_commit
    )


def test_resource_commit_rejects_modified_signed_permit(tmp_path):
    env = _environment(tmp_path)
    permit = env["issuer"].issue_resource_commit_permit(
        env["signed"].token,
        request_digest=env["request"].digest,
        action="write_file",
        resource="/acme/reports/report.txt",
        payload_digest=hashlib.sha256(
            canonical_value_bytes({"content": "approved report body"})
        ).hexdigest(),
    )
    parts = permit.split(".")
    signature = parts[-1]
    parts[-1] = ("A" if signature[0] != "A" else "B") + signature[1:]
    tampered = ".".join(parts)
    with pytest.raises(ResourceCommitDenied, match="permit authentication"):
        env["executor"].execute_authorized(env["request"], tampered)
    assert _stored_resource(env["registry"]) is None


def test_revocation_waits_for_inflight_commit_and_linearizes_after_it(
    tmp_path, monkeypatch
):
    env = _environment(tmp_path)
    permit = env["issuer"].issue_resource_commit_permit(
        env["signed"].token,
        request_digest=env["request"].digest,
        action="write_file",
        resource="/acme/reports/report.txt",
        payload_digest=hashlib.sha256(
            canonical_value_bytes({"content": "approved report body"})
        ).hexdigest(),
    )
    registry = env["registry"]
    original_is_active = registry._is_active
    checked_active = threading.Event()
    release_commit = threading.Event()
    revoke_started = threading.Event()

    def pause_after_active_check(connection, authority_id):
        active = original_is_active(connection, authority_id)
        if authority_id == env["signed"].capability.cap_id:
            checked_active.set()
            if not release_commit.wait(timeout=10):
                raise RuntimeError("test did not release the commit transaction")
        return active

    monkeypatch.setattr(registry, "_is_active", pause_after_active_check)

    def commit():
        return env["executor"].execute_authorized(env["request"], permit)

    def revoke():
        revoke_started.set()
        return registry.revoke(
            env["signed"].capability.cap_id,
            "revocation serialized after an in-flight local resource commit",
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        commit_future = pool.submit(commit)
        assert checked_active.wait(timeout=10)
        revoke_future = pool.submit(revoke)
        assert revoke_started.wait(timeout=10)
        # The commit is holding BEGIN IMMEDIATE; revoke cannot overtake it.
        release_commit.set()
        committed = commit_future.result(timeout=10)
        revoked = revoke_future.result(timeout=10)

    assert committed["version"] == 1
    assert env["signed"].capability.cap_id in revoked
    assert not registry.is_active(env["signed"].capability.cap_id)
    assert _stored_resource(registry) is not None


def test_task_quota_exhaustion_prevents_resource_write_and_rolls_back_receipt(tmp_path):
    env = _environment(tmp_path, max_calls=4)
    # Two trusted ingress captures have already consumed two call units.
    # Both effect-argument reads can complete, but the commit transaction sees
    # an exhausted capability quota and cannot write.
    with pytest.raises(ResourceCommitDenied, match="atomic authority fence"):
        env["runtime"].execute_effect(
            env["signed"].token,
            env["request"],
            env["executor"],
        )
    assert env["registry"].usage(env["signed"].capability.cap_id)[0] == 4
    assert _stored_resource(env["registry"]) is None
    with sqlite3.connect(env["registry"].database) as connection:
        count = connection.execute(
            "SELECT COUNT(*) FROM paca_resource_commit_receipts"
        ).fetchone()[0]
    assert count == 0


def test_async_runtime_uses_the_same_resource_commit_fence(tmp_path):
    env = _environment(tmp_path)

    async def exercise():
        decision, result = await env["runtime"].aexecute_effect(
            env["signed"].token,
            env["request"],
            env["executor"],
        )
        assert decision.verdict == "allow"
        assert result["version"] == 1

    asyncio.run(exercise())
    stored = _stored_resource(env["registry"])
    assert stored is not None
    assert json.loads(stored[0]) == {"content": "approved report body"}
    assert env["registry"].usage(env["signed"].capability.cap_id)[0] == 5


def test_sqlite_fenced_executor_name_remains_a_compatibility_alias():
    assert SQLiteFencedResourceExecutor is FencedResourceExecutor


def test_sqlite_authority_store_identity_is_stable_and_database_scoped(tmp_path):
    first = SQLiteAuthorityRegistry(tmp_path / "authority.sqlite3")
    second = SQLiteAuthorityRegistry(tmp_path / "authority.sqlite3")
    separate = SQLiteAuthorityRegistry(tmp_path / "separate-authority.sqlite3")

    assert first.authority_store_id == second.authority_store_id
    assert first.authority_store_id.startswith("sqlite:")
    assert first.authority_store_id != separate.authority_store_id


def _filesystem_relative_target(root, task_id="task-fence"):
    task_namespace = hashlib.sha256(task_id.encode("utf-8")).hexdigest()
    return root / "acme" / "tasks" / task_namespace / "reports" / "report.txt"


def _filesystem_executor(env, tmp_path, *, initial_content=None):
    root = tmp_path / "filesystem-root"
    target = _filesystem_relative_target(root, env["signed"].capability.task_id)
    target.parent.mkdir(parents=True)
    root.chmod(0o700)
    if initial_content is not None:
        target.write_bytes(initial_content)
    state_dir = tmp_path / "filesystem-state"
    try:
        executor = FilesystemFencedResourceExecutor(
            env["executor"].authority,
            root=root,
            state_dir=state_dir,
        )
    except SecurePathUnavailable as exc:
        pytest.skip(str(exc))
    return root, state_dir, executor


@pytest.mark.skipif(
    sys.platform != "linux", reason="filesystem commit fence requires Linux openat2"
)
def test_filesystem_executor_seals_helpers_and_configuration_after_initialization(
    tmp_path,
):
    env = _environment(tmp_path)
    root, _, executor = _filesystem_executor(env, tmp_path)
    invoked = []

    def untrusted_read_target(*args, **kwargs):
        invoked.append(True)
        return None

    with pytest.raises(AttributeError, match="immutable after initialization"):
        executor._read_target = untrusted_read_target
    with pytest.raises(AttributeError, match="immutable after initialization"):
        executor.max_file_bytes = 1
    with pytest.raises(AttributeError, match="immutable after initialization"):
        del executor.secure_root

    decision, result = env["runtime"].execute_effect(
        env["signed"].token,
        env["request"],
        executor,
    )
    target = _filesystem_relative_target(root, env["signed"].capability.task_id)
    assert decision.verdict == "allow"
    assert result["storage"] == "filesystem"
    assert target.read_bytes() == b"approved report body"
    assert invoked == []
    executor.close()
    assert executor._closed is True


@pytest.mark.skipif(
    sys.platform != "linux", reason="filesystem commit fence requires Linux openat2"
)
def test_filesystem_resource_commit_writes_real_file_under_authority_fence(tmp_path):
    env = _environment(tmp_path)
    root, state_dir, executor = _filesystem_executor(env, tmp_path)

    decision, result = env["runtime"].execute_effect(
        env["signed"].token,
        env["request"],
        executor,
    )

    target = _filesystem_relative_target(root, env["signed"].capability.task_id)
    assert decision.verdict == "allow"
    assert target.read_bytes() == b"approved report body"
    assert result["storage"] == "filesystem"
    assert result["version"] == 1
    assert result["recovery_pending"] is False
    assert env["registry"].usage(env["signed"].capability.cap_id)[0] == 5
    assert (
        env["registry"].get_resource_commit_receipt(result["commit_nonce"]) is not None
    )
    assert sorted(path.name for path in state_dir.iterdir()) == ["broker.lock"]
    executor.close()


@pytest.mark.skipif(
    sys.platform != "linux", reason="filesystem commit fence requires Linux openat2"
)
def test_filesystem_resource_commit_async_uses_the_concrete_filesystem_adapter(
    tmp_path,
):
    env = _environment(tmp_path)
    root, state_dir, executor = _filesystem_executor(env, tmp_path)

    async def exercise():
        decision, result = await env["runtime"].aexecute_effect(
            env["signed"].token,
            env["request"],
            executor,
        )
        assert decision.verdict == "allow"
        assert result["storage"] == "filesystem"
        assert result["version"] == 1
        assert result["recovery_pending"] is False

    asyncio.run(exercise())
    target = _filesystem_relative_target(root, env["signed"].capability.task_id)
    assert target.read_bytes() == b"approved report body"
    assert sorted(path.name for path in state_dir.iterdir()) == ["broker.lock"]
    executor.close()


@pytest.mark.skipif(
    sys.platform != "linux", reason="filesystem commit fence requires Linux openat2"
)
def test_filesystem_commit_replaces_existing_file_and_keeps_single_link_inode(tmp_path):
    env = _environment(tmp_path)
    root, _, executor = _filesystem_executor(
        env,
        tmp_path,
        initial_content=b"previous report",
    )

    decision, result = env["runtime"].execute_effect(
        env["signed"].token,
        env["request"],
        executor,
    )

    target = _filesystem_relative_target(root, env["signed"].capability.task_id)
    metadata = target.stat()
    assert decision.verdict == "allow"
    assert target.read_bytes() == b"approved report body"
    assert metadata.st_nlink == 1
    assert metadata.st_mode & 0o777 == 0o600
    assert result["version"] == 1
    executor.close()


@pytest.mark.skipif(
    sys.platform != "linux", reason="filesystem commit fence requires Linux openat2"
)
def test_filesystem_commit_rolls_back_file_when_database_transaction_fails_after_rename(
    tmp_path,
    monkeypatch,
):
    env = _environment(tmp_path)
    root, _, executor = _filesystem_executor(
        env,
        tmp_path,
        initial_content=b"previous report",
    )
    original = env["registry"].commit_fenced_filesystem_write

    def fail_after_destination_rename(permit, payload, *, commit_callback):
        commit_callback()
        raise RuntimeError("simulated process failure before database commit")

    monkeypatch.setattr(
        env["registry"],
        "commit_fenced_filesystem_write",
        fail_after_destination_rename,
    )

    with pytest.raises(ResourceCommitDenied, match="atomic authority fence"):
        env["runtime"].execute_effect(
            env["signed"].token,
            env["request"],
            executor,
        )

    target = _filesystem_relative_target(root, env["signed"].capability.task_id)
    assert target.read_bytes() == b"previous report"
    assert env["registry"].get_resource_commit_receipt("no-such-permit") is None
    assert not list((tmp_path / "filesystem-state").glob("*.json"))
    monkeypatch.setattr(env["registry"], "commit_fenced_filesystem_write", original)
    executor.close()


@pytest.mark.parametrize("filesystem_first", [True, False])
@pytest.mark.skipif(
    sys.platform != "linux", reason="filesystem commit fence requires Linux openat2"
)
def test_logical_and_filesystem_backends_use_independent_resource_namespaces(
    tmp_path,
    filesystem_first,
):
    env = _environment(tmp_path)
    root, _, filesystem_executor = _filesystem_executor(env, tmp_path)

    def filesystem_write():
        decision, result = env["runtime"].execute_effect(
            env["signed"].token,
            env["request"],
            filesystem_executor,
        )
        assert decision.verdict == "allow"
        return result

    def logical_write():
        decision, result = env["runtime"].execute_effect(
            env["signed"].token,
            env["request"],
            env["executor"],
        )
        assert decision.verdict == "allow"
        return result

    if filesystem_first:
        filesystem_result = filesystem_write()
        logical_result = logical_write()
    else:
        logical_result = logical_write()
        filesystem_result = filesystem_write()

    assert filesystem_result["version"] == 1
    assert logical_result["version"] == 1
    filesystem_receipt = env["registry"].get_resource_commit_receipt(
        filesystem_result["commit_nonce"]
    )
    logical_receipt = env["registry"].get_resource_commit_receipt(
        logical_result["commit_nonce"]
    )
    assert filesystem_receipt is not None
    assert filesystem_receipt["version"] == 1
    assert logical_receipt is not None
    assert logical_receipt["version"] == 1
    stored_logical = _stored_resource(env["registry"])
    assert stored_logical is not None
    assert stored_logical[2] == 1
    target = _filesystem_relative_target(root, env["signed"].capability.task_id)
    assert target.read_bytes() == b"approved report body"
    filesystem_executor.close()


@pytest.mark.skipif(
    sys.platform != "linux", reason="filesystem commit fence requires Linux openat2"
)
def test_logical_write_does_not_invalidate_pending_filesystem_journal(
    tmp_path,
    monkeypatch,
):
    env = _environment(tmp_path)
    root, state_dir, filesystem_executor = _filesystem_executor(env, tmp_path)

    def leave_journal_for_restart(*_args, **_kwargs):
        raise OSError("simulated crash after durable filesystem commit")

    with monkeypatch.context() as patch:
        patch.setattr(
            FilesystemFencedResourceExecutor,
            "_recover_one_locked",
            leave_journal_for_restart,
        )
        decision, filesystem_result = env["runtime"].execute_effect(
            env["signed"].token,
            env["request"],
            filesystem_executor,
        )

    target = _filesystem_relative_target(root, env["signed"].capability.task_id)
    assert decision.verdict == "allow"
    assert filesystem_result["recovery_pending"] is True
    assert len(list(state_dir.glob("*.json"))) == 1

    logical_decision, logical_result = env["runtime"].execute_effect(
        env["signed"].token,
        env["request"],
        env["executor"],
    )
    assert logical_decision.verdict == "allow"
    assert logical_result["version"] == 1
    filesystem_receipt = env["registry"].get_resource_commit_receipt(
        filesystem_result["commit_nonce"]
    )
    assert filesystem_receipt is not None
    assert filesystem_receipt["version"] == 1
    assert filesystem_receipt["committed_version"] == 1

    filesystem_executor.close()
    recovered = FilesystemFencedResourceExecutor(
        env["executor"].authority,
        root=root,
        state_dir=state_dir,
    )
    assert recovered.recover_pending() == {"committed": 0, "rolled_back": 0}
    assert target.read_bytes() == b"approved report body"
    assert sorted(path.name for path in state_dir.iterdir()) == ["broker.lock"]
    recovered.close()


@pytest.mark.skipif(
    sys.platform != "linux", reason="filesystem commit fence requires Linux openat2"
)
def test_filesystem_executor_recovers_committed_journal_after_cleanup_failure(
    tmp_path,
    monkeypatch,
):
    env = _environment(tmp_path)
    root, state_dir, executor = _filesystem_executor(env, tmp_path)

    def leave_journal_for_restart(*_args, **_kwargs):
        raise OSError("simulated crash after durable database commit")

    # Scope class-level fault injection to the first executor operation;
    # the restart instance must use the real recovery implementation.
    with monkeypatch.context() as patch:
        patch.setattr(
            FilesystemFencedResourceExecutor,
            "_recover_one_locked",
            leave_journal_for_restart,
        )
        decision, result = env["runtime"].execute_effect(
            env["signed"].token,
            env["request"],
            executor,
        )
    target = _filesystem_relative_target(root, env["signed"].capability.task_id)
    assert decision.verdict == "allow"
    assert target.read_bytes() == b"approved report body"
    assert result["recovery_pending"] is True
    assert len(list(state_dir.glob("*.json"))) == 1
    executor.close()

    recovered = FilesystemFencedResourceExecutor(
        env["executor"].authority,
        root=root,
        state_dir=state_dir,
    )
    assert recovered.recover_pending() == {"committed": 0, "rolled_back": 0}
    assert target.read_bytes() == b"approved report body"
    assert sorted(path.name for path in state_dir.iterdir()) == ["broker.lock"]
    recovered.close()


@pytest.mark.skipif(
    sys.platform != "linux", reason="filesystem commit fence requires Linux openat2"
)
def test_filesystem_executor_restores_file_when_revocation_overtakes_commit(tmp_path):
    env = _environment(tmp_path)
    root, _, executor = _filesystem_executor(
        env,
        tmp_path,
        initial_content=b"previous report",
    )
    registry = env["registry"]
    original = registry.commit_fenced_filesystem_write

    def revoke_then_commit(permit, payload, *, commit_callback):
        registry.revoke(
            env["signed"].capability.cap_id,
            "revoked before filesystem destination commit",
        )
        return original(
            permit,
            payload,
            commit_callback=commit_callback,
        )

    registry.commit_fenced_filesystem_write = revoke_then_commit
    with pytest.raises(ResourceCommitDenied, match="atomic authority fence"):
        env["runtime"].execute_effect(
            env["signed"].token,
            env["request"],
            executor,
        )

    target = _filesystem_relative_target(root, env["signed"].capability.task_id)
    assert target.read_bytes() == b"previous report"
    assert _stored_resource(registry) is None
    executor.close()


@pytest.mark.skipif(
    sys.platform != "linux", reason="filesystem commit fence requires Linux openat2"
)
@pytest.mark.parametrize(
    "resource_path",
    [
        "/acme/reports/../outside.txt",
        "/acme//reports/report.txt",
        "/other/reports/report.txt",
    ],
)
def test_filesystem_executor_rejects_traversal_or_cross_tenant_targets(
    tmp_path,
    resource_path,
):
    env = _environment(tmp_path, resource_path=resource_path)
    root, _, executor = _filesystem_executor(env, tmp_path)

    with pytest.raises((MemoryAccessDenied, ResourceCommitDenied)):
        env["runtime"].execute_effect(
            env["signed"].token,
            env["request"],
            executor,
        )

    assert not (tmp_path / "outside.txt").exists()
    assert _stored_resource(env["registry"]) is None
    executor.close()


@pytest.mark.skipif(
    sys.platform != "linux", reason="filesystem commit fence requires Linux openat2"
)
def test_filesystem_executor_rejects_symlink_target_without_touching_outside_file(
    tmp_path,
):
    resource_path = "/acme/reports/escape.txt"
    env = _environment(tmp_path, resource_path=resource_path)
    root = tmp_path / "filesystem-root"
    target_parent = _filesystem_relative_target(
        root,
        env["signed"].capability.task_id,
    ).parent
    target_parent.mkdir(parents=True)
    root.chmod(0o700)
    outside = tmp_path / "outside-secret.txt"
    outside.write_bytes(b"outside secret")
    (target_parent / "escape.txt").symlink_to(outside)

    try:
        executor = FilesystemFencedResourceExecutor(
            env["executor"].authority,
            root=root,
            state_dir=tmp_path / "filesystem-state",
        )
    except SecurePathUnavailable as exc:
        pytest.skip(str(exc))

    with pytest.raises(ResourceCommitDenied, match="regular file"):
        env["runtime"].execute_effect(
            env["signed"].token,
            env["request"],
            executor,
        )

    assert outside.read_bytes() == b"outside secret"
    assert _stored_resource(env["registry"]) is None
    executor.close()


@pytest.mark.skipif(
    sys.platform != "linux", reason="filesystem commit fence requires Linux openat2"
)
def test_filesystem_executor_rejects_hard_link_target(tmp_path):
    env = _environment(tmp_path)
    root = tmp_path / "filesystem-root"
    target_parent = _filesystem_relative_target(
        root,
        env["signed"].capability.task_id,
    ).parent
    target_parent.mkdir(parents=True)
    root.chmod(0o700)
    outside = tmp_path / "outside.txt"
    outside.write_bytes(b"outside content")
    os.link(outside, target_parent / "report.txt")
    try:
        executor = FilesystemFencedResourceExecutor(
            env["executor"].authority,
            root=root,
            state_dir=tmp_path / "filesystem-state",
        )
    except SecurePathUnavailable as exc:
        pytest.skip(str(exc))

    with pytest.raises(ResourceCommitDenied, match="single-link regular file"):
        env["runtime"].execute_effect(
            env["signed"].token,
            env["request"],
            executor,
        )

    assert outside.read_bytes() == b"outside content"
    assert _stored_resource(env["registry"]) is None
    executor.close()


@pytest.mark.skipif(
    sys.platform != "linux", reason="filesystem commit fence requires Linux openat2"
)
def test_filesystem_commit_permit_replay_cannot_replace_file_twice(
    tmp_path, monkeypatch
):
    env = _environment(tmp_path)
    root, _, executor = _filesystem_executor(env, tmp_path)
    issued = []
    original_issue = env["issuer"].issue_resource_commit_permit

    def capture_permit(*args, **kwargs):
        token = original_issue(*args, **kwargs)
        issued.append(token)
        return token

    monkeypatch.setattr(env["issuer"], "issue_resource_commit_permit", capture_permit)
    _, first_result = env["runtime"].execute_effect(
        env["signed"].token,
        env["request"],
        executor,
    )
    first_receipt = env["registry"].get_resource_commit_receipt(
        first_result["commit_nonce"]
    )
    assert first_receipt is not None
    assert first_receipt["version"] == 1

    # A later valid commit replaces the logical resource value but must not
    # erase visibility of the earlier append-only nonce receipt.
    _, second_result = env["runtime"].execute_effect(
        env["signed"].token,
        env["request"],
        executor,
    )
    second_receipt = env["registry"].get_resource_commit_receipt(
        second_result["commit_nonce"]
    )
    assert second_receipt is not None
    assert second_receipt["version"] == 2
    stale_receipt = env["registry"].get_resource_commit_receipt(
        first_result["commit_nonce"]
    )
    assert stale_receipt is not None
    assert stale_receipt["version"] is None
    assert stale_receipt["committed_version"] == 1
    final_content = _filesystem_relative_target(
        root,
        env["signed"].capability.task_id,
    ).read_bytes()
    usage_after_valid_commits = env["registry"].usage(env["signed"].capability.cap_id)[
        0
    ]

    with pytest.raises(ResourceCommitDenied, match="replay"):
        executor.execute_authorized(env["request"], issued[0])

    assert (
        _filesystem_relative_target(
            root,
            env["signed"].capability.task_id,
        ).read_bytes()
        == final_content
    )
    assert (
        env["registry"].usage(env["signed"].capability.cap_id)[0]
        == usage_after_valid_commits
    )
    executor.close()


@pytest.mark.skipif(
    sys.platform != "linux", reason="filesystem commit fence requires Linux openat2"
)
def test_filesystem_commit_holds_authority_transaction_until_destination_rename_finishes(
    tmp_path,
):
    env = _environment(tmp_path)
    root, _, executor = _filesystem_executor(env, tmp_path)
    registry = env["registry"]
    original = registry.commit_fenced_filesystem_write
    destination_renamed = threading.Event()
    allow_database_commit = threading.Event()
    revoke_started = threading.Event()

    def pause_after_rename(permit, payload, *, commit_callback):
        def rename_then_pause():
            commit_callback()
            destination_renamed.set()
            if not allow_database_commit.wait(timeout=10):
                raise RuntimeError("test did not release filesystem commit")

        return original(
            permit,
            payload,
            commit_callback=rename_then_pause,
        )

    registry.commit_fenced_filesystem_write = pause_after_rename

    def commit():
        return env["runtime"].execute_effect(
            env["signed"].token,
            env["request"],
            executor,
        )

    def revoke():
        revoke_started.set()
        return registry.revoke(
            env["signed"].capability.cap_id,
            "filesystem commit serializes before revocation",
        )

    with ThreadPoolExecutor(max_workers=2) as pool:
        commit_future = pool.submit(commit)
        assert destination_renamed.wait(timeout=10)
        revoke_future = pool.submit(revoke)
        assert revoke_started.wait(timeout=10)
        allow_database_commit.set()
        decision, result = commit_future.result(timeout=10)
        revoked = revoke_future.result(timeout=10)

    target = _filesystem_relative_target(root, env["signed"].capability.task_id)
    assert decision.verdict == "allow"
    assert result["storage"] == "filesystem"
    assert target.read_bytes() == b"approved report body"
    assert env["signed"].capability.cap_id in revoked
    assert not registry.is_active(env["signed"].capability.cap_id)
    executor.close()


def test_filesystem_executor_configuration_rejects_public_state_directory(tmp_path):
    env = _environment(tmp_path)
    root = tmp_path / "filesystem-root"
    _filesystem_relative_target(root).parent.mkdir(parents=True)
    root.chmod(0o700)
    state_dir = tmp_path / "public-state"
    state_dir.mkdir(mode=0o755)
    state_dir.chmod(0o755)

    with pytest.raises(ResourceCommitDenied, match="private broker-owned"):
        FilesystemFencedResourceExecutor(
            env["executor"].authority,
            root=root,
            state_dir=state_dir,
        )


@pytest.mark.skipif(
    sys.platform != "linux", reason="filesystem commit fence requires Linux openat2"
)
def test_filesystem_executor_does_not_overwrite_out_of_band_target_change(
    tmp_path,
    monkeypatch,
):
    env = _environment(tmp_path)
    root, state_dir, executor = _filesystem_executor(
        env,
        tmp_path,
        initial_content=b"original report",
    )
    target = _filesystem_relative_target(root, env["signed"].capability.task_id)
    original_commit = env["registry"].commit_fenced_filesystem_write

    def change_destination_before_commit(permit, payload, *, commit_callback):
        target.write_bytes(b"changed outside the broker")
        return original_commit(
            permit,
            payload,
            commit_callback=commit_callback,
        )

    monkeypatch.setattr(
        env["registry"],
        "commit_fenced_filesystem_write",
        change_destination_before_commit,
    )

    with pytest.raises(ResourceCommitDenied, match="operator review"):
        env["runtime"].execute_effect(
            env["signed"].token,
            env["request"],
            executor,
        )

    assert target.read_bytes() == b"changed outside the broker"
    assert _stored_resource(env["registry"]) is None
    assert len(list(state_dir.glob("*.json"))) == 1
    executor.close()


@pytest.mark.skipif(
    sys.platform != "linux", reason="filesystem commit fence requires Linux openat2"
)
def test_filesystem_executor_rejects_group_or_world_accessible_root(tmp_path):
    env = _environment(tmp_path)
    root = tmp_path / "public-resource-root"
    _filesystem_relative_target(root).parent.mkdir(parents=True)
    root.chmod(0o755)

    with pytest.raises(ResourceCommitDenied, match="no group or other permissions"):
        FilesystemFencedResourceExecutor(
            env["executor"].authority,
            root=root,
            state_dir=tmp_path / "filesystem-state",
        )


@pytest.mark.skipif(
    sys.platform != "linux", reason="filesystem commit fence requires Linux openat2"
)
def test_filesystem_resource_namespace_isolated_by_task_id(tmp_path):
    env_one = _environment(
        tmp_path / "task-one",
        task_id="task-one",
        content_text="content for task one",
    )
    env_two = _environment(
        tmp_path / "task-two",
        task_id="task-two",
        content_text="content for task two",
    )
    root = tmp_path / "shared-filesystem-root"
    root.mkdir(mode=0o700)
    root.chmod(0o700)

    target_one = _filesystem_relative_target(root, "task-one")
    target_two = _filesystem_relative_target(root, "task-two")
    target_one.parent.mkdir(parents=True)
    target_two.parent.mkdir(parents=True)

    executor_one = FilesystemFencedResourceExecutor(
        env_one["executor"].authority,
        root=root,
        state_dir=tmp_path / "shared-filesystem-state",
    )
    executor_two = FilesystemFencedResourceExecutor(
        env_two["executor"].authority,
        root=root,
        state_dir=tmp_path / "shared-filesystem-state",
    )
    try:
        _, result_one = env_one["runtime"].execute_effect(
            env_one["signed"].token,
            env_one["request"],
            executor_one,
        )
        _, result_two = env_two["runtime"].execute_effect(
            env_two["signed"].token,
            env_two["request"],
            executor_two,
        )

        assert target_one != target_two
        assert target_one.read_bytes() == b"content for task one"
        assert target_two.read_bytes() == b"content for task two"
        receipt_one = env_one["registry"].get_resource_commit_receipt(
            result_one["commit_nonce"]
        )
        receipt_two = env_two["registry"].get_resource_commit_receipt(
            result_two["commit_nonce"]
        )
        assert receipt_one is not None and receipt_one["task_id"] == "task-one"
        assert receipt_two is not None and receipt_two["task_id"] == "task-two"
    finally:
        executor_one.close()
        executor_two.close()
