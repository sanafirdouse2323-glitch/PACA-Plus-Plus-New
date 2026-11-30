# PACA++ New

**Status: security research prototype. Not production-ready.**

**Definitive PhD research title:** *Continuous Authorisation and Usage Control Across LLM-Agent Lifecycles: Mechanisms for Memory, Planning, Tool Use, Communication, and Action Execution.*

PACA++ New investigates provenance-aware, capability-based authorisation across selected LLM-agent lifecycle boundaries. The repository contains policy and lifecycle controls, authority and provenance components, local resource mediators, optional execution controls, framework adapters, read-only provider integrations, evaluation tooling and bounded TLA+ models.

It does **not** provide complete lifecycle mediation or a universal security boundary. Only operations routed through configured PACA adapters receive the corresponding checks. Direct host, framework, store, subprocess, network and provider paths can remain outside those boundaries. Do not deploy this project as the sole control protecting sensitive data or consequential actions.

**Repository boundary:** this research project is separate from the [PACA-Plus-Plus enterprise authorisation gateway](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus). Their code, deployment claims and evidence must not be combined.

## Research question

The research asks whether authorisation and usage-control decisions can remain valid and enforceable as an LLM agent moves through input/retrieval, memory, plan proposal, tool use, inter-agent communication, delegation and consequential effects. The target is continuous control across these transitions, not a claim that every transition is already mediated.

The lifecycle is the **research target**, not a claim that every stage is implemented or mediated. The research question is whether a composable model provides measurable protection across transitions beyond focused controls such as [Multi-CaMeL](https://arxiv.org/abs/2610.05640) for cross-agent provenance and [AID-Guard](https://arxiv.org/abs/2608.21159) for delegated effects. PACA++ New has not demonstrated superiority over these systems or a complete lifecycle guarantee. See the [research programme](docs/AGENT_LIFECYCLE_SECURITY_RESEARCH.md).

## Intended uses and research applications

PACA++ New is an **executable research prototype** for studying continuous authorisation and usage control across selected LLM-agent lifecycle boundaries. It is intended for controlled research, security experimentation, framework-integration work and reproducible evaluation—not as a ready-to-deploy security product.

Researchers and developers can use the prototype to:

- **Study provenance and memory:** experiment with source labels, lineage and selected memory/checkpoint adapters, including whether restrictions remain available when information is reused. The host integration must supply trustworthy source and lineage data; raw stores and unwrapped paths can bypass the adapters.
- **Test planning controls:** evaluate the optional approved-plan gate, which binds approved step identifiers to exact typed-request digests. It does not inspect model reasoning, prove that the host submitted every intended effect, or enforce step order and dependencies.
- **Examine tool use and execution:** test authorization at configured tool, framework and local resource boundaries, including selected logical-resource, filesystem and broker-mediated operations. Direct calls outside those configured paths are not intercepted.
- **Investigate delegation and communication:** test authority lineage, scoped delegation, lifecycle-aware message paths and selected revocation cases between agents.
- **Evaluate usage control and failure handling:** exercise selected quotas, one-use restrictions, replay/tampering checks and revocation timing, and inspect what the protected local resource accepts.
- **Explore formal models and integrations:** inspect the bounded TLA+ models and experiment with the available AgentDojo, LangChain, LangGraph and read-only provider adapters.

### Example research scenarios

1. **Sensitive information reused from memory:** retrieve information with source and provenance labels, store it through a configured adapter, then test whether a later authorised operation retains and checks the required context. This tests selected wrappers; it does not establish protection for arbitrary memory stores or all model context.
2. **Delegated agent loses authority:** delegate a bounded capability to a worker, revoke it, and test whether a supported operation is rejected. The offline lifecycle demonstration includes a deterministic local SQLite case in which delegated authority is revoked after permit issuance and before the resource transaction.
3. **Unapproved or altered plan step:** approve typed candidate requests and then test whether a request with a different digest or an unapproved step is rejected by the optional plan gate. Ordering and plan completeness remain responsibilities of the trusted host/orchestrator.
4. **Unauthorised resource change:** attempt a selected file or logical-resource operation and inspect the local mediator/commit result, rather than treating a policy decision alone as proof that an effect was prevented.
5. **Multi-agent information and permission flow:** pass information or delegated authority through configured communication paths and test lineage, tenant and permission constraints at those paths.

### Who may use it

The intended audience includes PhD and university researchers, AI-agent and cybersecurity researchers, framework developers building controlled integrations, and research laboratories studying agent authorization, provenance, delegation, memory security and resource-side enforcement.

### Lifecycle studied

The research connects **input and retrieval → memory and context → planning → tool use and communication/delegation → action execution and resource commit**. This is the lifecycle under investigation, not a statement that every transition is currently mediated by PACA++ New.

### Research claims and boundaries

The central research question is whether connecting provenance-conditioned authorization, delegated authority, usage constraints and selected resource-side checks can reduce unauthorised effects compared with suitable stage-specific baselines while preserving legitimate task completion. That is a hypothesis to evaluate, not a result already established by this repository.

The current prototype demonstrates selected mechanisms, deterministic local scenarios, tests, integrations and bounded formal models. It does **not** demonstrate universal agent protection, complete lifecycle mediation, protection of every memory/tool/provider path, remote-provider commit enforcement, distributed revocation guarantees, production readiness or superiority over existing systems. The live-LLM comparative evaluation and independent security assurance remain incomplete. See [current prototype status](docs/RESEARCH_PROTOTYPE_STATUS.md) for the implementation/evidence matrix and remaining gates.


## Quick start

Requires Python 3.10 or later.

```bash
python -m pip install -e ".[dev,api,providers]"
pytest -q
python -m paca list
python -m paca demo C02 paca
python -m paca bench /tmp/paca-benchmark
```

The benchmark command writes `index.html` and `results.json` to the chosen output directory. Use a temporary directory; the checked-in files under `docs/` are historical report snapshots.

### Offline lifecycle example

```bash
python -m pip install -e ".[dev]"
python examples/lifecycle_security_demo.py --output /tmp/paca-lifecycle-demo.json
```

This deterministic, local SQLite example runs three cases through selected retrieval, delegation, messaging and resource-write paths: trusted input commits, untrusted input is denied, and a delegated capability revoked after permit issuance is denied by the atomic pre-commit fence. The revocation case uses deterministic fault injection at the registry boundary. It uses fixed test data, demonstration HMAC keys and a permissive test metadata callback. It does not call an LLM or external provider and is not a deployment recipe. See the [research prototype runbook](docs/RESEARCH_PROTOTYPE_RUNBOOK.md) and [communication integration notes](docs/LIFECYCLE_COMMUNICATION_INTEGRATION.md).

## What is implemented

The six groups below organise related code; they are **not six complete or independently deployable security layers**.

| Group | Main modules | Implemented scope and boundary |
|---|---|---|
| **1. Policy and lifecycle** | `paca/ast.py`, `parser.py`, `compiler.py`, `evaluator.py`, `engine.py`, `obligations.py`, `monitor.py`, `runtime.py`, `lifecycle.py`, `agent_runtime.py` | Policy evaluation and selected session, task, purpose, policy-epoch, provenance and tool checks. An optional `require_approved_plan` gate binds typed requests to exact step identifiers and request digests before execution; it does not enforce execution order. When configured, `PACAAgentRuntime` also checks delegation and message send/receive. Other call paths are not intercepted. |
| **2. Authority and usage state** | `paca/authority.py`, `authority_runtime.py`, `authority_registry.py`, `postgres_authority.py`, `ledger.py`, `ledger_schema.py` | Capability issuance/verification, delegation, revocation, quotas and operation state. PostgreSQL is a shared-primary authority backend, not a distributed lifecycle store. Production workload identity and managed key custody are not included. |
| **3. Provenance and memory** | `paca/provenance.py`, `durable.py`, `memory.py`, `memory_store.py`, `messages.py` | Typed labels, lineage, durable provenance metadata, memory values and selected memory, connector and message adapters. Values and provenance metadata are stored separately; host adapters must provide trustworthy source and lineage evidence. |
| **4. Resource mediation and commits** | `paca/resource_commit.py`, `filesystem_commit.py`, `broker.py`, `broker_write.py`, `unix_broker.py`, `unix_broker_protocol.py`, `paca/contracts/` | Distinct logical-resource, filesystem, broker read/write and optional Linux AF_UNIX paths. They are not one universally wired pipeline; remote-provider mutations and universal destination-side commit fencing are absent. |
| **5. Execution and secure I/O** | `paca/sandbox.py`, `secure_io.py`, `secure_network.py` | Optional Docker command execution and selected Linux filesystem/network protections. These are not mandatory OS-wide isolation and are not automatically applied to every tool or connector. |
| **6. Framework and provider adapters** | `paca/integrations/agentdojo.py`, `langchain_middleware.py`, `langgraph.py`, `langgraph_checkpoint.py`, `providers.py` (compatibility facade), `provider_core.py`, `gmail.py`, `microsoft_graph.py`, `slack.py`, `qdrant.py` under `paca/integrations/` | Explicit AgentDojo, LangChain and LangGraph integrations and read-only Gmail, Microsoft Graph, Slack and Qdrant ingress. Direct framework/tool/database calls can bypass wrappers; provider CI uses mocked HTTP. |

### Why related components remain separate

Some similarly named or adjacent modules enforce different invariants and must not be merged just to reduce file count:

- The **Monitor operation ledger** records monitor operation/token history; the **authority registry** stores capability, revocation, quota and resource-receipt state.
- The **runtime logical-resource fence**, **broker write mediator** and **filesystem commit adapter** have different effect and transaction contracts.
- The **AF_UNIX transport** provides process communication and peer-credential checks for configured mediators; it is not another policy engine or a universal broker.

Tests, TLA+ models, simulators, scenarios, benchmarks and reports are assurance/evaluation tooling, not additional runtime security components.

The package and research entry points are also separate from those security components: `paca/__main__.py`, `paca/cli.py` and `paca_executor.py` expose the CLI and local decision API; `paca/baselines.py`, `paca/bench.py`, `paca/evaluation_statistics.py`, `paca/harness.py`, `paca/report.py` and `paca/scenarios.py` support deterministic simulations and reporting. AgentDojo benchmark loading and execution live in `paca/integrations/agentdojo_benchmark.py`, `paca/integrations/agentdojo_load.py` and `paca/integrations/agentdojo_workspace.py`; `paca/integrations/model_usage.py` captures usage metadata for the opt-in evaluation. These modules do not add enforcement beyond the boundaries described above.

## Installation profiles and optional integrations

The `core`, `extended` and `research` extras are dependency profiles, not security levels. CI runs the same `tests/test_profile_security_contract.py` contracts under each profile; this checks selected shared behaviour, not complete adapter security.

```bash
python -m pip install -e ".[core]"
python -m pip install -e ".[extended]"
python -m pip install -e ".[research]"
```

The existing fine-grained extras remain available:

```bash
python -m pip install -e ".[dev,agentdojo]"
python -m pip install -e ".[dev,langgraph]"
python -m pip install -e ".[dev,langgraph-postgres]"
python -m pip install -e ".[providers]"
python -m pip install -e ".[protocol]"
python -m pip install -e ".[postgres]"
```

Docker, PostgreSQL servers, TLA+/TLC, model credentials, production identity services and secure deployment configuration must be provisioned separately. See [installation profiles](docs/INSTALLATION_PROFILES.md).

## Local reference API

The FastAPI service is a **decision demonstration only**:

```bash
python -m pip install -e ".[api]"
uvicorn paca_executor:app --host 127.0.0.1 --port 8000
```

`GET /health` and `POST /decide` are available locally. The API accepts caller-supplied demonstration capability data, does not authenticate an issuer or connect to real tools, and always reports `effect_executed: false`. It is not an enforcement boundary for real actions. The Dockerfile builds this same API; do not expose it as a production service.

## Evidence and known limits

The built-in simulator has 30 author-written deterministic attack scenarios and 11 benign workflows. Its comparison defences are hand-authored models, not independently deployed products. Results are internal development evidence, not an independent benchmark or proof of real-agent attack resistance.

The checked-in `docs/index.html` and `docs/results.json` are historical snapshots. CI regenerates simulator output as an artifact. AgentDojo adapter tests and dry-run preflight do not count as live-agent evaluation. The billable live-model benchmark runs only for a pull request explicitly labelled `run-live-agentdojo` and only when the protected `OPENAI_API_KEY` secret is configured. Ordinary branch pushes do not run the live benchmark.

Important unresolved boundaries include:

- **Complete mediation:** raw host, framework, store, database, subprocess and network paths can bypass PACA adapters. The optional AF_UNIX broker is wired only for selected local mediators.
- **Lifecycle context:** the runtime session identifier is local audit context, not authenticated transport identity. Identity/task callbacks and connector labels are trusted host inputs; arbitrary model-context dependencies are not discovered automatically.
- **Keys and identity:** Ed25519 issuer/verifier separation exists, but OIDC/workload identity, KMS/HSM custody, authenticated key distribution, automated rotation and emergency key revocation do not.
- **Persistence and recovery:** provenance, memory values and the Monitor operation ledger use SQLite; the PostgreSQL authority registry is single-primary. Cross-store atomicity, complete replication and safe distributed failover are not provided.
- **External effects and isolation:** provider integrations are read-only. Remote-provider conditional commit/idempotency enforcement and a production approval service are absent. Docker isolation is opt-in and cannot prevent direct host/framework bypasses.
- **Evaluation:** no completed matched live-agent effectiveness study, comprehensive host-level bypass evaluation or independent security audit is claimed.
- **Repository governance:** rechecked on 30 November 2026, after PR #72 merged: `main` remains unprotected and the repository has no active rulesets. An administrator must configure and verify branch/tag rulesets and required reviewers before setting `PACA_RELEASE_GOVERNANCE_VERIFIED=true`.

CI success and bounded TLC model checks establish results only for the tests and finite states actually exercised. They are not a security certification. See the [seven-requirements status](docs/SEVEN_REQUIREMENTS_STATUS.md), [direct-bypass evaluation](docs/DIRECT_BYPASS_EVALUATION.md) and [repository security configuration](docs/REPOSITORY_SECURITY_CONFIGURATION.md).

## Documentation index

Use each document for one primary purpose:

- **Current implementation and next work:** [current prototype status](docs/RESEARCH_PROTOTYPE_STATUS.md) (live implementation/evidence matrix, updated 30 November 2026); [security roadmap](docs/security-roadmap.md) and [seven requirements](docs/SEVEN_REQUIREMENTS_STATUS.md) (explicitly frozen assessments, retained for historical traceability and to be read with the current status matrix).
- **Research:** [research programme](docs/AGENT_LIFECYCLE_SECURITY_RESEARCH.md) (question and related work); [prototype dossier](docs/RESEARCH_PROTOTYPE_DOSSIER.md) (PhD-facing synthesis); [prototype runbook](docs/RESEARCH_PROTOTYPE_RUNBOOK.md) (reproducible local demonstration and interpretation); [six-point evaluation protocol](docs/SIX_POINT_INDUSTRY_EVALUATION_PROTOCOL.md) (study design).
- **Target design and semantics:** [architecture specification](docs/ARCHITECTURE_SPECIFICATION.md) (proposed architecture only); [security semantics](docs/SECURITY_SEMANTICS.md); [versioned protocol contracts](contracts/v1.0.0/README.md).
- **Implemented boundaries:** [lifecycle enforcement](docs/AGENT_LIFECYCLE_ENFORCEMENT.md); [durable lifecycle](docs/DURABLE_LIFECYCLE_SECURITY.md); [communication integration](docs/LIFECYCLE_COMMUNICATION_INTEGRATION.md); [AgentDojo](docs/agentdojo-integration.md); [PostgreSQL checkpoint adapter](docs/POSTGRES_CHECKPOINT_AND_LIFECYCLE_MODEL.md); [Linux broker deployment](docs/UNIX_BROKER_DEPLOYMENT.md).
- **Evaluations and historical records:** [Phase A baseline audit](docs/LIFECYCLE_PHASE_A_BASELINE_AUDIT.md) and [Phase 1 adversarial audit](docs/ADVERSARIAL_SECURITY_AUDIT_PHASE_1.md) are historical snapshots, not current full-repository audits; [containment evaluation](docs/CONTAINMENT_EVALUATION.md); [policy continuity](docs/POLICY_CONTINUITY_EVALUATION.md).
- **Repository operations:** [security configuration](docs/REPOSITORY_SECURITY_CONFIGURATION.md); [security reporting policy](SECURITY.md); [changelog](CHANGELOG.md).

## Licence

This is source-available academic and non-commercial software. Commercial use requires separate written permission; see [LICENSE](LICENSE).
