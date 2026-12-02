# PACA++ New

**Status: working AI-agent security prototype. Not production software.**

PACA++ New is a Python prototype for demonstrating provenance-aware authorisation and usage control across selected AI-agent operations. It brings together policy checks, signed capabilities, provenance-aware memory, scoped delegation, authenticated agent messaging, selected framework adapters and local resource-commit fences.

The prototype is intended to be installed, run, inspected and extended by developers. Its central demonstration connects trusted input, memory access, plan approval, delegation, agent communication and a protected local write. The repository also includes focused tests, optional integrations, simulation tools and bounded formal models.

**Prototype boundary:** only operations routed through configured PACA adapters receive their corresponding checks. Direct host, framework, store, subprocess, network and provider paths may remain outside those boundaries. This prototype does not provide complete lifecycle mediation, a universal security boundary or production deployment guarantees. Do not use it as the sole control protecting sensitive data or consequential actions.

**Repository separation:** PACA-Plus-Plus-New is separate from the [PACA-Plus-Plus enterprise authorisation gateway](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus). Their code, deployment claims and evidence must not be combined.

## Main prototype capabilities

- **Policy and lifecycle checks:** selected principal, tenant, task, purpose, policy-epoch, provenance, tool and typed-plan checks.
- **Authority and usage control:** signed capabilities, scoped delegation, revocation, quotas and one-use operation state.
- **Memory and provenance:** labelled information, lineage tracking, persisted memory values and selected LangGraph/checkpoint adapters.
- **Agent communication:** authenticated message envelopes, recipient checks, provenance binding and replay protection on configured paths.
- **Execution and resource protection:** selected logical-resource, filesystem and broker-mediated operations with local commit checks.
- **Framework and provider adapters:** explicit AgentDojo, LangChain and LangGraph integrations, plus read-only Gmail, Microsoft Graph, Slack and Qdrant connectors.

These are implemented components with different boundaries, not a claim that every agent action or external effect is automatically mediated. See the [prototype status](docs/PROTOTYPE_STATUS.md) and [lifecycle enforcement boundaries](docs/AGENT_LIFECYCLE_ENFORCEMENT.md) for the exact scope.

## Optional technical references

The repository retains supplementary threat mappings, evaluation records and formal models. These support inspection and verification; they are not the project's primary purpose and do not imply certification, universal protection or comparative superiority. See the [machine-readable framework crosswalk](docs/framework_threat_crosswalk.json), [bounded model guide](models/README.md) and [evaluation records](docs/industry_comparator_matrix.json). The crosswalk records the project-authored mapping for AML.T0050 — Command and Scripting Interpreter as an optional reference, not as a claim of OS-level command protection.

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

### Local lifecycle demonstration

```bash
python -m pip install -e ".[dev]"
python examples/lifecycle_security_demo.py --output /tmp/paca-lifecycle-demo.json
```

This deterministic, local SQLite example runs four cases through selected provenance, memory, planning, delegation, messaging and resource-write paths: a trusted benign write commits; untrusted source content is denied; a persisted derived-summary fixture keeps its source lineage but is downgraded to untrusted and denied; and a delegated capability revoked after permit issuance is denied by the atomic pre-commit fence. The derived case exercises `TrustedMemoryAdapter.write_derived()` with fixed data, not a live model. The revocation case uses deterministic fault injection at the registry boundary. The example uses demonstration HMAC keys and a permissive test metadata callback. It does not call an LLM or external provider and is not a deployment recipe. See the [prototype runbook](docs/PROTOTYPE_RUNBOOK.md) and [communication integration notes](docs/LIFECYCLE_COMMUNICATION_INTEGRATION.md).

## Prototype components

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

The package and evaluation entry points are also separate from those security components: `paca/__main__.py`, `paca/cli.py` and `paca_executor.py` expose the CLI and local decision API; `paca/baselines.py`, `paca/bench.py`, `paca/evaluation_statistics.py`, `paca/harness.py`, `paca/report.py` and `paca/scenarios.py` support deterministic simulations and reporting. AgentDojo benchmark loading and execution live in `paca/integrations/agentdojo_benchmark.py`, `paca/integrations/agentdojo_load.py` and `paca/integrations/agentdojo_workspace.py`; `paca/integrations/model_usage.py` captures usage metadata for the opt-in evaluation. These modules do not add enforcement beyond the boundaries described above.

## Installation profiles and optional integrations

The `core`, `extended` and `research` extras are dependency profiles, not security levels. The `research` extra is retained as a dependency-group name for evaluation tooling; it does not change runtime enforcement. CI runs the same `tests/test_profile_security_contract.py` contracts under each profile; this checks selected shared behaviour, not complete adapter security.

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

## Current coverage and limits

The built-in simulator has 30 author-written deterministic attack scenarios and 11 benign workflows. Its comparison defences are hand-authored models, not independently deployed products. Results are internal development evidence, not an independent benchmark or proof of real-agent attack resistance.

The checked-in `docs/index.html` and `docs/results.json` are historical snapshots. CI regenerates simulator output as an artifact. AgentDojo adapter tests and dry-run preflight do not count as live-agent evaluation. The billable live-model benchmark runs only for a pull request explicitly labelled `run-live-agentdojo` and only when the protected `OPENAI_API_KEY` secret is configured. Ordinary branch pushes do not run the live benchmark.

Important unresolved boundaries include:

- **Complete mediation:** raw host, framework, store, database, subprocess and network paths can bypass PACA adapters. The optional AF_UNIX broker is wired only for selected local mediators.
- **Lifecycle context:** the runtime session identifier is local audit context, not authenticated transport identity. Identity/task callbacks and connector labels are trusted host inputs; arbitrary model-context dependencies are not discovered automatically.
- **Keys and identity:** Ed25519 issuer/verifier separation exists, but OIDC/workload identity, KMS/HSM custody, authenticated key distribution, automated rotation and emergency key revocation do not.
- **Persistence and recovery:** provenance, memory values and the Monitor operation ledger use SQLite; the PostgreSQL authority registry is single-primary. Cross-store atomicity, complete replication and safe distributed failover are not provided.
- **External effects and isolation:** provider integrations are read-only. Remote-provider conditional commit/idempotency enforcement and a production approval service are absent. Docker isolation is opt-in and cannot prevent direct host/framework bypasses.
- **Evaluation:** no completed matched live-agent effectiveness study, comprehensive host-level bypass evaluation or independent security audit is claimed.
- **Repository governance:** GitHub reports `main` as unprotected, with required status checks disabled, as checked on 2 December 2026. Passing CI is not merge protection. GitHub returned no repository rulesets in the same check. A repository administrator should configure required review/check policies before relying on `main` for controlled integration.

CI success and bounded TLC model checks establish results only for the tests and finite states actually exercised. They are not a security certification. See the [seven-requirements status](docs/SEVEN_REQUIREMENTS_STATUS.md), [direct-bypass evaluation](docs/DIRECT_BYPASS_EVALUATION.md) and [repository security configuration](docs/REPOSITORY_SECURITY_CONFIGURATION.md).

## Documentation index

- **Prototype operation:** [implementation status](docs/PROTOTYPE_STATUS.md), [local demonstration runbook](docs/PROTOTYPE_RUNBOOK.md), [installation profiles](docs/INSTALLATION_PROFILES.md) and [changelog](CHANGELOG.md).
- **Security boundaries:** [lifecycle enforcement](docs/AGENT_LIFECYCLE_ENFORCEMENT.md), [direct-bypass evaluation](docs/DIRECT_BYPASS_EVALUATION.md), [durable lifecycle controls](docs/DURABLE_LIFECYCLE_SECURITY.md), [communication integration](docs/LIFECYCLE_COMMUNICATION_INTEGRATION.md) and [security semantics](docs/SECURITY_SEMANTICS.md).
- **Architecture and integrations:** [architecture specification](docs/ARCHITECTURE_SPECIFICATION.md), [versioned protocol contracts](contracts/v1.0.0/README.md), [AgentDojo](docs/agentdojo-integration.md), [PostgreSQL checkpoint adapter](docs/POSTGRES_CHECKPOINT_AND_LIFECYCLE_MODEL.md) and [Linux broker deployment](docs/UNIX_BROKER_DEPLOYMENT.md).
- **Optional evaluation material:** [framework threat crosswalk](docs/framework_threat_crosswalk.json), [comparator evidence register](docs/industry_comparator_matrix.json), [bounded TLA+ model guide](models/README.md) and [six-point evaluation protocol](docs/SIX_POINT_INDUSTRY_EVALUATION_PROTOCOL.md).
- **Historical assessments:** [Phase A baseline audit](docs/LIFECYCLE_PHASE_A_BASELINE_AUDIT.md) and [Phase 1 adversarial audit](docs/ADVERSARIAL_SECURITY_AUDIT_PHASE_1.md) are dated snapshots, not current full-repository audits.
- **Repository security:** [security configuration](docs/REPOSITORY_SECURITY_CONFIGURATION.md) and [vulnerability reporting policy](SECURITY.md).

The repository retains older PhD/research-planning notes for traceability. They are supplementary documents, not the product definition or the prototype's completion criteria.

## Licence

This is source-available academic and non-commercial software. Commercial use requires separate written permission; see [LICENSE](LICENSE).
