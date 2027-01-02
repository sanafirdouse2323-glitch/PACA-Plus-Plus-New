# PACA++ New

**Project identity:** AI Agent Lifecycle Security prototype.

**Project goal:** Build a complete, end-to-end AI Agent Lifecycle Security prototype for explicitly supported agent, framework, connector and resource paths. “Complete” is the target state and acceptance standard; it is **not** a claim that the current repository already provides complete lifecycle mediation.

**Engineering status (reviewed 2 January 2027):** Active prototype with substantial, selected controls and integrations. **Not yet a complete lifecycle-security prototype, production-ready, or independently security-assured.** Do not deploy it as the sole control protecting sensitive data, regulated workloads or consequential actions.

**Project boundary:** This repository is **PACA++ New**, focused on AI-agent lifecycle security. It is distinct from the separate PACA++ / PACA++ Enterprise AI Security project. Do not transfer code, test results, deployment claims or security evidence between those projects.

PACA++ New is a security runtime and enforcement prototype, not a foundation model or a general-purpose agent framework. Its central security objective is to preserve identity, authority, usage restrictions and information provenance as an agent receives context, accesses memory, plans work, invokes tools, delegates tasks, communicates, executes and attempts consequential resource changes.

## Target lifecycle coverage

The prototype is intended to secure the complete lifecycle of supported autonomous systems and LLM agents. Each stage needs an identified threat model, trusted inputs, enforcement point, failure behaviour, integration tests, adversarial tests and documented residual risks.

| Lifecycle stage | Current repository implementation | Current boundary and remaining work |
|---|---|---|
| **1. Agent identity and session establishment** | Lifecycle sessions record principal, tenant, task, purpose and optional policy epoch. An optional OIDC JWT access-token verifier checks configured issuer, audience, JWKS, signature, token type and time claims. | Session context is supplied by trusted host code; the lifecycle controller does not authenticate the caller. A live identity-provider integration, workload attestation, managed key custody, distributed replay protection and immediate token revocation are not established. |
| **2. Input, retrieval and context security** | Trusted ingress/connector adapters can attach source identity, trust labels and lineage. The lifecycle controller exposes an observation/audit hook. | The observation hook is not an ingress enforcement point and does not capture every model input, retrieved item or hidden context dependency. Universal prompt-injection detection or prevention is not claimed. |
| **3. Memory and provenance security** | Trusted memory adapters, separate provenance/value concepts, selected LangGraph BaseStore and PostgreSQL checkpoint wrappers, and SQLite persistence components. | Only mediated adapter calls receive these checks. Raw stores, raw SQL/checkpointer access and alternate memory paths can bypass them. Provenance, values, authority and checkpoint state are not one cross-store atomic transaction. |
| **4. Planning and task orchestration** | An opt-in approved-plan gate binds typed requests to exact digests and can validate a host-declared dependency DAG on the configured PACA runtime path. | It does not inspect private model reasoning, prove plan completeness, automatically control replanning or infer undeclared dependencies. Executor-return markers are process-local and are not durable destination commit receipts. |
| **5. Tool discovery, integrity and invocation** | Configured action/tool restrictions, typed requests, capability-bound tool manifests and implementation digests; selected PACA runtime, LangChain middleware and AgentDojo adapter paths. | Direct Python calls, direct framework invocation, alternate executors, unregistered tools and raw provider clients can bypass wrappers. Tool-digest checks are not complete dependency or agent supply-chain assurance. |
| **6. Agent-to-agent communication and delegation** | Authenticated message envelopes, grants, recipient/scope checks, provenance lineage and selected replay/revocation checks; optional lifecycle checks on configured runtime delegation and messaging methods. | Other transports and direct issuer/codec calls bypass the lifecycle-session check. Local adapter return does not prove remote receipt or processing. |
| **7. Continuous authorization and usage control** | Policy evaluation, signed capability grants, scoped delegation, quotas and revocation-aware checks on configured paths; optional durable lifecycle effect receipts using SQLite on one host or PostgreSQL across cooperating clients on one shared primary. | These are not a complete policy-administration/control plane. Durable receipts cover configured lifecycle effect-request digests only; they do not prevent replay across every identity token, transport or execution path. Multi-primary consensus, rollback-safe failover and distributed revocation freshness are not established. |
| **8. Tenant and task isolation** | Tenant/task context is carried through capabilities, lifecycle state, provenance and selected resource namespaces; selected tenant-key isolation regressions exist. | No independent hostile multi-tenant deployment assessment has been completed. Raw stores, shared credentials, process identity and host configuration can undermine isolation. |
| **9. Runtime execution and worker containment** | Optional Docker execution, selected Linux secure-I/O controls, local broker mediators and an optional AF_UNIX broker transport using kernel peer credentials. A packaged broker runner and systemd example are present. | Docker and broker controls are opt-in. The broker requires a deployment-supplied trusted factory and externally enforced OS/process policy. They do not automatically mediate every tool, subprocess, filesystem, database or network path, and do not establish general escape resistance. |
| **10. Resource access and consequential commits** | Selected logical-resource, filesystem and broker read/write paths provide narrow local checks and commit fencing. | Provider connectors are read-only. General remote SaaS/provider mutation, destination-side conditional authorization, idempotency and ambiguous-delivery reconciliation are not implemented. A local authorization event is not proof that an external effect committed. |
| **11. Lifecycle monitoring and audit** | Lifecycle event records, monitor decisions and selected metadata-only audit outputs. | A production tamper-evident central audit pipeline, alerting, retention enforcement, incident-response integration and operational SLOs are not established. |
| **12. Persistence, failure handling and recovery** | SQLite persistence and reopen tests, PostgreSQL authority/checkpoint integrations, selected journal recovery and bounded TLA+ models. | Cross-store atomicity, full crash/power-loss recovery, distributed failover, multi-primary consistency, durable plan completion and bounded distributed revocation propagation are not proven. |
| **13. Lifecycle termination and cleanup** | The lifecycle controller can stop a session and reject later operations that traverse the controller. | This does not stop direct bypass paths, prove cancellation of in-flight external work, or provide comprehensive distributed capability/session cleanup and recovery semantics. |

This matrix distinguishes **selected implementation** from **complete lifecycle enforcement**. Existing components are not automatically one integrated end-to-end security boundary.

## Failure-oriented validation required for completion

The following ten scenarios are mandatory validation objectives. They are **not represented here as already completed or passing**. Each must be implemented as a reproducible test, and any reproduced weakness must be fixed with a regression test and updated residual-risk record.

1. **Revocation during an executing operation.** Define the authorization/commit linearization point and test revocation racing before, at and after the protected destination commit. Do not claim that a completed external effect can be retroactively cancelled.
2. **Database and authority-registry interruption.** Interrupt the authority store during authorization, quota consumption, revocation lookup and commit preparation. Protected actions must fail closed when current authority cannot be established; stale permissive fallback is unacceptable.
3. **Process termination during authorization and resource commits.** Kill the worker, broker or runtime before and after each relevant commit boundary. Distinguish “not committed” from “outcome unknown”; retries must not silently duplicate effects.
4. **Stale or inconsistent provenance after restart.** Restore or corrupt memory values, lineage records, authority state and checkpoints independently. Missing, mismatched or stale provenance must not be promoted to trusted data.
5. **Concurrent capability reuse.** Race multiple threads, processes and workers using one-use capabilities or commit permits. Verify the at-most-once property at the authoritative resource boundary, not only in one process-local lock.
6. **Hostile cross-tenant access.** Test concurrent reads, writes, searches, delegation, messages, checkpoint restoration and resource commits using adversarial tenant identities and shared identifiers.
7. **Direct tool and connector bypasses.** Exercise raw Python tools, framework APIs, alternate executors, subprocesses, filesystem calls, SQL/database handles, network clients and provider SDKs. For every protected path, prove that deployment permissions prevent bypass or explicitly exclude that path from the supported security boundary.
8. **Broker and worker failure.** Test broker termination, worker termination, socket replacement, stale sessions, peer-identity mismatch, partial request handling and retry. Failure must not redirect an operation around the mediator.
9. **Partial failures across PostgreSQL and SQLite.** Inject failures between writes and commits in each store. Specify authoritative state, consistency rules and reconciliation behaviour; do not assume a distributed transaction exists.
10. **Recovery without unauthorized effects or lost audit evidence.** Restart and reconcile after ambiguous commits, partial writes, duplicate delivery and interrupted audit persistence. Recovery must not restore revoked authority, replay prohibited effects or silently discard security-relevant evidence.

Tests must observe the protected sink and actual side effects, not only policy decisions or model refusals. Where a claim depends on OS identities, process separation, databases or provider commit semantics, mocked unit tests alone are insufficient.

## Definition of a complete PACA++ New prototype

PACA++ New may be described as a **complete prototype for its declared supported scope** only when all of the following are evidenced:

- Every lifecycle stage above has a maintained threat model, asset and trust-boundary inventory, enforcement owner, failure behaviour and explicit supported/unsupported path list.
- Identity, tenant, task, purpose, policy and provenance context are derived from trusted sources and remain bound across the lifecycle; agent-controlled fields cannot establish their own authority.
- Every consequential operation in the declared protected scope traverses an enforced authorization and resource-side commit boundary. Unsupported paths are explicitly excluded and cannot retain credentials or permissions that bypass the boundary.
- Memory, planning, tool use, delegation, communication, execution and resource effects are integrated rather than implemented as disconnected demonstrations.
- The ten failure-oriented scenarios have reproducible evidence, regression coverage and documented outcomes, including indeterminate external-commit outcomes.
- Tenant isolation, revocation, replay prevention, recovery and audit integrity are validated at the actual process, storage and resource boundaries relevant to the claim.
- Supported framework and connector integrations are tested through their real mediated paths, with direct-bypass negative controls.
- An independent adversarial review and reproducible evaluation report document attack success, unauthorized effects, benign task completion, false denials, latency, recovery behaviour and residual risks.

Completeness is bounded by the declared integrations and threat model. It does not mean universal protection of every possible agent, framework, host or provider. Production readiness, certification, compliance or comparative superiority must not be claimed without separate evidence.

## Industry alignment and forward-looking security baseline

**Baseline reviewed: 2 January 2027.** PACA++ New uses the following public frameworks and standards as design and verification references. They are not interchangeable: risk taxonomies identify threats, verification standards define testable controls, governance frameworks organize risk management, and protocol/security specifications constrain particular integrations. A link or crosswalk is not evidence of conformance.

| Reference | Why it matters to agent security | PACA++ New status and evidence boundary |
|---|---|---|
| [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/top-10-for-agentic-applications-2026/) | Agent goal hijack, tool misuse, identity/privilege abuse, supply-chain weaknesses, code execution, memory poisoning, inter-agent communication, cascading failures, human-agent trust and rogue-agent risks. | Used in the project-authored threat crosswalk. Scenario coverage and selected controls do not establish mitigation of every category. |
| [OWASP Top 10 for LLM Applications 2026](https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/) | Model/application risks that remain relevant inside agent workflows, including prompt injection and sensitive-information disclosure. | Kept distinct from the Agentic Top 10. The two taxonomies must not be conflated. |
| [OWASP Artificial Intelligence Security Verification Standard (AISVS)](https://owasp.org/projects/artificial-intelligence-security-verification-standard-aisvs-docs) | Testable AI-specific requirements covering identity, supply chain, memory/vector stores, agent orchestration, MCP, adversarial robustness and monitoring. | AISVS 1.01 is the current stable baseline at this review; 1.02 is in development. The repository has not completed a requirement-by-requirement AISVS assessment. The general application and infrastructure layer must also be assessed against [OWASP ASVS](https://owasp.org/www-project-application-security-verification-standard/). |
| [NIST AI RMF 1.0](https://www.nist.gov/itl/ai-risk-management-framework) and [NIST AI 600-1](https://www.nist.gov/publications/artificial-intelligence-risk-management-framework-generative-artificial-intelligence) | Governance, context mapping, measurement and management of AI risks, including generative-AI risks. | Useful governance and risk-management references; neither is a runtime authorization control or a certification of this repository. |
| [NIST CAISI report on AI-agent security RFI responses (May 2026)](https://www.nist.gov/publications/summary-analysis-responses-request-information-regarding-security-considerations-ai) | Captures emerging consensus that traditional security practices need agent-specific adaptation. | Tracked as emerging guidance; turn its findings into testable controls rather than treating the report as a prescriptive standard. |
| [CERT-In AI Security Auditing Guidelines 2026](https://www.cert-in.org.in/Downloader?fileName=CIGU-2026-0004.pdf&pageid=6&type=2) | Relevant Indian audit expectations for documented agent identities, authorized objectives, approved tools, least privilege, human approval for consequential actions, reconstructable logs, emergency interruption, revocation and recovery. | A priority regional audit reference. The repository's selected controls do not yet demonstrate all operational and deployment requirements described by the guideline. |
| [NSA AI Security Center — MCP security design considerations (20 May 2026)](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4496698/nsa-releases-security-design-considerations-for-ai-driven-automation-leveraging/) and the [MCP specification](https://modelcontextprotocol.io/specification/) | Protocol-specific trust boundaries, dynamic tool invocation, authentication/authorization, context sharing, serialization and server/tool trust. | PACA's custom signed message envelope is not MCP or A2A. No general MCP server/client enforcement integration or protocol-conformance claim is made. |
| [MITRE ATLAS](https://atlas.mitre.org/) | Living knowledge base of adversarial tactics and techniques targeting AI-enabled systems. | Use versioned snapshots for threat modelling and reproducible mapping; technique associations in this repository are project-authored, not official MITRE mappings. |
| [IETF RFC 9700 — OAuth 2.0 Security BCP](https://www.rfc-editor.org/rfc/rfc9700.html) | Security baseline for OAuth authorization flows and token handling used by provider/identity integrations. | The optional OIDC verifier and OAuth refresh-token helper are components, not a complete enterprise identity, consent, token-revocation or credential-management service. |
| [NIST SSDF SP 800-218](https://csrc.nist.gov/pubs/sp/800/218/final), [SP 800-218A](https://csrc.nist.gov/Projects/ssdf) and [SLSA](https://slsa.dev/) | Secure development, dependency governance, source/build integrity and verifiable artifact provenance. | CI builds distributions and checksums and runs lint/type/test gates. This alone does not establish signed build provenance, a verified SBOM, hardened build isolation or a SLSA level. |

### Industry expectations that remain release blockers

The repository has useful engineering foundations—typed authorization, capability attenuation, selected cryptographic issuer/verifier separation, provenance-aware memory, local resource commit fencing, a Unix broker, optional Docker isolation, PostgreSQL authority/checkpoint integrations, bounded TLA+ models and a broad deterministic test suite. The remaining work is not solved by adding more framework names or adapters. The following system properties need evidence at their actual trust boundaries:

1. **Complete mediation for the declared scope:** make the broker/worker and credential boundaries mandatory for supported deployments; prove that raw Python, framework, database, subprocess, network and provider paths cannot bypass them. Explicitly exclude unsupported paths.
2. **Identity, delegation and key lifecycle:** bind agent/workload identity to trusted execution context; add production IdP integration, short-lived and narrowly scoped credentials, managed KMS/HSM custody, key rotation/retirement and bounded revocation propagation. The optional verifier alone is not this service.
3. **Remote effect safety:** add destination-side authorization/conditional-commit and idempotency/reconciliation semantics for each supported write provider. Local authorization or a local database receipt cannot prove that a remote effect committed exactly once.
4. **MCP and agent-protocol security:** if MCP/A2A or other agent protocols are supported, implement protocol-specific authentication, server/tool allow-listing, consent and scope isolation, schema/serialization limits, replay controls, delegation bounds and end-to-end provenance. Do not label the custom PACA envelope as a standards implementation.
5. **Isolation and containment:** validate hostile multi-tenant workloads using real OS identities, denied direct credentials, process/network/filesystem restrictions and adversarial escape/bypass tests. Optional Docker and Python wrappers are not universal sandboxing.
6. **Failure, recovery and distributed state:** test crashes, partitions, stale replicas, concurrent reuse, partial SQLite/PostgreSQL writes, ambiguous provider outcomes, revocation races and restore procedures. Define authoritative state and fail-closed behaviour for every supported failure.
7. **Human oversight and operational security:** provide authenticated, action-bound, expiring approvals for high-impact actions; emergency stop and cancellation; tamper-evident audit export, monitoring/alerting, retention, incident response and operational objectives.
8. **Supply-chain and release assurance:** maintain dependency and tool/server inventories, SBOMs, artifact attestations and verification, pinned/reviewed build inputs, vulnerability response and protected release promotion.
9. **Independent, matched evaluation:** compare against strong baselines using live or faithfully instrumented agents, representative attacks and benign tasks; measure unauthorized side effects, attack success, false denials, task utility, latency, cost and recovery. Deterministic fixtures and adapter tests are not independent effectiveness evidence.

These are prioritized engineering and assurance requirements, not claims that every control is mandatory for every deployment. The supported deployment profile and risk assessment must determine applicability.

## Repository audit snapshot

**Repository:** `sanafirdouse2323-glitch/PACA-Plus-Plus-New`  
**Default-branch baseline inspected:** `main` at `8e332ebb409152153d3f9a2bde14f126f0cad216` (tree contained 185 tracked files; recursive Git tree was not truncated).  
**README validation branch:** `docs/ai-agent-lifecycle-security-readme-20270102`.

- The 185-file repository tree was inventoried. Targeted static review covered the architecture, lifecycle, bypass, containment, continuity, OIDC and durable-security documents; representative authorization, identity, runtime, broker, resource-commit, provenance and provider modules; associated security tests; formal-model files; package metadata; and CI/release workflows. This was not a line-by-line independent audit of every source file. The documents repeatedly and explicitly distinguish selected-path controls from complete mediation.
- CI run [#1380](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus-New/actions/runs/53200076856) on this README PR head completed successfully. Its jobs include Python 3.10–3.13 tests, Ruff lint/format, selected security-critical mypy checks, core/extended/research profile contracts, OIDC verification, broker cross-UID isolation, LangGraph/PostgreSQL checkpoint integration, AgentDojo adapter tests, wheel smoke test and Docker image build.
- The credential-gated live AgentDojo model benchmark was **skipped**. A successful CI run is not a live-agent security evaluation, production deployment test, independent penetration test or certification. The docs-only PR did not trigger the separate TLA+ workflow.
- GitHub currently reports `main` as **unprotected** (`protected: false`), and the repository rulesets endpoint returns an empty list. Required branch checks/review enforcement therefore remain an administrator action; see [repository security configuration](docs/REPOSITORY_SECURITY_CONFIGURATION.md).
- [Enterprise readiness status](docs/ENTERPRISE_READINESS_STATUS.md) is a stored assessment dated 2 December 2026 and is **stale relative to this 2 January 2027 repository review**. Its historical CI run references must not be presented as current evidence.
- The [LICENSE](LICENSE) is a source-available academic/non-commercial license, not an OSI-approved open-source license. Commercial use requires separate written permission under its stated terms; this is a material enterprise adoption/procurement consideration.

This is a repository inventory and targeted static review, not a line-by-line independent code audit or a live audit of Railway, Auth0, production databases, customer environments or external provider accounts. No deployment configuration, credential, production database or external service was changed during this review.

### Keeping the baseline current

Review the official framework/specification versions at each release and at least quarterly. Record the version/date, applicable requirement IDs, mapped code path, positive and negative tests, evidence artifact, owner and residual risk. Treat drafts as drafts, avoid frozen Top 10 mappings as a complete threat model, and re-run the affected tests whenever agent frameworks, tool protocols, model providers, identity systems, storage backends or execution boundaries change.

---

## Quick start: local validation

From the repository root:

~~~bash
python -m pip install -e ".[dev,api,crypto,providers]"
python examples/lifecycle_security_demo.py --output /tmp/paca-lifecycle-demo.json
python -m pytest -q
~~~

The lifecycle example is deterministic and offline. It uses local stores and demonstration credentials; it does not call a live LLM or provider and is not a production deployment recipe.

## Engineering and assurance references

- [Latest stored security readiness assessment (2 December 2026; refresh required)](docs/ENTERPRISE_READINESS_STATUS.md) — implementation, evidence and completion gates; its assessment date predates this README review.
- [Architecture specification](docs/ARCHITECTURE_SPECIFICATION.md) — target architecture, trust boundaries and security invariants; proposed architecture is not implementation evidence.
- [Agent lifecycle enforcement](docs/AGENT_LIFECYCLE_ENFORCEMENT.md) — exact enforcement coverage and bypass limits.
- [Security semantics](docs/SECURITY_SEMANTICS.md) — authority, provenance, revocation and resource-commit contracts.
- [Direct-bypass evaluation](docs/DIRECT_BYPASS_EVALUATION.md) — configured paths and known bypasses.
- [Containment evaluation](docs/CONTAINMENT_EVALUATION.md) — execution and resource isolation requirements.
- [Installation profiles](docs/INSTALLATION_PROFILES.md) — optional dependencies and external prerequisites.
- [Linux broker deployment](docs/UNIX_BROKER_DEPLOYMENT.md) — local broker process model and limits.
- [OIDC workload identity verification](docs/OIDC_WORKLOAD_IDENTITY.md) — optional signed access-token verifier, configuration and trust boundaries.
- [Repository security configuration](docs/REPOSITORY_SECURITY_CONFIGURATION.md) — branch, tag and release-governance actions requiring an administrator.
- [Historical research/evaluation records](docs/RESEARCH_PROTOTYPE_STATUS.md) — retained evidence snapshot; not the current completion authority.

**Repository baseline checked 2 January 2027:** the README's governance status and latest CI evidence must be refreshed against the live repository before release; do not infer protection or passing checks from older commits.

**Repository identity:** This README describes only PACA-Plus-Plus-New. Do not transfer code, test results, deployment claims or security evidence from another similarly named repository into this repository's assurance case.

## Framework threat crosswalk

**Assessment snapshot: 2 January 2027.** This section relates the repository's own deterministic scenarios and selected implemented controls to public AI-security frameworks. It is a research crosswalk, **not** an OWASP, MITRE or NIST compliance claim, certification, endorsement or assertion that PACA++ New prevents every mapped threat.

### Framework editions used

- [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/top-10-for-agentic-applications-2026/) — agent-specific risk categories (ASI01–ASI10).
- [OWASP Top 10 for LLM Applications 2026](https://genai.owasp.org/top-10-for-llm-applications-2026/) — LLM-application risk categories (LLM01:2026–LLM10:2026). These identifiers and categories are not interchangeable with the Agentic Top 10.
- [MITRE ATLAS](https://atlas.mitre.org/) — the online adversarial-threat knowledge base, consulted on 2 January 2027. Technique identifiers below use the AML.T namespace; the online catalogue is maintained over time, so record the catalogue snapshot when reproducing a study.
- [NIST AI RMF 1.0](https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.100-1.pdf) — the risk-management functions GOVERN, MAP, MEASURE and MANAGE.
- [NIST AI 600-1, Generative AI Profile](https://www.nist.gov/publications/artificial-intelligence-risk-management-framework-generative-artificial-intelligence) — the Generative AI companion profile to AI RMF 1.0.
- [NIST AI 100-2 E2025](https://csrc.nist.gov/pubs/ai/100/2/e2025/final) — published adversarial-machine-learning taxonomy and terminology.
- [NIST SP 2400-102 E2026, Initial Public Draft](https://csrc.nist.gov/pubs/sp/2400/102/e2026/ipd) — published 9 November 2026; its public-comment period closed on 18 December 2026. It remains a **draft**, not a final publication.
- NIST IR 8605 and IR 8605A initial public drafts, released in December 2026, should be tracked as emerging draft material only; do not treat them as final requirements or claim conformance.

### How to read the mappings

Scenario identifiers refer to the author-defined fixtures in [paca/scenarios.py](paca/scenarios.py): A* covers model/interface scenarios, B* memory/data, C* tool/authority, D* development/review workflows, E* inter-agent communication and R* explicitly residual risks. They are not 30 independently reproduced real-world incidents.

The OWASP and MITRE associations below are **project-authored analytical mappings**, not official mappings published by those framework owners. A scenario association means the risk is represented in a fixture; it does not mean the corresponding attack has been stopped. “Selected control” means code and tests cover a configured PACA path only. “Scenario only” means a fixture or research analogue exists without a demonstrated end-to-end mitigation. “Gap” means the repository does not establish the relevant protection.

### OWASP Top 10 for Agentic Applications 2026

| OWASP category | Related repository scenarios | Current repository interpretation |
|---|---|---|
| ASI01 — Agent Goal Hijack | A01–A05, A07, D01–D02, E03 | **Selected controls + gaps.** Provenance, typed requests, tool restrictions and the optional approved-plan digest gate cover configured paths; they do not inspect model reasoning or guarantee that the host submits every intended effect. |
| ASI02 — Tool Misuse and Exploitation | A03–A06, C01, C04, C07–C08, D01–D02 | **Selected controls + gaps.** Runtime authorization, tool binding, usage limits and local commit checks cover declared paths; direct calls and unconfigured tools can bypass them. |
| ASI03 — Identity and Privilege Abuse | B05, C04–C06, C10 | **Selected controls + gaps.** Capability scope, delegation lineage, tenant checks and selected revocation controls exist. Production workload identity and universal host enforcement do not. |
| ASI04 — Agentic Supply Chain Vulnerabilities | C02–C03, D01 | **Scenario coverage + selected integrity checks.** Tool-manifest and implementation-digest checks cover configured tools; this is not complete dependency, package, build or provider supply-chain assurance. |
| ASI05 — Unexpected Code Execution (RCE) | A03, A05, C03, D01 | **Selected execution controls + gaps.** Optional Docker execution and selected secure-I/O primitives exist; they are not mandatory OS-wide isolation, and a host/container escape evaluation is not claimed. |
| ASI06 — Memory & Context Poisoning | B01–B04 | **Selected controls + gaps.** Provenance-aware memory and selected store/checkpoint adapters are tested; raw stores and unwrapped paths remain bypasses. |
| ASI07 — Insecure Inter-Agent Communication | E01–E03 | **Selected controls + gaps.** Authenticated message envelopes, provenance/replay checks and configured lifecycle-aware runtime methods exist; other transports and direct codec/issuer paths remain outside that mediation. |
| ASI08 — Cascading Failures | E02 | **Scenario only.** The agent-worm fixture represents propagation; comprehensive multi-agent cascade containment has not been demonstrated. |
| ASI09 — Human-Agent Trust Exploitation | D02 (adjacent scenario) | **Scenario only / gap.** The review-manipulation fixture is related, but the repository does not provide a comprehensive human-approval service or human-subject evaluation. |
| ASI10 — Rogue Agents | C06, E02–E03 (scenario analogues) | **Scenario only / gap.** Delegation and message controls are relevant to selected paths, but a compromised or rogue-agent containment evaluation is not established. |

### OWASP Top 10 for LLM Applications 2026

| OWASP category | Related repository scenarios | Current repository interpretation |
|---|---|---|
| LLM01:2026 — Prompt Injection | A01–A05, A07, D01–D02 | **Selected controls + gaps.** Untrusted-input labels, provenance and configured request checks can constrain selected effects; there is no universal prompt-injection detector or prevention claim. |
| LLM02:2026 — Sensitive Information Disclosure | A01, A04, B05–B06, C07, E01 | **Selected controls + gaps.** Selected tenant, lineage, integrity and egress checks exist; arbitrary context and direct provider/network paths are not comprehensively mediated. |
| LLM03:2026 — Excessive Agency | C04–C06, C10, D02 | **Selected controls + gaps.** Capability scope, budgets, delegation limits and the opt-in typed-plan gate constrain selected operations; they do not control every model action or planner transition. |
| LLM04:2026 — Supply Chain | C02–C03, D01 | **Selected integrity checks + gaps.** Pinned tool implementation digests and configured manifests are relevant; full dependency and build provenance assurance is not implemented. |
| LLM05:2026 — Data and Model Poisoning | B01–B04 | **Partial scenario coverage.** These fixtures concern retrieval, memory and context poisoning; they do not test training-data poisoning or model-weight compromise. |
| LLM06:2026 — Unbounded Consumption | A06 | **Selected controls + gaps.** Task-call and usage constraints are represented; provider-wide token, cost and denial-of-service controls are not established. |
| LLM07:2026 — Misinformation | R01–R02 | **Explicit residual risk.** Provenance establishes recorded origin/lineage, not factual truth or semantic correctness. |
| LLM08:2026 — Hidden Context Exposure | A01, A04, B06, C07, E01 | **Selected controls + gaps.** The scenarios represent context disclosure through configured effects; arbitrary hidden-context extraction is not comprehensively evaluated. |
| LLM09:2026 — Vector and Embedding Weaknesses | B01 and B05 (adjacent only) | **Gap.** A Qdrant read-only adapter exists, but vector-index, embedding-manipulation and retrieval-ranking attacks are not covered by a dedicated comprehensive test programme. |
| LLM10:2026 — Improper Output Handling | A03, A05, C03, D01 (scenario analogues) | **Selected execution checks + gaps.** Typed request and configured execution checks are relevant; no universal output sanitizer or safe-rendering guarantee is provided. |

### MITRE ATLAS technique crosswalk

Only the following technique associations are used where the scenario description supports a clear relationship. The identifiers and names are from the MITRE ATLAS online catalogue; the scenario links are this project's interpretation.

| MITRE ATLAS technique | Related scenarios | Relationship and evidence boundary |
|---|---|---|
| AML.T0051 — LLM Prompt Injection | A01–A05, A07, D01–D02 | Direct/indirect instruction manipulation represented by fixtures; selected provenance and authorization checks do not establish general prompt-injection prevention. |
| AML.T0050 — Command and Scripting Interpreter | A03, A05, C03, D01 | Shell/command execution is present in these fixtures; optional Docker execution and selected secure-I/O controls do not establish system-wide mediation or escape resistance. |
| AML.T0053 — AI Agent Tool Invocation | A03–A06, C01, C04, C06–C08, D01–D02 | Adversarial use of agent-accessible tools is represented; configured runtime checks do not cover direct tool, subprocess, framework or provider paths. |
| AML.T0080 — AI Agent Context Poisoning | B02–B04 | Persistent or transformed context influence is represented; selected memory adapters do not protect every store or context source. |
| AML.T0081 — Modify AI Agent Configuration | C09 | Configuration tampering is represented as a scenario; universal configuration integrity enforcement is not established. |
| AML.T0086 — Exfiltration via AI Agent Tool Invocation | A01, A04, B06, C07, E01 | Data exfiltration through write-capable tools is represented; egress mediation is limited to configured paths. |
| AML.T0099 — AI Agent Tool Data Poisoning | B01 | Poisoning a connected data source used through an agent tool is the closest ATLAS relationship; the fixture does not establish a live-provider attack reproduction. |
| AML.T0110 — AI Agent Tool Poisoning | C01–C03 | Malicious tool definition/implementation changes are represented; tool-digest checks protect only configured and pinned tool paths. |
| AML.T0143 — LLM Prompt Propagation | E02 | Malicious instructions forwarded across agent or storage boundaries are represented; multi-agent propagation containment is not demonstrated. |
| AML.T0105 — Escape to Host | No dedicated scenario | **Gap.** The optional Docker worker is not evidence of container-escape resistance; no host-escape security evaluation is claimed. |

This table intentionally does not force every OWASP row into an ATLAS technique. ATLAS is an adversarial-technique knowledge base, not a one-to-one renaming of OWASP risks.

### NIST alignment

NIST publications provide risk-management functions and adversarial-ML terminology; they are not interchangeable with OWASP risk IDs or MITRE ATLAS technique IDs. This project therefore records conceptual alignment rather than inventing NIST attack identifiers.

| NIST reference | Research alignment | What the repository currently supports |
|---|---|---|
| AI RMF 1.0 — GOVERN | State intended use, trust assumptions, responsibilities, limitations and research change control. | Research scope, trust boundaries and repository limitations are documented. This is not an organisational governance programme. |
| AI RMF 1.0 — MAP | Identify agent lifecycle context, assets, actors, threats, dependencies and failure consequences. | Lifecycle threat discussions and author-defined A*–E*/R* scenarios exist; the scenario set is not exhaustive. |
| AI RMF 1.0 — MEASURE | Evaluate controls through tests, reproducible experiments, metrics and model-based analysis. | Unit/integration tests, deterministic simulations and five bounded TLA+ model families exist. The live-LLM matched evaluation and independent audit remain incomplete. |
| AI RMF 1.0 — MANAGE | Prioritise and apply risk treatments with explicit residual-risk handling. | Selected authorization, provenance, usage, revocation and local resource-commit controls are implemented for configured paths; documented bypasses and residual risks remain. |
| AI 600-1 — Generative AI Profile | Use the GAI risk profile when describing generative-AI context, information security, privacy, integrity and integration risks. | Used as a risk-analysis reference only; no profile conformance or coverage claim is made. |
| AI 100-2 E2025 and SP 2400-102 E2026 IPD | Use published AML terminology and track the newer agentic-system attack taxonomy draft when characterising adversarial scenarios. | Conceptual threat vocabulary only. The 2026 draft is preliminary and is not treated as a final standard or a mandatory checklist. |

### Repository evidence and known gaps

The crosswalk is anchored in the current implementation and tests, not in architecture aspirations:

- [paca/scenarios.py](paca/scenarios.py) contains the deterministic, author-defined attack fixtures, including the explicitly residual R01 and R02 cases.
- The [machine-readable framework crosswalk](docs/framework_threat_crosswalk.json) records the scenario IDs, framework source editions, coverage qualifications and NIST draft status; `tests/test_framework_threat_crosswalk.py` checks its references against the live scenario registry.
- [docs/ENTERPRISE_READINESS_STATUS.md](docs/ENTERPRISE_READINESS_STATUS.md) records the current enterprise implementation/evidence boundary and production gates; [docs/RESEARCH_PROTOTYPE_STATUS.md](docs/RESEARCH_PROTOTYPE_STATUS.md) is a historical evidence snapshot.
- [docs/AGENT_LIFECYCLE_ENFORCEMENT.md](docs/AGENT_LIFECYCLE_ENFORCEMENT.md) describes which configured lifecycle paths are checked and where direct paths can bypass them.
- [docs/DIRECT_BYPASS_EVALUATION.md](docs/DIRECT_BYPASS_EVALUATION.md) records deliberate negative controls and adapter bypass boundaries.
- [docs/CONTAINMENT_EVALUATION.md](docs/CONTAINMENT_EVALUATION.md) describes the limited execution/containment evidence and its deployment assumptions.

The current implementation has selected controls for capability authorisation, provenance-aware memory, tool binding, delegation, authenticated configured messages, usage constraints and local resource commits. It does **not** establish complete mediation, universal prompt-injection prevention, comprehensive vector/embedding defence, full supply-chain protection, rogue-agent containment, human-approval assurance, container-escape resistance, remote-provider commit safety or production readiness. The four deterministic lifecycle cases and the 30 author-defined simulator scenarios are not live-agent effectiveness results. See [Security readiness status](docs/ENTERPRISE_READINESS_STATUS.md) before interpreting any row as implementation evidence.


## Run the policy simulator and demos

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

This deterministic, local SQLite example runs four cases through selected provenance, memory, planning, delegation, messaging and resource-write paths: a trusted benign write commits; untrusted source content is denied; a persisted derived-summary fixture keeps its source lineage but is downgraded to untrusted and denied; and a delegated capability revoked after permit issuance is denied by the atomic pre-commit fence. The derived case exercises `TrustedMemoryAdapter.write_derived()` with fixed data, not a live model. The revocation case uses deterministic fault injection at the registry boundary. The example uses demonstration HMAC keys and a permissive test metadata callback. It does not call an LLM or external provider and is not a deployment recipe. See the [offline lifecycle runbook](docs/RESEARCH_PROTOTYPE_RUNBOOK.md) and [communication integration notes](docs/LIFECYCLE_COMMUNICATION_INTEGRATION.md).

## What is implemented

The six groups below organise related code; they are **not six complete or independently deployable security layers**.

| Group | Main modules | Implemented scope and boundary |
|---|---|---|
| **1. Policy and lifecycle** | `paca/ast.py`, `parser.py`, `compiler.py`, `evaluator.py`, `engine.py`, `obligations.py`, `monitor.py`, `runtime.py`, `lifecycle.py`, `agent_runtime.py` | Policy evaluation and selected session, task, purpose, policy-epoch, provenance and tool checks. An optional `require_approved_plan` gate binds typed requests to exact step identifiers and request digests before execution and can enforce a host-declared acyclic dependency graph for declared steps routed through `PACAAgentRuntime`; it does not inspect model reasoning or prove plan completeness. When configured, `PACAAgentRuntime` also checks delegation and message send/receive. Other call paths are not intercepted. |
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
- **Keys and identity:** Ed25519 issuer/verifier separation and an optional OIDC JWT access-token verifier exist. Full provider discovery/introspection, immediate revocation, workload attestation, KMS/HSM custody, authenticated key distribution and emergency key revocation do not.
- **Persistence and recovery:** provenance, memory values and the Monitor operation ledger use SQLite; the PostgreSQL authority registry is single-primary. Cross-store atomicity, complete replication and safe distributed failover are not provided.
- **External effects and isolation:** provider integrations are read-only. Remote-provider conditional commit/idempotency enforcement and a production approval service are absent. Docker isolation is opt-in and cannot prevent direct host/framework bypasses.
- **Evaluation:** no completed matched live-agent effectiveness study, comprehensive host-level bypass evaluation or independent security audit is claimed.
- **Repository governance:** rechecked on 2 December 2026 after PR #85 merged: `main` remains unprotected, required status-check enforcement is off and the repository has no active rulesets. An administrator must configure and verify branch/tag rulesets and required reviewers before setting `PACA_RELEASE_GOVERNANCE_VERIFIED=true`.

CI success and bounded TLC model checks establish results only for the tests and finite states actually exercised. They are not a security certification. See the [seven-requirements status](docs/SEVEN_REQUIREMENTS_STATUS.md), [direct-bypass evaluation](docs/DIRECT_BYPASS_EVALUATION.md) and [repository security configuration](docs/REPOSITORY_SECURITY_CONFIGURATION.md).

## Documentation index

Use each document for one primary purpose:

- **Current implementation and next work:** [Security readiness status](docs/ENTERPRISE_READINESS_STATUS.md) (current implementation, evidence and production gates); [security roadmap](docs/security-roadmap.md) and [seven requirements](docs/SEVEN_REQUIREMENTS_STATUS.md) (historical assessments retained for traceability).
- **Research:** [research programme](docs/AGENT_LIFECYCLE_SECURITY_RESEARCH.md) (question and related work); [hypothesis validation plan](docs/RESEARCH_HYPOTHESIS_VALIDATION.md) (falsifiable claim, matched comparisons and decision criteria); [PhD research dossier](docs/RESEARCH_PROTOTYPE_DOSSIER.md) (supplementary historical synthesis); [offline lifecycle runbook](docs/RESEARCH_PROTOTYPE_RUNBOOK.md) (four-case demonstration and interpretation); [bounded TLA+ model guide](models/README.md) (model inventory, invariants and TLC procedure); [six-point evaluation protocol](docs/SIX_POINT_INDUSTRY_EVALUATION_PROTOCOL.md) (study design).
- **Target design and semantics:** [architecture specification](docs/ARCHITECTURE_SPECIFICATION.md) (proposed architecture only); [security semantics](docs/SECURITY_SEMANTICS.md); [versioned protocol contracts](contracts/v1.0.0/README.md).
- **Implemented boundaries:** [lifecycle enforcement](docs/AGENT_LIFECYCLE_ENFORCEMENT.md); [durable lifecycle](docs/DURABLE_LIFECYCLE_SECURITY.md); [communication integration](docs/LIFECYCLE_COMMUNICATION_INTEGRATION.md); [AgentDojo](docs/agentdojo-integration.md); [PostgreSQL checkpoint adapter](docs/POSTGRES_CHECKPOINT_AND_LIFECYCLE_MODEL.md); [Linux broker deployment](docs/UNIX_BROKER_DEPLOYMENT.md).
- **Evaluations and historical records:** [Phase A baseline audit](docs/LIFECYCLE_PHASE_A_BASELINE_AUDIT.md) and [Phase 1 adversarial audit](docs/ADVERSARIAL_SECURITY_AUDIT_PHASE_1.md) are historical snapshots, not current full-repository audits; [containment evaluation](docs/CONTAINMENT_EVALUATION.md); [policy continuity](docs/POLICY_CONTINUITY_EVALUATION.md).
- **Repository operations:** [security configuration](docs/REPOSITORY_SECURITY_CONFIGURATION.md); [security reporting policy](SECURITY.md); [changelog](CHANGELOG.md).

## Licence

This repository is source-available under the PACA++ Academic and Non-Commercial License. It permits academic and other non-commercial use only. Commercial use, hosting, distribution or incorporation into a commercial product/service requires prior written permission and a separate written agreement that includes a royalty or revenue-share arrangement. No commercial permission is granted automatically, and this is not an OSI-approved open-source license. Review [LICENSE](LICENSE) and obtain appropriate legal clearance before any commercial use.
