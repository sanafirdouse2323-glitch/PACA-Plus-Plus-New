# PACA++ New — Prototype implementation status

**Assessment date:** 2 December 2026  
**Repository:** `sanafirdouse2323-glitch/PACA-Plus-Plus-New`  
**Latest executable demonstrator update:** PR #77, branch `research/connected-derived-memory-case-20261201`, squash-merged on 1 December 2026 as `33fdc4d0dbf669ba8bb302b8a1a24144df2ff2b1`. It extends the offline example to four cases, including persisted derived memory whose source-parent lineage is retained while model-output integrity is downgraded to untrusted. The summary is fixed test data; no LLM is invoked.  
**Status:** A functional Python prototype includes selected lifecycle security mechanisms, integration adapters, regression tests and a deterministic four-case local demonstration. The demonstration does not invoke a live LLM; the configured adapters do not mediate every possible host or provider path.

**Audit-consistency update:** PR #76 was squash-merged on 1 December 2026 as `c2e871fd9fe6d19136927255f01c89aa4397ce71`. It adds a regression test for the documented at-most-once message-receive behavior and reconciles the Phase 1 audit's A-04 and A-07 descriptions. It does not change runtime enforcement code.  
**Validation:** PR #77 exact-head CI `46617763322` and release validation `46617763333` passed on `ffffe09cdd9d3ceecd99b3b0783ee09325efc3cb`. Post-merge `main` CI `46618258423` and release validation `46618258420` passed on `33fdc4d0dbf669ba8bb302b8a1a24144df2ff2b1`. The real-model AgentDojo benchmark was skipped; these runs do not constitute live-agent evaluation.  

**Supplemental comparator reproduction:** The independent Ratchet core artefact (`ratchet-authz-core==0.1.0`, pinned commit `813afc2b97eadf44e8962f69acf4b027be052e11`) passed its 45-test core suite and its repository-owned synthetic paper-number script in GitHub Actions run [46619290678](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus-New/actions/runs/46619290678). This is recorded separately as `R` in `docs/industry_comparator_matrix.json`. Ratchet's README says it is independent and unaffiliated with the Delegation Without Trust paper authors; the paper's own reference implementation was not publicly released. The paper comparator therefore remains `D`/`not_run`. This is not a live LLM or end-to-end framework experiment.  

**Framework crosswalk update:** PR #74 added the OWASP 2026, MITRE ATLAS and NIST research-only crosswalk to `README.md` (merge commit `5c5b39871f5518b3af63d694bddb2ec91e9f2ea0`). PR #75 added the machine-readable mapping and registry-validation tests and was squash-merged on 1 December 2026 as `69e6b9007a107d8320d37dd87f43110c4488b38d`. Both are documentation/consistency changes only: they do not add runtime enforcement or live-agent evaluation evidence. The crosswalk is a project-authored research association, not an official mapping, mitigation result or compliance claim. The JSON source snapshot remains dated 30 November 2026.

**Evaluation-programme update:** PR #78 was squash-merged on 1 December 2026 as `399d3167a69c023f32ddd740b7ffa89b5130ad5d`. It adds scenario-level simulator evidence and denominator checks, a separately pinned Ratchet artefact record, a five-model TLA+ guide, and a falsifiable hypothesis-validation plan linked from the research programme. It does not change PACA runtime enforcement. The central research hypothesis remains **unvalidated**; see [research hypothesis validation](RESEARCH_HYPOTHESIS_VALIDATION.md).

**Post-PR #79 repository baseline — 2 December 2026:** PR #79 was merged into `main`; the latest verified main commit is `7d82ebe15ef917e4f826aff066930c1ce4c89fff`. PR #79 is documentation/research-plan alignment only and changes no PACA runtime enforcement. Its exact-head PACA CI run `46625471382` and Ratchet reproduction run `46625471301` passed; the live-model AgentDojo job was skipped. The PR did not trigger release validation because its changes were documentation-only. The previously recorded main CI `46623750630` and release validation `46623750585` passed on the preceding `399d3167a69c023f32ddd740b7ffa89b5130ad5d`, not on the current `7d82ebe` main commit. Post-merge main CI and release validation for `7d82ebe` have not yet been independently verified. PR #79 does not validate H1.

## 1. Prototype objective and enforcement contract

The prototype objective is to connect provenance-conditioned authorisation and usage control across selected agent operations: input/retrieval, memory, planning, tool use, communication/delegation and consequential effects. The implementation is deliberately bounded to configured PACA adapters; it does not claim to mediate every agent transition.

The unit of enforcement is a concrete, typed operation at a configured PACA boundary. A policy decision alone is insufficient: the request, authority, provenance and current usage state must still match at the point where the protected operation is authorised or committed.

## 2. Lifecycle coverage and evidence

| Lifecycle stage | Current implementation | Evidence available | Limitation / next gate |
|---|---|---|---|
| Input and retrieval | Trusted connector adapters can attach source identity, labels and lineage. Lifecycle events can record selected ingress and retrieval observations. | Connector, provenance and lifecycle tests; deterministic demo path. | `observe()` is audit-only. Source identity and labels depend on trusted host adapters; arbitrary model-context dependencies are not automatically captured. |
| Memory and context | Provenance-aware memory adapters and separate value/provenance stores; selected LangGraph store and PostgreSQL checkpoint adapters. | Memory, lineage, semantic-transformation, checkpoint and provider-adapter tests; four-case local demo now persists and reloads a derived summary through `write_derived()`, checks its source-parent lineage and verifies model-output trust downgrade. | The derived summary is deterministic test data, not live model output. Raw store/database/checkpointer paths can bypass wrappers. Values, provenance and monitor-ledger state are not one cross-store atomic transaction. |
| Planning | Optional `require_approved_plan` policy. `approve_plan()` validates typed candidate requests against session, policy allowlists, authority lineage, tool implementation digest, lineage completeness, integrity and tenant constraints. It binds each step to the exact `Request.digest`. | New unit tests cover no-plan denial, exact-argument binding, unplanned steps, untrusted candidates, duplicate steps and one-plan-per-session. The offline demo enables the gate. | It validates host-adapted executable proposals, not model reasoning or every planner transition. It binds a set of step identifiers to request digests; it does not enforce dispatch order or plan dependencies. The host must enforce ordering and must not omit candidate effects when building typed requests. It does not prove that a model saw the correct policy. Live model-to-plan adaptation is not evaluated. |
| Tool use | `PACAAgentRuntime` verifies signed authority, request snapshots, provenance references, tool manifests and selected policy controls before configured executor dispatch. | Runtime, tool-binding, lifecycle, monitor, resource and framework-adapter tests. | Direct Python calls, raw framework clients, alternative executors, subprocesses and provider SDK calls can bypass configured adapters. Optional middleware is not universal mediation. |
| Communication and delegation | Configured runtime paths check parent/recipient authority and lifecycle session context; the message codec authenticates and binds the configured message envelope. | Communication, delegation, replay, lineage, revocation and lifecycle-session tests; demo handoff between parent and delegated worker. | Other transports, direct codec/issuer use and independent services can bypass this local path. The example uses local demonstration keys. |
| Action execution | Selected local logical-resource and filesystem commit adapters validate bound permits, current authority and local resource state. | Resource-commit tests, including permit tampering/replay, quota and revocation ordering; demo pre-commit revocation case. | The runnable demo uses a local SQLite logical sink. There is no general remote SaaS/provider commit protocol, distributed transaction or universal host-level enforcement. |
| Usage control and revocation | Authority registry and runtime enforce selected grant constraints, budgets, one-use checks and local revocation conditions. | Authority, PostgreSQL shared-primary, broker, concurrent commit/revocation and revocation-closure tests; five bounded TLA+ models are present. | PostgreSQL is shared-primary, not consensus. Local atomicity and finite models do not prove distributed revocation, real-clock correctness or Python-to-model refinement. |
| Evaluation and assurance | Deterministic simulator, four-case lifecycle demo, AgentDojo adapter, comparator evidence register, Ratchet artefact reproduction, paired-template statistics helper and five bounded TLA+ models. | S evidence: 30 authored attack fixtures and 11 benign workflows; PACA has 3/30 harmful scenarios (10.0%), 1/28 in-scope (3.6%), and 11/11 benign completion in the project-owned simulator. R evidence: pinned independent Ratchet artefact run. F evidence: all five configured TLC models passed on the PR #78 head. Post-merge main CI `46623750630` and release validation `46623750585` passed on `399d3167a69c023f32ddd740b7ffa89b5130ad5d`. | Simulator baselines are hand-authored toy models, not products; R is not the Delegation Without Trust paper authors' original implementation; F is bounded and does not prove Python refinement. Live AgentDojo was skipped. No matched live-LLM study, independent-template confirmatory result, superiority claim or independent security audit is established. |

## 3. Planning gate semantics

The optional plan gate is deliberately narrow:

1. The host creates a lifecycle session from its trusted identity and task context.
2. A model or planner may propose work, but a trusted adapter must translate every intended effect into a typed PACA `Request`, supplying source labels, lineage, authority and a pinned tool manifest.
3. `approve_plan(plan_id, requests)` validates each candidate and stores metadata only: plan/session identifiers, a plan digest and per-step request digests.
4. Before execution, `authorize_request()` checks the active plan and exact step digest. `commit_authorization()` repeats the binding check before the configured executor.
5. Changing the action, arguments, labels, lineage, authority snapshot, tool manifest or step number changes the request digest and is rejected.

The feature is opt-in for compatibility. An experiment must explicitly set `require_approved_plan=True`. The controller stores the approved step/digest pairs and checks each dispatched request against them; it does not enforce sequential execution or dependencies between steps. The host orchestrator must enforce order. The controller accepts one approved plan per active session; replanning is not implemented in this gate.

This does not guarantee that the host represented every candidate effect. It does not inspect hidden reasoning, enforce what the model may think, authenticate the host, prevent direct calls outside PACA or make the plan approval itself a resource commit permit.

## 4. Reproduce the current demonstrator

From the repository root:

```bash
python -m pip install -e ".[dev]"
python examples/lifecycle_security_demo.py --output /tmp/paca-lifecycle-demo.json
python -m pytest tests/test_lifecycle_demo_cli.py tests/test_lifecycle_security.py tests/test_resource_commit.py -q
```

The four cases are:

- **Benign:** a trusted fixture traverses typed-plan approval, delegation, authenticated messaging and the local resource fence; one logical resource row is committed.
- **Poisoned:** an untrusted retrieved source is rejected while its typed request is being approved; no resource row is committed.
- **Derived memory:** a trusted source is read, a deterministic summary fixture is persisted through `TrustedMemoryAdapter.write_derived()`, and the derived version is read back. Its source-parent lineage remains attached while model-output integrity is downgraded to untrusted. The derived value is passed through the delegated message path and rejected by plan approval before a resource row is committed. This is a fixed summary fixture, not live LLM summarisation.
- **Revoked:** a valid plan is approved and a commit permit is issued; the delegated child authority is revoked immediately before the original local atomic resource transaction, which rejects the stale permit; no row is committed.

The derived-memory case tests the existing persistence/provenance path; it does not establish semantic correctness of an actual model-generated summary. The revocation case is deterministic fault injection at one local registry boundary. It is not a distributed race or remote-provider test.

## 5. Validation status

**Current main:** `7d82ebe15ef917e4f826aff066930c1ce4c89fff` (PR #79 merged 2 December 2026; documentation/research-plan changes only). The latest executable runtime/demo baseline remains the earlier implementation commit `33fdc4d0dbf669ba8bb302b8a1a24144df2ff2b1` unless subsequent runtime changes are separately verified.

- **Last verified main CI before PR #79, run #46623750630** ([run](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus-New/actions/runs/46623750630)), passed on `399d3167a69c023f32ddd740b7ffa89b5130ad5d`: Python 3.10–3.13 matrix, Ruff lint/format, all three security-contract profiles, broker UID isolation, LangGraph integration, PostgreSQL checkpoint integration, AgentDojo adapter tests, wheel smoke test and Docker build. The real-model AgentDojo job was skipped. This is not a check on the later `7d82ebe` main commit.
- **Last verified release validation before PR #79, run #46623750585** ([run](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus-New/actions/runs/46623750585)), passed on `399d3167a69c023f32ddd740b7ffa89b5130ad5d`: Python distribution validation passed. GitHub Release publication, tag verification and version-specific container publication were skipped because this was not a release-tag event. Post-merge release validation for `7d82ebe` remains to be checked.
- **Formal model run #46623346523** ([run](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus-New/actions/runs/46623346523)): all five configured TLA+ model/configuration pairs completed with no invariant violation on the PR #78 head. This is bounded model evidence, not a proof that Python refines the models.
- **Ratchet reproduction run #46623346817** ([run](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus-New/actions/runs/46623346817)): the pinned independent Ratchet artefact's deterministic correctness/security tests and its non-thresholded reproduction script passed. The timing-only upstream test file is excluded from the gating suite because its strict microsecond threshold varied across hosted runners; no security assertion was removed. The separate initial full 45-test run remains recorded in the comparator matrix.
- **Deterministic simulator run #46618258423** ([run](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus-New/actions/runs/46618258423)): raw artifact is recorded in the machine-readable matrix. Its 30 authored attack fixtures and 11 benign workflows are S evidence only, not independent or live-agent evaluation.
- The live AgentDojo real-model benchmark was **skipped** because protected model credentials were unavailable. No live-model result is claimed.

These validations cover the exact CI jobs, release validation, finite TLA+ models and pinned third-party artefact identified above. They do not establish complete lifecycle mediation, production readiness, distributed revocation, remote-provider commit safety, a matched live-LLM comparison, comparative superiority or independent security assurance.

**Historical validation:** PR #72's 30 November code-bearing and post-merge results are retained in the dossier and workflow history; they are not the current main-branch validation baseline.

## 6. Remaining prototype work

The next engineering improvements should increase end-to-end usability and strengthen the supported paths without turning the project into an enterprise platform:

1. **Agent-to-request integration:** connect one clearly documented agent workflow to the typed PACA request and approved-plan path. Keep the deterministic offline demonstration available so the core security behaviour remains reproducible without API credentials.
2. **Session and delegation integration:** demonstrate separate authenticated host sessions for parent and worker agents, and test isolation when multiple agent sessions are active.
3. **Persistence and recovery:** add focused restart, interrupted-write and reconciliation tests for the separate provenance, memory-value and authority stores. Preserve fail-closed behaviour when evidence is incomplete or inconsistent.
4. **Resource demonstrations:** exercise the existing local filesystem and broker commit adapters through a single documented workflow, and assert the actual sink result rather than relying only on policy decisions.
5. **Usability and packaging:** keep installation, one-command demonstration, test execution and expected output clear on a clean environment. Ensure any new modules and example assets are included in the distributable package where required.
6. **Adversarial regression coverage:** continue testing direct-bypass boundaries, replay, tampering, tenant separation, revocation ordering, concurrency and failure recovery. Do not weaken a security check merely to make a demonstration pass.

Remote-provider mutation, universal host mediation, distributed production guarantees and enterprise deployment are outside the current prototype target.

## 7. Claim discipline

The current branch supports the claim that the prototype contains an optional exact-request plan-binding mechanism and a deterministic local demonstration of selected memory, delegation, messaging and pre-commit revocation controls. It does not support claims of complete LLM-agent lifecycle mediation, model-reasoning control, universal prompt-injection prevention, production readiness, distributed revocation, remote-provider commit safety, comparative superiority or independent certification.

The research title is broader than the current demonstrator by design. The PhD contribution must be established by controlled experiments, not asserted from architecture diagrams or passing unit tests.

## 8. Related prototype documentation

- [Prototype runbook](RESEARCH_PROTOTYPE_RUNBOOK.md)
- [Lifecycle enforcement boundaries](AGENT_LIFECYCLE_ENFORCEMENT.md)
- [Direct-bypass evaluation](DIRECT_BYPASS_EVALUATION.md)
- [Durable lifecycle controls](DURABLE_LIFECYCLE_SECURITY.md)
- [Security semantics](SECURITY_SEMANTICS.md)
- [Installation profiles](INSTALLATION_PROFILES.md)

The repository also retains supplementary research and evaluation records for traceability. They are not required to install or run the prototype.

- [Research hypothesis validation plan](RESEARCH_HYPOTHESIS_VALIDATION.md)
- [Research programme](AGENT_LIFECYCLE_SECURITY_RESEARCH.md)
- [Prototype dossier](RESEARCH_PROTOTYPE_DOSSIER.md)
- [Prototype runbook](RESEARCH_PROTOTYPE_RUNBOOK.md)
- [Lifecycle enforcement boundaries](AGENT_LIFECYCLE_ENFORCEMENT.md)
- [Security semantics](SECURITY_SEMANTICS.md)
- [Six-point comparative evaluation protocol](SIX_POINT_INDUSTRY_EVALUATION_PROTOCOL.md)
- [Seven-requirements status](SEVEN_REQUIREMENTS_STATUS.md)
