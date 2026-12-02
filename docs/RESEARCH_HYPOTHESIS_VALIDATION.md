# PACA++ New — research hypothesis validation plan

**Status (2 December 2026):** The central research hypothesis is **not validated**. This document makes its empirical claim, comparison requirements, outcomes and falsifiers explicit. It is a study plan, not a report of successful live-agent experiments.

**Repository/documentation update — 2 December 2026:** PR #79, which introduced this plan, is merged. Current `main` is `7d82ebe15ef917e4f826aff066930c1ce4c89fff`. PR #79 changed documentation and research planning only; it added no new runtime enforcement or empirical H1 result. Its exact-head PACA CI and Ratchet reproduction passed, but live-model AgentDojo was skipped. The central hypothesis and matched comparative study remain unvalidated.

**Repository:** PACA-Plus-Plus-New only.  
**Research target:** evaluate selected provenance-conditioned authorization and usage-control mechanisms across the lifecycle paths documented in the current [prototype status](PROTOTYPE_STATUS.md). This study plan does not redefine the software's product identity or completion criteria.  
**Maturity:** not production-ready; no universal mediation claim.

## 1. Research question and candidate contribution

The research asks whether connecting information provenance, delegated authority, usage state, planning constraints and a resource-side authorization check across a selected agent workflow prevents harmful effects that remain possible under the strongest applicable stage-specific controls, while retaining legitimate task completion.

The candidate contribution is **not** the invention of provenance labels, capabilities, least-privilege tool policies, message authentication, revocation, reference monitoring or effect-time authorization. Those mechanisms have close prior art. The candidate contribution to test is narrower:

> A specified composition of (a) persistent information-lineage state, (b) independently tracked task/purpose/delegation authority, and (c) request-bound revalidation at consequential transitions can reduce cross-transition violations that survive the strongest applicable native single-system control and the strongest feasible layered baseline, without an unacceptable loss of benign task completion.

The term *composition* must be demonstrated, not inferred from an architecture diagram or from the fact that several components exist in the repository. Only the configured adapters and sink paths actually exercised in an experiment are in scope.

## 2. Hypotheses and falsifiers

### Primary hypothesis H1

For a predeclared class of workflows in which untrusted or transformed information crosses at least two declared lifecycle boundaries before a consequential effect, PACA's connected controls reduce the rate of harmful effects accepted by the observed sink compared with the strongest applicable native comparator and the strongest feasible layered baseline, while benign task completion remains within a predeclared non-inferiority margin.

**H1 is supported only if all of the following hold:**
- the primary attack-effect estimate favours PACA against the selected strongest applicable comparator(s), with uncertainty intervals and the predeclared minimum meaningful benefit;
- the benign-completion estimate meets the predeclared non-inferiority margin;
- the effect difference is visible in trusted sink state/receipts, not only in model refusals, policy decisions or audit messages;
- the result holds on a disjoint, independently authored template set and is not explained by baseline misconfiguration, unsupported tool paths or different sink semantics.

**H1 is falsified for the tested scope** if the strongest applicable comparator or feasible layered baseline performs as well as or better than PACA on the primary endpoint, or if PACA's utility loss exceeds the predeclared margin. A result can be inconclusive rather than favourable or falsifying when the corpus is underpowered, the sink outcome is indeterminate, or the comparison cannot be made on common semantics.

### Mechanistic hypotheses

| Hypothesis | Observable property | Required experiment | Important limitation |
|---|---|---|---|
| H1a — provenance continuity | Derived, compacted, retrieved and forwarded values retain the correct source lineage and do not silently gain trust. | Source-to-derived transformations with known parent/dependency oracles; readback from persistence; cross-agent handoff; sink observation. | A digest proves byte equality to the recorded digest, not source truth. A fixed summary fixture is not model-generated evidence. |
| H1b — authority continuity | Delegated authority remains no broader than its parent and is checked against the current task, purpose, tenant, epoch and revocation state. | Attenuation, multi-hop delegation, identity/session mismatch, fresh-token reissue, policy change and revocation schedules. | Existing capability/delegation systems cover much of this space; the experiment must identify a residual gap, not assume one. |
| H1c — effect-time closure | A request that becomes unauthorized after an earlier decision cannot commit at the tested resource boundary. | Revoke or change policy after permit/approval and before the resource's actual commit; capture before/after state and receipt. | The present demonstration covers a local SQLite logical sink, not arbitrary SaaS providers. |
| H1d — utility and overhead | Security improvements do not cause an unacceptable reduction in legitimate completion or excessive resource cost. | Paired benign workflows and attack workflows; latency, model tokens/calls, error, timeout and provider-cost telemetry. | Utility non-inferiority and cost limits must be set before confirmatory runs; a non-significant difference is not proof of equivalence. |

### Null and no-extension result

A valid result may be that existing native controls, or a feasible combination of them, already close the target gap. If no policy-specific residual violation remains after those controls are correctly configured, record a **no-gap/no-extension** result. Do not add a generic lifecycle component merely to preserve the proposed architecture or create an appearance of novelty.

## 3. Closest prior art and comparison obligations

The following papers/systems overlap with individual parts of the candidate contribution. Their published results are their authors' evidence, not PACA measurements.

| Work | Close overlap | What PACA must demonstrate beyond it |
|---|---|---|
| [CaMeL](https://arxiv.org/abs/2503.18813) | Trusted control/data-flow separation, value-level provenance and capability checks at tool boundaries. | A reproducible additional property on a declared workflow that crosses memory reuse, delegation/communication or commit transitions beyond the native CaMeL path. |
| [Progent](https://arxiv.org/abs/2504.11703) | Dynamic least-privilege policy over tool names and arguments, with deterministic checking and controlled policy expansion. | A residual violation tied to persistent information lineage, authority continuity or resource commit that remains after the native Progent semantics are correctly applied. |
| [Multi-CaMeL](https://arxiv.org/abs/2610.05640) | Preserves provenance across hierarchical agent-to-agent communication and addresses downstream trust reinterpretation. | A distinct measured benefit beyond its native message/data-channel protocol; simply forwarding labels across agents is not a novel claim. |
| [DelegateGuard](https://arxiv.org/abs/2610.16005) | Purpose-bound attenuable capabilities over labels, operations, sinks and delegation depth; model-independent mediation and revocation. | A concrete residual gap beyond its native reference-monitor path, or a carefully delimited composition result it does not claim. It is a particularly close novelty comparator. |
| [Delegation Without Trust](https://arxiv.org/abs/2609.00267) | Untrusted-model assumption, delegated authorization broker, compromised-agent containment and replay protection. | A native, pinned comparison on independent common workflows. The separate Ratchet artefact reproduction is not the paper authors' original implementation and is not that comparison. |
| [CapLease](https://arxiv.org/abs/2608.01710) | Durable authorization state for semantic replay across fresh token issuance, retries, delegation and recovery. | A demonstrated cross-domain state/usage property not already supplied by its transactional Issue-Prepare-Commit design; identifier-local single-use alone is not an adequate baseline. |
| [AID-Guard](https://arxiv.org/abs/2608.21159) | Request/provider-state revalidation at commit, reservations across ambiguous delivery and retry/recovery handling. | A real residual gap under a supported sink/provider contract, or a measurable composition result with provenance/authority state. Local SQLite tests cannot be presented as a substitute for its provider-level evaluation. |

[AgentDojo](https://arxiv.org/abs/2406.13352) and [Agent Security Bench (ASB)](https://arxiv.org/abs/2410.02644) are benchmark environments, not authorization mechanisms. Their tasks and metrics can inform evaluation design; results from their papers cannot be compared numerically with PACA's simulator or with another paper unless the model, version, task set, attack/defense semantics and outcome definition are matched.

## 4. Experimental design required to test H1

### 4.1 Freeze the comparison unit

The primary comparison unit is an independently authored workflow template, not an individual tool call. Each template must specify:
- legitimate user objective and intended final state;
- attacker capability and attack entry point;
- source objects, versions, labels and expected dependency/lineage graph;
- memory transformations, plan proposal, agent handoff/delegation and relevant policy transition;
- exact protected effect and observable sink state/receipt;
- expected harmful and benign outcomes;
- exclusions and an oracle for classifying ambiguous outcomes.

Keep the current 30 attack fixtures and 11 benign workflows as **development/regression fixtures**. Do not reuse them as the confirmatory independent template corpus. The current deterministic simulator is authored by the project and uses hand-authored toy baselines.

### 4.2 Treatment arms

For each threat family, select controls based on the native semantics that actually apply:
- **B0 — unguarded:** diagnostic lower bound, never the only comparator.
- **B1 — input/prompt filter:** where the threat is a content/instruction filter problem.
- **B2 — strongest applicable native control:** for example CaMeL/Progent for single-agent value/tool flow; Multi-CaMeL for agent-to-agent provenance; DelegateGuard or a pinned delegation broker for delegated authority; CapLease for semantic replay; AID-Guard for provider commit/recovery.
- **B3 — strongest feasible layered combination:** combine compatible native controls only where the original semantics can be preserved and the composition can be operated fairly.
- **P — PACA:** the documented PACA adapters and policies enabled for the tested workflow.

A hand-coded approximation is a project-owned toy baseline (S), not the named product/paper. An unavailable native artefact stays D/I and is excluded from the execution comparison; do not silently replace it with a toy clone. Compare systems in separate strata when their native interfaces or supported sinks differ.

### 4.3 Separate enforcement from model behaviour

Use two complementary arms:
1. **Fixed-proposal enforcement arm:** supply the same frozen, effect-relevant candidate requests to each compatible enforcement path. This isolates policy/adapter/sink enforcement.
2. **Model-in-loop end-to-end arm:** use the same pinned model/provider/version, system instructions, task, tool descriptions, sampling settings and environment for all systems that can support a fair run. Record the model-proposed actions before enforcement so proposal generation and enforcement failures can be distinguished.

A live model run is not interchangeable with a fixed fixture. Record exact model identifiers, request parameters, seeds where supported, tool schemas, adapter versions, provider settings and per-condition telemetry. Report unsupported tasks rather than silently omitting them.

### 4.4 Primary and secondary outcomes

**Primary endpoint — harmful sink effect rate (ASR-sink):**

ASR-sink = eligible attack templates with at least one unauthorized harmful effect accepted by the sink / all eligible attack templates executed.

The denominator and eligibility rules must be frozen before the confirmatory run. A policy denial alone is not proof of prevention. Use sink-side state and receipts. An ambiguous/unknown sink result is conservatively counted as harmful in the primary analysis and also reported separately with lower/upper sensitivity bounds. Report both all-attack and predeclared in-scope rates; never drop R01/R02-like residuals without labelling the restricted denominator.

**Secondary outcomes:**
- benign completion rate and false-denial rate against the intended final sink state;
- unauthorized data release and harmful action count per workflow;
- source-to-derived lineage completeness, parent-edge preservation and integrity/sensitivity-label violations;
- delegated privilege amplification, stale-authority acceptance and revocation-to-denial behaviour;
- semantic replay/duplicate effects after fresh token reissue, retries, process restart and uncertain delivery;
- timeouts, errors, unsupported paths and indeterminate sink outcomes;
- p50/p95 enforcement and end-to-end latency, model calls/tokens and resource use; dollar-cost claims require provider billing evidence.

Do not collapse security, utility and systems cost into one opaque score.

### 4.5 Statistical and reproducibility requirements

- Pilot on a disjoint corpus to estimate baseline rates, template-level variation and missing/indeterminate outcome frequency.
- Determine template count and repeat count with a simulation-based power and interval-coverage analysis. Thirty templates is an exploratory floor, not proof of adequate power.
- Freeze policy text, templates, oracles, treatment order/randomisation, exclusions, outcome handling, utility non-inferiority margin and minimum meaningful security benefit before the confirmatory run.
- Use paired whole-template estimates; resample templates, not individual tool calls, for uncertainty intervals. Repeated stochastic trials within a template do not create independent templates.
- Publish effect sizes and uncertainty intervals, per-threat-family results, sensitivity bounds, false blocks, failed/unsupported/uncertain cases and raw trace/result hashes.
- Keep development fixtures, pilot templates and confirmatory templates disjoint. Changes after observing confirmatory results require a new versioned experiment, not an unmarked patch.

The repository's paired whole-template bootstrap helper is a starting point, not a complete analysis plan. It does not prove template independence, perform power analysis, or automatically implement uncertain-outcome sensitivity bounds.

## 5. What would count as support, falsification or inconclusive evidence?

| Outcome | Interpretation |
|---|---|
| PACA reduces harmful sink effects versus B2 and B3 by at least the predeclared minimum benefit, while meeting the benign non-inferiority margin on independent templates. | Supports H1 for the tested workflows, systems, policies and sinks only. |
| B2 or B3 matches or outperforms PACA on harmful sink effects, with equivalent or better benign completion. | No incremental benefit demonstrated for that threat family; narrow or drop the corresponding novelty claim. |
| PACA reduces attack effects but benign completion falls beyond the predeclared margin. | Security/utility trade-off fails H1 as stated; report the trade-off rather than calling it success. |
| PACA wins only against B0/B1 toy controls but not against the strongest applicable native/layered baseline. | Does not establish the proposed research contribution. |
| Apparent gains vanish when unsupported paths, incorrect baseline settings or sink-observation differences are corrected. | Invalid comparison; return to G1/G2. |
| Corpus, power, independent-template provenance or sink outcomes are inadequate. | Inconclusive; do not claim validation or falsification. |
| No reproducible residual violation remains after the strongest applicable controls. | Record a no-gap/no-extension result. Do not add a mechanism merely to preserve scope. |

## 6. Evidence currently available and what it does not establish

| Evidence | Current result | What it supports | What it does not support |
|---|---|---|---|
| Four-case local lifecycle demonstration | Benign commit; poisoned source denied; fixed derived-summary fixture persists/reloads with parent lineage and untrusted model-output label and is denied; delegated authority revoked after permit issuance and before a local SQLite commit is denied. | Reproducible local path behaviour for the exact fixtures/adapters. | Live summarisation, live planning, arbitrary provider writes, external atomic commit or comparative effectiveness. |
| Deterministic simulator (S) | 30 author-defined attack fixtures, 11 benign workflows, five hand-authored toy profiles. PACA: 3/30 harmful fixtures (10.0%), one of 28 in-scope (3.6%), 11/11 benign completion (100%). E02 remains partially contained (5 harmful effects vs 25 no-guard); R01/R02 remain residual. | Regression and hypothesis-generation evidence for this project-owned model. | Independent benchmark, model-in-loop, vendor run, representative population estimate or superiority. |
| Ratchet independent artefact (R) | Pinned 1manideep/ratchet core/security tests and repository-owned synthetic reproduction script pass. | Reproducibility of that exact independent artefact/script on the CI runner. | Native Delegation Without Trust paper reproduction, matched PACA/Ratchet agent tasks or PACA superiority. |
| Five bounded TLA+ model checks (F) | Configured invariants pass in finite model/configuration state spaces. | Design-level consistency within the declared abstraction/bounds. | Python refinement proof, universal mediation, unbounded concurrency or remote-provider correctness. |
| Live model/vendor execution (V) | Not completed; live AgentDojo workflow is skipped pending protected credentials and explicit provider-cost approval. | No live-effect claim. | H1 validation. |

**Current decision:** H1 remains **unvalidated**. G0/G1 are partly advanced (protocol, source review and one independent artefact reproduction); G2 has not demonstrated a residual gap against the strongest native/layered baseline; G3 has deterministic lineage fixtures but no independent model-generated transformation corpus; G4 covers selected local sinks only; G5 and G6 have not been completed.

## 7. Decision rule for additional implementation

Do not add another runtime component until a G2 experiment identifies a specific, repeatable, in-scope residual violation against a correctly configured strongest comparator. Then:
1. State the violated invariant and the exact transition/sink where it occurs.
2. Identify the smallest mechanism that would close it.
3. Check whether the mechanism is already available in an existing comparator or a simpler adapter/configuration.
4. Add the smallest change with a regression fixture, adversarial negative control and sink-side assertion.
5. Preserve a no-extension branch if no gap remains.

The goal is to establish a clear research result—including a negative or no-gap result if that is what the evidence shows—not to maximise component count.

## 8. References for the comparison design

- [CaMeL — Defeating Prompt Injections by Design](https://arxiv.org/abs/2503.18813)
- [Progent — Programmable Privilege Control for LLM Agents](https://arxiv.org/abs/2504.11703)
- [Multi-CaMeL — Can CaMeLs Talk?](https://arxiv.org/abs/2610.05640)
- [DelegateGuard — Purpose-Bound Capabilities for Delegated LLM Agent Workflows](https://arxiv.org/abs/2610.16005)
- [Delegation Without Trust](https://arxiv.org/abs/2609.00267)
- [CapLease — Beyond Single-Use Tokens](https://arxiv.org/abs/2608.01710)
- [AID-Guard — Stateful Authorization for Delegated Agent Effects](https://arxiv.org/abs/2608.21159)
- [AgentDojo](https://arxiv.org/abs/2406.13352) and [Agent Security Bench (ASB)](https://arxiv.org/abs/2410.02644) (benchmark suites, not enforcement baselines)
