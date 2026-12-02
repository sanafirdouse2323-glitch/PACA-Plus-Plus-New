# PACA++ New: research prototype runbook

**Project:** `PACA-Plus-Plus-New`  
**Purpose:** Reproducible PhD-application demonstrator for selected lifecycle authorisation properties  
**Status:** Deterministic local research prototype; not production software  
**Repository baseline — 2 December 2026:** `main` is at `7d82ebe15ef917e4f826aff066930c1ce4c89fff`; PR #79 is merged and changes research documentation only. Its exact-head PACA CI `46625471382` and Ratchet reproduction `46625471301` passed; live-model AgentDojo was skipped. Post-merge main CI/release validation for this commit has not yet been independently confirmed. The four-case runbook and runtime behaviour remain those documented by the PR #77 implementation baseline.

**Definitive PhD research title:** *Continuous Authorisation and Usage Control Across LLM-Agent Lifecycles: Mechanisms for Memory, Planning, Tool Use, Communication, and Action Execution.*

This runbook supplements the dated [research prototype dossier](RESEARCH_PROTOTYPE_DOSSIER.md). It describes the current four-case offline example. It must not be read as evidence of live-LLM effectiveness, universal lifecycle mediation or production readiness.

## 1. Research question demonstrated

Can provenance-aware memory, attenuated delegation, lifecycle-session checks and a resource-side authorisation fence preserve restrictions through a selected agent workflow, including when delegated authority is revoked after an effect permit is issued but before the local resource commit?

The demonstrator exercises one bounded route:

`trusted connector ingress -> memory retrieval -> optional persisted derived-memory transformation -> fixed plan proposal -> attenuated delegation -> authenticated agent message -> recipient session -> protected write -> local resource commit`

The source contents and plan candidate are deterministic fixtures. The worker now configures `LifecycleSecurityPolicy(require_approved_plan=True)`: `approve_plan()` validates each typed `Request`, checks the active session, action/tool allowlists, immutable authority lineage, tool implementation digest, provenance completeness, integrity and tenant labels, then binds each step identifier to the exact `Request.digest`. The runtime repeats that binding check before policy evaluation and final effect authorisation. This is a membership/digest gate, not an execution-order or dependency scheduler; the host orchestrator remains responsible for ordering. No LLM, external provider, model-generated plan or hidden model reasoning is involved.

## 2. Run it

From the repository root:

```bash
python -m pip install -e ".[dev]"
python examples/lifecycle_security_demo.py --output /tmp/paca-lifecycle-demo.json
python -m pytest tests/test_lifecycle_demo_cli.py tests/test_lifecycle_security.py tests/test_resource_commit.py -q
```

The JSON report is written to the requested path. The output contains metadata and resource receipts, not capability tokens or raw secret material.

## 3. Four controlled cases

| Case | Input and authority | Injection point | Required sink outcome |
|---|---|---|---|
| `benign` | Trusted fixture; delegated recipient remains active | None | One authorised local resource row is committed |
| `poisoned` | Untrusted fixture; delegated recipient remains active | Integrity label on retrieved source; plan approval attempts to bind the untrusted request | Denied at plan approval; no resource row |
| `derived` | Trusted source followed by a deterministic summary fixture | Persist the summary through `TrustedMemoryAdapter.write_derived()`, read it back, and pass it through the delegated message path | Source-parent lineage remains attached, model-output integrity is downgraded to untrusted, and plan approval denies the write |
| `revoked` | Trusted fixture; delegated recipient is initially active | Revoke the child authority after the short-lived resource permit is issued and immediately before the registry commit transaction | Denied by the atomic authority fence; no resource row |

The revocation case wraps the registry commit method with a deterministic test hook. The hook revokes the delegated authority, then invokes the original commit method. The original resource-commit transaction performs the actual active-authority check. The hook does not manufacture a denial result or bypass the commit implementation.

## 4. What the results support

A successful run supports only these bounded observations:

- The trusted fixture can traverse the configured local memory, delegation, message, typed-plan approval and fenced-write route.
- The untrusted-source fixture is rejected when its typed request is submitted for plan approval, before a protected resource row is created.
- The derived-memory fixture retains its persisted source-parent edge, is labelled untrusted as model output, and is rejected by plan approval before a protected resource row is created.
- A previously issued, short-lived permit does not allow the selected local sink write after the delegated authority has been revoked before the atomic commit transaction.
- The local sink records the successful commit receipt and remains empty for the three denied cases.

The revocation case is especially useful for PhD discussion because it distinguishes authorisation at an earlier decision point from authorisation at the resource commit boundary. The repository also contains focused tests for revocation between runtime authorisation and resource commit, plus a concurrency test that exercises the serial ordering between an in-flight local commit and revocation. The runbook command runs those tests directly.

## 5. Important limitations

- This is not a live LLM evaluation. The plan candidate, source records, derived-summary fixture and message contents are fixed test data. The derived case exercises the existing model-output persistence API; it does not invoke a model. The plan gate validates concrete effect requests produced by the trusted host-side adapter; it does not inspect private reasoning or prove that the model was given complete policy context.
- The connector identity and integrity labels are supplied by trusted host configuration. The example does not establish that a real connector can always classify hostile content correctly.
- The example uses demonstration HMAC keys and a permissive memory metadata callback. Neither is a production identity or policy configuration.
- The sink is a local SQLite logical resource. This experiment does not prove safe writes to a real filesystem, SaaS API or remote provider.
- The revocation hook creates a deterministic ordering at one local registry boundary. It does not test distributed propagation, network partitions, cross-store transactions, crash recovery or revocation races across independent services.
- The optional plan gate must be enabled by the host's lifecycle policy. It binds the approved request set but does not enforce step ordering or dependencies. It protects only typed requests passed to `approve_plan()` and later routed through `PACAAgentRuntime`; it cannot stop a host from calling tools directly or approving an incomplete model proposal. The path is protected only when operations go through configured PACA adapters. Direct host, framework, database, subprocess, network and provider calls are not universally intercepted.
- Passing tests are evidence for the exercised fixtures and code paths, not a general security guarantee or an independent audit.

## 6. How to present this in a PhD application

Describe this as an **implemented research prototype and reproducible local experiment**, not as a solved security framework. A defensible summary is:

> I developed a deterministic prototype that connects provenance-aware memory, capability attenuation, inter-agent messaging, lifecycle-session checks and a local resource-side commit fence. Its evaluation includes trusted and untrusted input controls and a controlled pre-commit revocation case. The latter tests whether a stale, previously issued permit can still cause a protected local effect after the delegated authority is revoked. The prototype currently establishes this property only for the selected local SQLite path; live-agent behaviour, distributed revocation, remote-provider commits and complete lifecycle mediation remain open evaluation questions.

Do not report attack-success rates, latency improvements or comparative superiority from this four-case demonstrator. Those require a separately designed experiment with pinned baselines, independent scenario templates, repeated trials and predeclared metrics. The [research programme](AGENT_LIFECYCLE_SECURITY_RESEARCH.md) and [six-point evaluation protocol](SIX_POINT_INDUSTRY_EVALUATION_PROTOCOL.md) describe the broader study.

## 7. Bounded TLA+ model checks

The repository contains five finite TLA+ model/configuration pairs under `models/`. They cover capability/token lifecycle, broker request and commit binding, grant attenuation/revocation, provenance integrity/sensitivity propagation, and selected connected-lifecycle state. The model inventory and the invariants configured for each pair are documented in [models/README.md](../models/README.md).

From the repository root, run:

```bash
bash ./scripts/run_tlc.sh
```

The script requires Java 17, `curl` and `sha256sum`. It downloads TLA+ Tools 1.7.4 if needed, verifies the JAR against the pinned SHA-256 checksum, and runs all five configurations. Set `TLA2TOOLS_JAR` to use a local JAR with the same pinned checksum.

The formal GitHub Actions workflow runs on pull requests that change `models/**`, `scripts/run_tlc.sh` or `.github/workflows/formal.yml`; it also declares a manual `workflow_dispatch` trigger. Record the exact commit, workflow run, model/configuration and TLC result for every claim. A successful run verifies the configured invariants only over the finite domains and transitions in that model/configuration.

**Evidence boundary:** TLC success is not a proof that the Python code refines the model. The models do not establish universal host mediation, arbitrary unbounded concurrency, distributed multi-primary correctness, general crash/network-partition recovery, or real remote-provider commit atomicity. An abstract model transition named as an effect or commit is not a real provider protocol. Formal results complement runtime tests and sink-side experiment evidence; they do not replace them.

Do not weaken invariants or shrink state bounds simply to obtain a passing model check. Any deliberate change to state domains, assumptions, actions, invariants or bounds must be reviewed and documented with the narrower property that remains checked.

## 8. Next research milestone

The [research hypothesis validation plan](RESEARCH_HYPOTHESIS_VALIDATION.md) is the controlling document for the primary H1, the closest prior-art comparisons, falsifiers and evidence thresholds. The next milestone is **not to add another runtime component**. First execute the decision gates in the [six-point comparative evaluation protocol](SIX_POINT_INDUSTRY_EVALUATION_PROTOCOL.md) and the falsifiable [research hypothesis validation plan](RESEARCH_HYPOTHESIS_VALIDATION.md):

1. Pin and reproduce the strongest applicable native comparator(s) and feasible layered combination for a specific threat family.
2. Identify a policy-specific residual violation with an independently observable sink outcome. If no residual gap remains, record a no-gap/no-extension result.
3. Build a disjoint, independently authored workflow-template set with explicit lineage/dependency oracles; keep the current 30 attack/11 benign fixtures as development/regression material.
4. Freeze the primary sink-effect endpoint, benign non-inferiority margin, uncertain-outcome rules, randomisation and simulation-based power/interval-coverage analysis before confirmatory trials.
5. Only then run matched fixed-proposal enforcement and model-in-loop arms using pinned model/provider/framework configurations. Separate model proposal failures from enforcement failures and retain complete, redacted traces.

Measure unauthorised effects accepted by the resource, benign task completion, false denials, lineage errors, stale-authority and semantic-replay outcomes, revocation-to-denial behaviour, latency, token usage, timeouts and indeterminate commits. Use sink receipts rather than policy-deny logs as the primary security outcome. Record unsupported tasks and failed/uncertain trials; do not silently remove them from the denominator.

**Current decision:** H1 remains unvalidated. No live-model or provider-cost experiment has been run. Add a live model only after the deterministic path, comparator semantics, independent corpus and outcome oracle have been frozen; use protected credentials and an explicitly approved provider-cost budget. Retain model/version/configuration details and complete experiment traces so model behaviour can be separated from enforcement behaviour.
