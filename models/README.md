# PACA++ New bounded TLA+ model guide

These models specify selected authorization, information-flow, broker and lifecycle properties for the research prototype. They are **finite abstract models**, not executable replacements for the Python runtime.

## Run the models

From the repository root:

```bash
bash ./scripts/run_tlc.sh
```

The runner requires Java 17, `curl` and `sha256sum`. It obtains TLA+ Tools 1.7.4 when the cached JAR is absent, verifies the JAR against the SHA-256 value pinned in `scripts/run_tlc.sh`, verifies it again before use, and runs all five model/configuration pairs below. Set `TLA2TOOLS_JAR` to use an existing JAR; it must match the pinned checksum.

The GitHub Actions workflow `.github/workflows/formal.yml` runs the same script for pull requests that change `models/**`, `scripts/run_tlc.sh` or the formal workflow itself. It also declares `workflow_dispatch` for manual runs. A CI result applies only to the exact model commit and configuration that the job checked.

## Model inventory

| Model and configuration | Abstract question | Configured invariants |
|---|---|---|
| `PACAAuth.tla` / `PACAAuth.cfg` | Can a bounded operation token be authorised, approved, consumed or expired while preserving call budgets, single use, tenant binding, exact-request approval binding, tool implementation pinning and attenuated delegation? | `TypeOK`, `CallBudget`, `SingleUse`, `ExecutionRequiresConsumedToken`, `ExecutionRequiresBoundApproval`, `TenantIsolation`, `ApprovalBoundToExactRequest`, `ToolImplementationPinned`, `DelegationAttenuated` |
| `PACABroker.tla` / `PACABroker.cfg` | Does a broker-style read/write operation remain bound to the authenticated principal, request digests and one-use commit proof under quota, revocation and policy-epoch changes? | `TypeOK`, `AuthenticatedPrincipalBound`, `RequestPrincipalClaimIgnored`, `ReadRequiresAuthorisationBeforeDisclosure`, `EffectRequiresCommitProof`, `SingleUseCommit`, `QuotaBound`, `RevocationInvalidatesOutstandingPermits`, `PolicyChangeInvalidatesOutstandingPermits` |
| `PACAGrant.tla` / `PACAGrant.cfg` | Are child/grandchild grants attenuated and bounded by root scopes, budgets and expiry, with transitive revocation? | `TypeOK`, `DelegationAttenuated`, `BudgetWithinAllocation`, `RevocationIsTransitive` |
| `PACAInfoFlow.tla` / `PACAInfoFlow.cfg` | Do derived provenance nodes preserve parent edges and conservative integrity/sensitivity labels, including explicit declassification? | `TypeOK`, `LineageAcyclic`, `ParentsExist`, `NoIntegrityUpgrade`, `NoSilentSensitivityDowngrade`, `DeclassificationIsAudited`, `DeclassificationDoesNotUpgradeIntegrity` |
| `PACALifecycle.tla` / `PACALifecycle.cfg` | Do memory/checkpoint/pending-write lineage, authority ancestry, tenant/purpose/task scope, quotas, visibility and effect-commit authorization remain consistent across a bounded lifecycle? | `TypeOK`, `LineageAcyclic`, `CheckpointHasCompleteLineage`, `PendingWriteBoundToCheckpoint`, `VisibleRequiresActiveLineageAndAuthority`, `TaskQuotaBounded`, `DelegationIsAttenuated`, `EffectsRequireCommitBoundaryAuthorization` |

## Read the results correctly

Each `.cfg` supplies finite sets and bounds. For example, the lifecycle configuration has three nodes, three authorities, two tenants, two purposes, one task and a task-call limit of four. The grant configuration bounds its grant tree, actions, resources, destinations, sensitivity, budget and time values. The models therefore explore the behaviours admitted by those finite domains and the declared `Next` actions.

A successful TLC run means the configured invariants held in the checked finite state space for that exact model/configuration. It does **not** prove:
- the Python implementation refines the TLA+ model;
- every host, framework, database, subprocess or provider path is mediated;
- arbitrary distributed clocks, network partitions, crash/recovery or multi-primary behaviour;
- real remote-provider atomic commit or exactly-once effects; or
- unbounded state spaces, arbitrary values or all possible schedules outside the model.

Some actions use intentionally abstract state transitions. In particular, a model-level effect/commit transition is not an implementation of a remote SaaS provider protocol. Treat the models as design-level invariant checks that complement, but do not replace, runtime regression tests, adversarial tests and sink-side evidence.

When a model or configuration changes, review the invariant itself, the state variables and every action that can mutate them. Do not weaken an invariant or shrink a bound merely to make TLC pass; record any intentional abstraction/bound change and its impact on what the result establishes.
