# PACA++ New — Security readiness status

**Assessment date:** 2 December 2026  
**Product direction:** Continuous-authorization and provenance-anchored security runtime for autonomous systems and LLM agents  
**Current decision:** **Not production-ready.** The repository contains substantial security mechanisms and integration tests, but several deployment trust boundaries and operational controls remain unimplemented or unverified.

This document is the current security-readiness authority. Historical research/evaluation documents remain available for traceability; they are not the current product scope or completion criteria.

## 1. Current implementation and evidence

| Security domain | Current implementation in this repository | Evidence boundary and remaining gap |
|---|---|---|
| Policy and authorisation | Typed requests, policy evaluation, signed capability grants, scoped delegation, quotas, revocation-aware runtime paths, and optional durable lifecycle effect receipts (SQLite single-host; PostgreSQL shared-primary across cooperating clients) | Enforced only on configured PACA paths. The FastAPI reference decision API accepts caller-supplied demonstration capability data and does not execute side effects; it is not a production authorisation gateway. Receipts cover configured effect-request digests, not all identity tokens, transports or execution paths. A complete enterprise policy-administration/control plane, signed policy distribution and independently authenticated policy changes are not established. |
| Identity and workload binding | Signed message contracts, lifecycle sessions and an optional OIDC JWT access-token verifier that checks configured issuer, audience, HTTPS JWKS, asymmetric signature, token type, expiry/issue time and provider-specific tenant/workload claims | The verifier does not perform provider discovery/introspection, immediate token revocation, DPoP/mTLS binding, workload attestation or KMS/HSM custody. The local host-identity example still uses an ephemeral key and in-process verifier. Token replay/revocation across nodes is not prevented. A live IdP and provider-specific claim mapping have not been independently tested. |
| Tenant and task isolation | Tenant/task fields are carried through capabilities, lifecycle state, provenance and resource namespaces; selected isolation regressions exist | No independent hostile multi-tenant deployment assessment. Raw stores, shared credentials, process identity and host configuration can undermine isolation if exposed. |
| Memory and provenance | Separate authority and provenance concepts, trusted memory adapters, selected LangGraph store/checkpoint adapters, SQLite stores and PostgreSQL integration | Raw store/provider access can bypass wrappers. The offline lifecycle demo uses a permissive metadata-authorization callback and demonstration credentials; it is not a production memory policy adapter. Authority, provenance, value and checkpoint state are not one cross-store atomic transaction. PostgreSQL authority uses a shared primary, not distributed consensus. |
| Planning and orchestration | Optional approved-plan gate binds exact typed-request digests and can enforce a host-declared acyclic dependency graph for steps routed through `PACAAgentRuntime`; a real LangChain `create_agent` approved-request test and a new local fenced-resource dependency integration test exercise these paths | No model-reasoning inspection or proof that all effects were submitted; no automatic planning or general replanning. Dependency records are process-local successful-executor-return markers, not durable destination receipts or remote-provider commit proof. Only declared dependencies and configured PACA runtime paths are covered; direct host/framework calls remain outside this boundary. |
| Tool and framework enforcement | PACA runtime and selected LangChain/LangGraph middleware; synchronous and asynchronous LangChain paths can route to the local resource fence | Only configured middleware paths are mediated. Direct tool invocation, alternate frameworks, raw host calls and unwrapped executors remain bypasses. Middleware is not an OS security boundary. |
| Communication and delegation | Authenticated message envelopes, recipient/scope checks, lineage binding and selected replay/revocation controls | Other transports, direct codec/issuer use and independent services can bypass the local runtime path. The optional OIDC JWT verifier authenticates a configured token; it is not a complete enterprise federation or session-management service. |
| Resource-side enforcement | Logical SQLite resource fence, opt-in filesystem fence, local broker primitives and selected Docker execution controls; PR #88 adds end-to-end same-UID UDS tests through the actual read and write mediators | No general remote SaaS/provider write protocol or destination-side conditional commit. The UDS integration tests do not run under separate OS identities; only one constrained cross-UID fixture is covered by the root-only CI job. A packaged `paca-broker` service runner now exists, but it requires a deployment-supplied trusted factory. The filesystem adapter requires trusted process separation and a separately enforced read path. Docker controls are opt-in and do not close all direct bypasses. |
| Persistence and recovery | SQLite persistence and lifecycle replay receipts, PostgreSQL authority/checkpoint and shared-primary lifecycle replay receipts, restart/reopen tests and selected journal recovery | Cross-store atomicity, power-loss/crash recovery across every store, rollback-safe distributed failover, multi-primary consistency and bounded revocation propagation are not proven. |
| Monitoring and audit | Lifecycle event records, monitor decisions and selected metadata-only audit outputs | A production audit service, tamper-evident central log pipeline, alerting, retention controls, incident response integration and operational SLOs are not established. |
| Deployment and isolation | Install profiles, Docker build, Linux AF_UNIX broker with peer-credential checks, optional worker isolation, packaged `paca-broker` service runner and systemd unit example | The broker runner requires a deployment-supplied trusted factory; no turnkey mediator factory, managed secret/key service, enforced egress policy, host attestation or independent escape/bypass evaluation is provided. The systemd example is local-only and not a complete hardened deployment. The containerised FastAPI decision API is a reference/demo service, not a protected effect-execution service. |
| Security assurance | Python 3.10–3.13 CI, Ruff, security-profile contracts, broker UID tests, UDS read/write mediator integration tests, framework/database integration, OIDC token-verifier tests, package builds and bounded TLA+ models | Live AgentDojo model benchmark is credential-gated and has been skipped. Bounded models do not prove Python refinement. No independent external red-team or security certification is established. |
| Repository governance and release | CI/release workflows include validation and fail-closed publication checks | The live main branch was observed unprotected on 2 December 2026; required checks were disabled and no repository rulesets were returned. Administrator action is required; see the repository security configuration document. |
| Licensing and commercial use | Source-available PACA++ Academic and Non-Commercial License | Commercial use, hosting, distribution or incorporation requires prior written permission and a separate agreement including a royalty/revenue share. The license is not OSI-approved. Enterprise commercial deployment rights are not granted automatically and must be resolved before commercial use. |

### Combined integration status

PRs #81–#84 were integrated on branch `security/enterprise-integration-20261202` and submitted together as PR #85. The combined change adds durable-store reopen coverage, a real LangChain approved-plan test, the signed host-identity offline example and synchronous/asynchronous LangChain resource-fence integration.

PR #85 merged into `main` on 2 December 2026 at `7fe352fe4dd49e42d1edaca8de68dcd1ee3af0a8`. Its exact-head CI run [46897507175](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus-New/actions/runs/46897507175) and release-validation run [46897507058](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus-New/actions/runs/46897507058) passed. Post-merge `main` CI [46898015002](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus-New/actions/runs/46898015002) and release validation [46898015111](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus-New/actions/runs/46898015111) also passed. The Python 3.10–3.13 matrix, Ruff, security profiles, broker UID isolation, LangChain/LangGraph, PostgreSQL checkpoint, AgentDojo adapter, Docker build, wheel/sdist build and clean-install smoke tests passed. The credential-gated live AgentDojo model benchmark was skipped; no live-model result is claimed.

PR #87 added the optional OIDC JWT verifier and merged at `d9fe0ef53ca84cfe89f442047dbfc531161cccbe`. Its exact-head CI [46901753860](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus-New/actions/runs/46901753860), release validation [46901752924](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus-New/actions/runs/46901752924), post-merge CI [46902266913](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus-New/actions/runs/46902266913) and post-merge release validation [46902266566](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus-New/actions/runs/46902266566) passed. The dedicated OIDC suite reported 32 passed; no live identity provider was contacted.

PR #88 added real Unix-broker read/write mediator integration tests and merged at `8d24070adb7a1d7ecd6b858089e55aa3d85216d1`. Its exact-head CI [46903703352](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus-New/actions/runs/46903703352), release validation [46903703400](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus-New/actions/runs/46903703400), post-merge CI [46904120225](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus-New/actions/runs/46904120225) and post-merge release validation [46904119949](https://github.com/sanafirdouse2323-glitch/PACA-Plus-Plus-New/actions/runs/46904119949) passed. The Python 3.11 suite reported 567 passed, 41 skipped and one warning. The credential-gated live AgentDojo model benchmark remained skipped.

These results validate the combined exercised code paths only. They do not prove complete mediation, enterprise identity federation, remote-provider commit protection, distributed recovery, production isolation or independent security assurance.

## 2. Enterprise completion gates

The system should not be declared enterprise-ready until the following gates are implemented and supported by reproducible evidence.

1. **Trusted identity and key lifecycle**
   - Connect the optional JWT verifier to a live supported enterprise identity provider and validate its real issuer, JWKS, audience and provider-specific claim contract.
   - Bind verified identities to trusted host sessions and authoritative tenant/task membership; never derive those values from agent-controlled fields.
   - Preserve issuer, audience, subject, tenant, workload, expiry and token-type checks; add provider-specific authentication-strength and token-binding checks where supported.
   - Define key custody, rotation, revocation, emergency rollover and audit using a managed KMS/HSM or equivalent.
   - Prevent replay of identity tokens and unmediated transport requests; establish rollback-safe receipt persistence across failover and fail closed when identity or key status cannot be established.

2. **Authoritative policy control plane**
   - Version, sign, review and distribute policy bundles.
   - Separate policy administration from agent/runtime identities.
   - Enforce tenant-aware RBAC/ABAC, task/purpose constraints, approvals and emergency policy changes.
   - Prove that stale or tampered policy cannot authorize a consequential action.

3. **Complete mediation for declared protected operations**
   - Put agent workers behind a separately trusted broker/PEP.
   - Keep raw credentials, database handles, provider clients and protected storage out of agent-controlled processes.
   - Test direct Python, framework, subprocess, filesystem, database, network and provider bypasses with attacker-controlled workers and distinct OS identities.
   - Explicitly inventory any operation outside the protected scope; do not claim universal mediation.

4. **Destination-side resource enforcement**
   - Implement resource-specific commit adapters for each supported database, filesystem and SaaS/provider mutation.
   - Revalidate authority, policy epoch, expiry, revocation, quota and resource version at the actual destination commit.
   - Use native conditional writes, transactions or idempotency/reconciliation where atomic coupling is unavailable.
   - Prove that a denial or uncertain commit cannot silently produce an unauthorized effect.

5. **Durable state, revocation and recovery**
   - Define authoritative consistency semantics for capabilities, usage, provenance, memory, checkpoints and resource receipts.
   - Add crash/power-loss, restart, duplicate delivery, rollback, stale replica and failover tests.
   - Establish a measurable revocation propagation bound; deny high-consequence effects when freshness cannot be guaranteed.
   - Add cross-store reconciliation and integrity verification without silently restoring revoked authority.

6. **Tenant isolation**
   - Separate tenant identities, storage namespaces, encryption keys, credentials, caches, network policy and audit access.
   - Test cross-tenant reads, writes, delegation, message delivery, checkpoint restoration and resource commits using hostile concurrent workloads.
   - Demonstrate that tenant identity is derived from trusted authentication, never from model/tool-supplied fields alone.

7. **Execution and network containment**
   - Provide a hardened worker profile with distinct OS identity, filesystem/mount restrictions, syscall controls, resource limits and deny-by-default egress.
   - Broker secrets and destinations without exposing reusable credentials to workers.
   - Test sandbox escape, alternate executor, DNS/redirect, credential exfiltration and process-bypass cases.
   - Define platform-specific support and fail closed when required controls are unavailable.

8. **Operational security**
   - Provide deployment automation, secure configuration, secrets management, backup/restore, key rotation, health checks and safe upgrade/migration procedures.
   - Produce tamper-evident audit events, security metrics, alerts, incident-response procedures and retention controls.
   - Define availability and recovery objectives for the policy/authority service and resource brokers.

9. **Independent assurance and supply-chain controls**
   - Complete a threat model and independent adversarial security review.
   - Run live-agent evaluations with pinned models, tasks, credentials and matched baselines; publish raw reproducible results and costs.
   - Add SBOM, dependency and image scanning, provenance/attestation, signed artifacts and controlled release promotion.
   - Maintain regression tests for every discovered bypass and security defect.

10. **Repository and release governance**
    - Apply and independently verify required branch reviews/checks, protected release tags and environment approvals.
    - Ensure no single unreviewed workflow change can bypass release controls.
    - Keep the release governance variable disabled until the actual GitHub settings are verified.

11. **Commercial rights and licensing**
    - Resolve the source-available non-commercial license before any commercial enterprise use, hosting, distribution or product integration.
    - Obtain written permission and the required separate commercial agreement from the actual copyright holder(s); verify contributor ownership and third-party dependency/material licenses.
    - Do not assume repository ownership or enterprise product direction grants commercial-use rights.

## 3. Completion and claim rules

- A component is **implemented** only when code exists.
- A property is **tested** only when a reproducible test exercises that property.
- A path is **integrated** only when the real framework/provider/resource route invokes the enforcement point.
- A deployment property is **verified** only when tested at its actual OS, identity, network, storage or destination boundary.
- CI success does not establish production readiness or independent security assurance.
- Do not claim complete mediation, remote-provider commit safety, distributed revocation, universal prompt-injection prevention, certification or production readiness without corresponding evidence.

**Current conclusion:** PACA++ New has a meaningful foundation for an enterprise AI-agent security runtime, but the enterprise identity, complete mediation, remote resource enforcement, distributed reliability, hardened deployment, governance and independent assurance gates above remain open. The correct next work is to close these concrete gaps without weakening existing security boundaries or adding unrelated features.
