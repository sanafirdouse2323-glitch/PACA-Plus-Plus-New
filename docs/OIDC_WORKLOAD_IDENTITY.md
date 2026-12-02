# OIDC workload identity verification

**Component:** `paca.identity.OIDCWorkloadIdentityVerifier`  
**Optional dependency:** `PyJWT[crypto]`, installed with `python -m pip install -e ".[oidc]"`  
**Security scope:** validation of signed JWT access tokens from one explicitly configured issuer.

## What it verifies

The verifier is configured with a trusted HTTPS issuer, audience, JWKS URI, tenant claim name and workload claim name. It:

- accepts only an explicit allowlist of asymmetric signing algorithms (RS256, ES256 and EdDSA by default);
- resolves signing keys only from the configured JWKS client, never from token-supplied `jku`, `jwk`, `x5u` or `x5c` headers, and requires the resolved JWK algorithm to match the JWT header;
- requires `typ=at+jwt` by default; legacy `typ=JWT` requires an explicit compatibility option;
- verifies signature, exact issuer, audience, expiry, issue time and not-before when present;
- requires non-empty subject, tenant and workload claims;
- optionally checks expected tenant/workload values supplied by trusted routing or orchestrator state;
- optionally checks an authorised-party claim, requires `jti`, and limits token age;
- returns a minimal immutable identity object and a digest of selected verified claims, without retaining or logging the bearer token.

The JWKS client uses HTTPS and caches keys for a bounded configured interval. The underlying PyJWT JWKS client refreshes the key set when a token references an unknown key ID; normal cache expiry also refreshes the set.

## Example

The claim names below are examples only. Configure them to match the issuer's documented access-token contract; do not guess claim names or trust fields supplied by an agent.

~~~python
from paca.identity import OIDCWorkloadIdentityVerifier

verifier = OIDCWorkloadIdentityVerifier(
    issuer="https://identity.example.com/tenant/v2.0",
    audience="api://paca-runtime",
    jwks_url="https://identity.example.com/tenant/discovery/v2.0/keys",
    tenant_claim="tid",
    workload_claim="azp",
    authorized_party="paca-worker-client",
)

identity = verifier.verify_access_token(
    bearer_token_from_trusted_auth_middleware,
    expected_tenant=tenant_from_trusted_gateway,
    expected_workload=workload_from_scheduler,
)

# Use identity.principal, identity.tenant_id and identity.workload_id only
# after binding them to the trusted request/session and task registry.
# The existing identity_verifier and task_context_verifier callbacks must
# consult that trusted context; they must not accept caller-supplied IDs.
~~~

## Integration boundary

This verifier authenticates a token. It does not:

- issue a PACA capability or make a policy decision;
- prove that the token subject is allowed to join a particular task or purpose;
- configure the existing capability authority callbacks automatically;
- mediate a tool call, memory read, network request or resource commit;
- provide OIDC discovery, dynamic client registration, token introspection or immediate token revocation;
- provide DPoP/mTLS token binding, workload attestation, KMS/HSM custody or private-key management for the identity provider;
- prevent replay of a stolen bearer token or guarantee revocation propagation across nodes.

The host must map the verified identity to trusted scheduler/task membership and pass that identity through a trusted session. Existing `identity_verifier` and `task_context_verifier` callbacks remain authoritative application interfaces. They must consult authenticated identity and orchestrator state, not model/tool arguments or caller-supplied tenant/task fields.

## Operational requirements

1. Obtain issuer, audience, JWKS URI and claim semantics from the identity provider's trusted configuration/discovery process; pin them in deployment configuration.
2. Use short-lived access tokens and keep TLS validation enabled. Do not place bearer tokens in logs, traces, exception messages or persisted provenance.
3. Set `expected_tenant` and `expected_workload` from trusted routing or scheduler state whenever those values are known.
4. Configure an explicit `authorized_party` when the provider supplies an appropriate claim.
5. Treat JWKS cache expiry and unknown-key refresh as key-rotation support, not emergency key revocation. Plan provider key rollover and token lifetimes.
6. Keep the verifier and policy/task callbacks inside the trusted host/broker boundary; do not expose them to an agent-controlled process.

## Tests and limitations

`tests/test_oidc_identity.py` uses generated RSA and Ed25519 keys with an injected deterministic JWKS client. It covers issuer/audience, signature, asymmetric algorithm allowlisting and JWK-algorithm binding, token type, key identifier, tenant/workload claims, expected-context mismatch, expiry, not-before, maximum age, authorised party, optional `jti`, key-ID rotation and unsafe configuration. CI runs this suite with the optional OIDC extra.

These tests do not connect to a live identity provider, validate a provider's real claim mapping, test a managed JWKS service, prove immediate token revocation or establish enterprise workload attestation. The component is an optional JWT verifier, not a complete enterprise identity platform.
