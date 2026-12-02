from __future__ import annotations

import time
from types import SimpleNamespace

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa

from paca.identity import (
    OIDCIdentityConfigurationError,
    OIDCIdentityVerificationError,
    OIDCWorkloadIdentityVerifier,
)

ISSUER = "https://identity.example.test/tenant"
AUDIENCE = "api://paca-runtime"


class FakeJWKClient:
    def __init__(
        self,
        keys: dict[str, object],
        algorithms: dict[str, str] | None = None,
    ) -> None:
        self.keys = keys
        self.algorithms = algorithms or {}

    def get_signing_key_from_jwt(self, token: str) -> SimpleNamespace:
        header = jwt.get_unverified_header(token)
        key_id = header.get("kid")
        if key_id not in self.keys:
            raise RuntimeError("unknown signing key")
        return SimpleNamespace(
            key=self.keys[key_id],
            algorithm_name=self.algorithms.get(key_id, "RS256"),
        )


@pytest.fixture
def rsa_keys():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return private_key, private_key.public_key()


@pytest.fixture
def verifier(rsa_keys):
    _, public_key = rsa_keys
    return OIDCWorkloadIdentityVerifier(
        issuer=ISSUER,
        audience=AUDIENCE,
        jwks_url="https://identity.example.test/tenant/keys",
        tenant_claim="tid",
        workload_claim="azp",
        jwks_client=FakeJWKClient({"key-1": public_key}),
    )


def make_token(
    private_key,
    *,
    claims: dict | None = None,
    headers: dict | None = None,
    algorithm: str = "RS256",
) -> str:
    now = int(time.time())
    payload = {
        "iss": ISSUER,
        "sub": "service-account-17",
        "aud": AUDIENCE,
        "tid": "tenant-17",
        "azp": "worker-runtime",
        "iat": now,
        "exp": now + 600,
        "jti": "token-17",
    }
    if claims:
        payload.update(claims)
    token_headers = {"kid": "key-1", "typ": "at+jwt"}
    if headers:
        token_headers.update(headers)
    return jwt.encode(
        payload,
        private_key,
        algorithm=algorithm,
        headers=token_headers,
    )


def test_verifies_access_token_and_returns_minimal_identity(verifier, rsa_keys):
    private_key, _ = rsa_keys
    identity = verifier.verify_access_token(
        make_token(private_key),
        expected_tenant="tenant-17",
        expected_workload="worker-runtime",
    )

    assert identity.issuer == ISSUER
    assert identity.principal == "service-account-17"
    assert identity.subject == identity.principal
    assert identity.tenant_id == "tenant-17"
    assert identity.workload_id == "worker-runtime"
    assert identity.audience == AUDIENCE
    assert identity.authentication_method == "oidc"
    assert identity.token_id == "token-17"
    assert len(identity.claims_digest) == 64
    assert identity.matches("service-account-17", "tenant-17", "worker-runtime")
    assert not identity.matches("service-account-17", "tenant-18")
    assert not identity.matches("service-account-17", "tenant-17", "other-worker")


@pytest.mark.parametrize(
    "claims",
    [
        {"iss": "https://attacker.example.test"},
        {"aud": "api://another-service"},
    ],
)
def test_rejects_wrong_issuer_or_audience(verifier, rsa_keys, claims):
    private_key, _ = rsa_keys
    with pytest.raises(OIDCIdentityVerificationError):
        verifier.verify_access_token(make_token(private_key, claims=claims))


@pytest.mark.parametrize(
    "claims",
    [
        {"exp": int(time.time()) - 120, "iat": int(time.time()) - 600},
        {"nbf": int(time.time()) + 120},
    ],
)
def test_rejects_expired_or_not_yet_valid_token(verifier, rsa_keys, claims):
    private_key, _ = rsa_keys
    with pytest.raises(OIDCIdentityVerificationError):
        verifier.verify_access_token(make_token(private_key, claims=claims))


@pytest.mark.parametrize(
    "claims",
    [
        {"tid": None},
        {"tid": ""},
        {"azp": None},
        {"azp": " worker-runtime"},
        {"sub": ""},
    ],
)
def test_rejects_missing_or_malformed_identity_claims(verifier, rsa_keys, claims):
    private_key, _ = rsa_keys
    with pytest.raises(OIDCIdentityVerificationError):
        verifier.verify_access_token(make_token(private_key, claims=claims))


def test_rejects_invalid_signature(verifier):
    other_private_key = rsa.generate_private_key(
        public_exponent=65537, key_size=2048
    )
    with pytest.raises(OIDCIdentityVerificationError):
        verifier.verify_access_token(make_token(other_private_key))


def test_rejects_hmac_algorithm_before_key_lookup(verifier, rsa_keys):
    private_key, _ = rsa_keys
    token = make_token(
        private_key=b"not-a-trusted-key-with-32-plus-bytes!!",
        algorithm="HS256",
    )
    with pytest.raises(OIDCIdentityVerificationError):
        verifier.verify_access_token(token)


def test_rejects_token_supplied_key_urls(verifier, rsa_keys):
    private_key, _ = rsa_keys
    token = make_token(
        private_key,
        headers={"jku": "https://attacker.example.test/keys"},
    )
    with pytest.raises(OIDCIdentityVerificationError):
        verifier.verify_access_token(token)


def test_requires_rfc9068_access_token_type_by_default(verifier, rsa_keys):
    private_key, _ = rsa_keys
    token = make_token(private_key, headers={"typ": "JWT"})
    with pytest.raises(OIDCIdentityVerificationError):
        verifier.verify_access_token(token)


def test_legacy_jwt_type_requires_explicit_opt_in(rsa_keys):
    private_key, public_key = rsa_keys
    verifier = OIDCWorkloadIdentityVerifier(
        issuer=ISSUER,
        audience=AUDIENCE,
        jwks_url="https://identity.example.test/tenant/keys",
        tenant_claim="tid",
        workload_claim="azp",
        allow_legacy_jwt_type=True,
        jwks_client=FakeJWKClient({"key-1": public_key}),
    )
    token = make_token(private_key, headers={"typ": "JWT"})
    assert verifier.verify_access_token(token).principal == "service-account-17"


def test_enforces_trusted_tenant_and_workload_expectations(verifier, rsa_keys):
    private_key, _ = rsa_keys
    token = make_token(private_key)
    with pytest.raises(OIDCIdentityVerificationError):
        verifier.verify_access_token(token, expected_tenant="other-tenant")
    with pytest.raises(OIDCIdentityVerificationError):
        verifier.verify_access_token(token, expected_workload="other-worker")


def test_enforces_maximum_token_age(rsa_keys):
    private_key, public_key = rsa_keys
    verifier = OIDCWorkloadIdentityVerifier(
        issuer=ISSUER,
        audience=AUDIENCE,
        jwks_url="https://identity.example.test/tenant/keys",
        tenant_claim="tid",
        workload_claim="azp",
        max_token_age_seconds=300,
        jwks_client=FakeJWKClient({"key-1": public_key}),
    )
    now = int(time.time())
    token = make_token(
        private_key,
        claims={"iat": now - 900, "exp": now + 600},
    )
    with pytest.raises(OIDCIdentityVerificationError):
        verifier.verify_access_token(token)


def test_can_require_token_identifier(rsa_keys):
    private_key, public_key = rsa_keys
    verifier = OIDCWorkloadIdentityVerifier(
        issuer=ISSUER,
        audience=AUDIENCE,
        jwks_url="https://identity.example.test/tenant/keys",
        tenant_claim="tid",
        workload_claim="azp",
        require_jti=True,
        jwks_client=FakeJWKClient({"key-1": public_key}),
    )
    token = make_token(private_key, claims={"jti": None})
    with pytest.raises(OIDCIdentityVerificationError):
        verifier.verify_access_token(token)


def test_checks_configured_authorized_party(rsa_keys):
    private_key, public_key = rsa_keys
    verifier = OIDCWorkloadIdentityVerifier(
        issuer=ISSUER,
        audience=AUDIENCE,
        jwks_url="https://identity.example.test/tenant/keys",
        tenant_claim="tid",
        workload_claim="azp",
        authorized_party="worker-runtime",
        jwks_client=FakeJWKClient({"key-1": public_key}),
    )
    assert verifier.verify_access_token(make_token(private_key)).workload_id == (
        "worker-runtime"
    )
    token = make_token(private_key, claims={"azp": "untrusted-client"})
    with pytest.raises(OIDCIdentityVerificationError):
        verifier.verify_access_token(token)


def test_accepts_rotated_key_id_from_trusted_jwks_client(rsa_keys):
    old_private_key, old_public_key = rsa_keys
    new_private_key = rsa.generate_private_key(
        public_exponent=65537, key_size=2048
    )
    verifier = OIDCWorkloadIdentityVerifier(
        issuer=ISSUER,
        audience=AUDIENCE,
        jwks_url="https://identity.example.test/tenant/keys",
        tenant_claim="tid",
        workload_claim="azp",
        jwks_client=FakeJWKClient(
            {
                "key-1": old_public_key,
                "key-2": new_private_key.public_key(),
            }
        ),
    )
    token = make_token(new_private_key, headers={"kid": "key-2"})
    assert verifier.verify_access_token(token).principal == "service-account-17"


def test_rejects_malformed_and_oversized_tokens(verifier):
    with pytest.raises(OIDCIdentityVerificationError):
        verifier.verify_access_token("not-a-jwt")
    with pytest.raises(OIDCIdentityVerificationError):
        verifier.verify_access_token("a.b." + "c" * 20_000)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"issuer": "http://identity.example.test"},
        {"jwks_url": "http://identity.example.test/keys"},
        {"allowed_algorithms": ("HS256",)},
        {"tenant_claim": "same", "workload_claim": "same"},
        {"require_jti": "yes"},
        {"allow_legacy_jwt_type": 1},
    ],
)
def test_rejects_unsafe_configuration(rsa_keys, kwargs):
    _, public_key = rsa_keys
    config = {
        "issuer": ISSUER,
        "audience": AUDIENCE,
        "jwks_url": "https://identity.example.test/tenant/keys",
        "tenant_claim": "tid",
        "workload_claim": "azp",
        "jwks_client": FakeJWKClient({"key-1": public_key}),
    }
    config.update(kwargs)
    with pytest.raises(OIDCIdentityConfigurationError):
        OIDCWorkloadIdentityVerifier(**config)


def test_rejects_missing_access_token_type(verifier, rsa_keys):
    private_key, _ = rsa_keys
    token = make_token(private_key, headers={"typ": None})
    with pytest.raises(OIDCIdentityVerificationError):
        verifier.verify_access_token(token)


def test_rejects_unknown_signing_key_id(verifier, rsa_keys):
    private_key, _ = rsa_keys
    token = make_token(private_key, headers={"kid": "unknown-key"})
    with pytest.raises(OIDCIdentityVerificationError):
        verifier.verify_access_token(token)


def test_rejects_malformed_token_identifier(verifier, rsa_keys):
    private_key, _ = rsa_keys
    token = make_token(private_key, claims={"jti": ["not", "a", "string"]})
    with pytest.raises(OIDCIdentityVerificationError):
        verifier.verify_access_token(token)


def test_rejects_jwk_algorithm_mismatch(rsa_keys):
    private_key, public_key = rsa_keys
    verifier = OIDCWorkloadIdentityVerifier(
        issuer=ISSUER,
        audience=AUDIENCE,
        jwks_url="https://identity.example.test/tenant/keys",
        tenant_claim="tid",
        workload_claim="azp",
        jwks_client=FakeJWKClient(
            {"key-1": public_key},
            algorithms={"key-1": "RS512"},
        ),
    )
    with pytest.raises(OIDCIdentityVerificationError):
        verifier.verify_access_token(make_token(private_key))


def test_verifies_ed25519_access_token():
    private_key = ed25519.Ed25519PrivateKey.generate()
    verifier = OIDCWorkloadIdentityVerifier(
        issuer=ISSUER,
        audience=AUDIENCE,
        jwks_url="https://identity.example.test/tenant/keys",
        tenant_claim="tid",
        workload_claim="azp",
        jwks_client=FakeJWKClient(
            {"ed-key": private_key.public_key()},
            algorithms={"ed-key": "EdDSA"},
        ),
    )
    token = make_token(
        private_key,
        algorithm="EdDSA",
        headers={"kid": "ed-key"},
    )
    assert verifier.verify_access_token(token).principal == "service-account-17"
