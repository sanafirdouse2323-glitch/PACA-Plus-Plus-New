from __future__ import annotations

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from examples.lifecycle_security_demo import (
    AUTHENTICATION_ISSUER,
    IDENTITY_AUDIENCE,
    IDENTITY_ISSUER,
    IDENTITY_KEY_ID,
    TENANT,
    _sign_host_identity_context,
    _verify_host_identity_context,
)
from paca.contracts import (
    MessageAuthenticationError,
    MessageSigner,
    MessageVerifier,
    TrustedMessageKey,
)


def _identity_signer_and_verifier():
    private_key = Ed25519PrivateKey.generate()
    signer = MessageSigner(
        key_id=IDENTITY_KEY_ID,
        issuer=IDENTITY_ISSUER,
        audiences=frozenset({IDENTITY_AUDIENCE}),
        private_key=private_key,
    )
    verifier = MessageVerifier(
        {
            IDENTITY_KEY_ID: TrustedMessageKey(
                public_key=private_key.public_key(),
                issuer=IDENTITY_ISSUER,
                audiences=frozenset({IDENTITY_AUDIENCE}),
                message_types=frozenset({"paca.identity-context.v1"}),
            )
        }
    )
    return signer, verifier


def _signed_context(
    *,
    authentication_subject_id: str | None = None,
    valid_for_seconds: int = 900,
):
    signer, verifier = _identity_signer_and_verifier()
    message = _sign_host_identity_context(
        signer,
        principal="coordinator-agent",
        workload_id="parent-workload",
        session_id="parent-session",
        now=1_000,
        valid_for_seconds=valid_for_seconds,
        authentication_subject_id=authentication_subject_id,
    )
    return message, verifier


def test_host_identity_context_is_authenticated_and_bound_to_workload():
    message, verifier = _signed_context()
    identity = _verify_host_identity_context(
        message,
        verifier,
        expected_workload_id="parent-workload",
        expected_tenant=TENANT,
        now=1_000,
    )

    assert identity.principal == "coordinator-agent"
    assert identity.workload_id == "parent-workload"
    assert identity.tenant == TENANT
    assert identity.task_id == "demo-lifecycle-task"
    assert identity.purpose == "prepare-report"
    assert identity.session_id == "parent-session"
    assert len(identity.credential_digest) == 64


def test_tampered_identity_claim_is_rejected_by_signature_verification():
    message, verifier = _signed_context()
    message["tenant_id"] = "other-tenant"

    with pytest.raises(MessageAuthenticationError):
        _verify_host_identity_context(
            message,
            verifier,
            expected_workload_id="parent-workload",
            expected_tenant=TENANT,
            now=1_000,
        )


def test_expired_signed_identity_context_is_rejected():
    message, verifier = _signed_context(valid_for_seconds=0)

    with pytest.raises(ValueError, match="expired"):
        _verify_host_identity_context(
            message,
            verifier,
            expected_workload_id="parent-workload",
            expected_tenant=TENANT,
            now=1_000,
        )


def test_authenticated_subject_must_match_signed_identity_subject():
    message, verifier = _signed_context(
        authentication_subject_id="attacker-agent"
    )

    with pytest.raises(ValueError, match="subject does not match"):
        _verify_host_identity_context(
            message,
            verifier,
            expected_workload_id="parent-workload",
            expected_tenant=TENANT,
            now=1_000,
        )


def test_identity_context_must_match_trusted_host_workload_binding():
    message, verifier = _signed_context()

    with pytest.raises(ValueError, match="workload does not match"):
        _verify_host_identity_context(
            message,
            verifier,
            expected_workload_id="different-workload",
            expected_tenant=TENANT,
            now=1_000,
        )
