"""OIDC JWT access-token verification for trusted agent workloads.

The verifier authenticates a configured issuer's signed token. It does not
issue PACA capabilities, authorise task membership, or mediate resource effects.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit


class OIDCIdentityConfigurationError(ValueError):
    """Raised when the trusted OIDC verifier configuration is unsafe or invalid."""


class OIDCIdentityVerificationError(PermissionError):
    """Raised when an OIDC access token cannot be authenticated and scoped."""


@dataclass(frozen=True, slots=True)
class VerifiedWorkloadIdentity:
    """Minimal immutable identity facts extracted from a verified access token."""

    issuer: str
    principal: str
    tenant_id: str
    workload_id: str
    audience: str
    issued_at: float
    expires_at: float
    token_id: str | None
    claims_digest: str

    @property
    def subject(self) -> str:
        """Return the OIDC subject without exposing the original token."""
        return self.principal

    @property
    def authentication_method(self) -> str:
        return "oidc"

    def matches(
        self,
        principal: str,
        tenant_id: str,
        workload_id: str | None = None,
    ) -> bool:
        """Compare caller context with the authenticated identity in constant time."""
        if not isinstance(principal, str) or not isinstance(tenant_id, str):
            return False
        if not hmac.compare_digest(self.principal, principal):
            return False
        if not hmac.compare_digest(self.tenant_id, tenant_id):
            return False
        if workload_id is not None:
            if not isinstance(workload_id, str):
                return False
            if not hmac.compare_digest(self.workload_id, workload_id):
                return False
        return True


class OIDCWorkloadIdentityVerifier:
    """Verify JWT access tokens against one explicitly configured OIDC issuer.

    The issuer and JWKS URI are trusted configuration, never read from token
    headers. HMAC algorithms and token-supplied key URLs are rejected. Tenant
    and workload claim names are provider-specific and must be configured by
    the deployment owner.
    """

    SUPPORTED_ASYMMETRIC_ALGORITHMS = frozenset(
        {
            "RS256",
            "RS384",
            "RS512",
            "PS256",
            "PS384",
            "PS512",
            "ES256",
            "ES384",
            "ES512",
            "EdDSA",
        }
    )
    FORBIDDEN_HEADER_FIELDS = frozenset({"jku", "jwk", "x5u", "x5c", "crit"})
    STRICT_TOKEN_TYPE = "at+jwt"

    def __init__(
        self,
        *,
        issuer: str,
        audience: str,
        jwks_url: str,
        tenant_claim: str,
        workload_claim: str,
        allowed_algorithms: Iterable[str] = ("RS256", "ES256", "EdDSA"),
        authorized_party: str | None = None,
        authorized_party_claim: str = "azp",
        max_token_age_seconds: int | None = 900,
        leeway_seconds: int = 30,
        jwks_cache_ttl_seconds: int = 300,
        max_token_length: int = 16_384,
        require_jti: bool = False,
        allow_legacy_jwt_type: bool = False,
        clock: Callable[[], float] = time.time,
        jwks_client: Any | None = None,
    ) -> None:
        self._validate_https_url(issuer, "issuer")
        self._validate_https_url(jwks_url, "jwks_url")
        for name, value in (
            ("audience", audience),
            ("tenant_claim", tenant_claim),
            ("workload_claim", workload_claim),
            ("authorized_party_claim", authorized_party_claim),
        ):
            if not isinstance(value, str) or not value or value.strip() != value:
                raise OIDCIdentityConfigurationError(
                    name + " must be a non-empty, trimmed string"
                )
        if tenant_claim == workload_claim:
            raise OIDCIdentityConfigurationError(
                "tenant_claim and workload_claim must be different"
            )
        if authorized_party is not None and (
            not isinstance(authorized_party, str)
            or not authorized_party
            or authorized_party.strip() != authorized_party
        ):
            raise OIDCIdentityConfigurationError(
                "authorized_party must be a non-empty, trimmed string"
            )
        if isinstance(allowed_algorithms, (str, bytes)):
            raise OIDCIdentityConfigurationError(
                "allowed_algorithms must be an iterable of algorithm names"
            )
        algorithms = tuple(allowed_algorithms)
        if not algorithms or any(
            not isinstance(algorithm, str)
            or algorithm not in self.SUPPORTED_ASYMMETRIC_ALGORITHMS
            for algorithm in algorithms
        ):
            raise OIDCIdentityConfigurationError(
                "allowed_algorithms must contain only supported asymmetric algorithms"
            )
        if len(set(algorithms)) != len(algorithms):
            raise OIDCIdentityConfigurationError(
                "allowed_algorithms must not contain duplicates"
            )
        if max_token_age_seconds is not None and (
            isinstance(max_token_age_seconds, bool)
            or not isinstance(max_token_age_seconds, int)
            or max_token_age_seconds <= 0
        ):
            raise OIDCIdentityConfigurationError(
                "max_token_age_seconds must be a positive integer or None"
            )
        if (
            isinstance(leeway_seconds, bool)
            or not isinstance(leeway_seconds, int)
            or not 0 <= leeway_seconds <= 300
        ):
            raise OIDCIdentityConfigurationError(
                "leeway_seconds must be an integer from 0 through 300"
            )
        if (
            isinstance(jwks_cache_ttl_seconds, bool)
            or not isinstance(jwks_cache_ttl_seconds, int)
            or not 1 <= jwks_cache_ttl_seconds <= 3600
        ):
            raise OIDCIdentityConfigurationError(
                "jwks_cache_ttl_seconds must be an integer from 1 through 3600"
            )
        if (
            isinstance(max_token_length, bool)
            or not isinstance(max_token_length, int)
            or not 512 <= max_token_length <= 65_536
        ):
            raise OIDCIdentityConfigurationError(
                "max_token_length must be an integer from 512 through 65536"
            )
        if not isinstance(require_jti, bool):
            raise OIDCIdentityConfigurationError("require_jti must be a boolean")
        if not isinstance(allow_legacy_jwt_type, bool):
            raise OIDCIdentityConfigurationError(
                "allow_legacy_jwt_type must be a boolean"
            )
        if not callable(clock):
            raise OIDCIdentityConfigurationError("clock must be callable")
        if jwks_client is not None and not callable(
            getattr(jwks_client, "get_signing_key_from_jwt", None)
        ):
            raise OIDCIdentityConfigurationError(
                "jwks_client must expose get_signing_key_from_jwt"
            )

        self.issuer = issuer
        self.audience = audience
        self.jwks_url = jwks_url
        self.tenant_claim = tenant_claim
        self.workload_claim = workload_claim
        self.allowed_algorithms = algorithms
        self.authorized_party = authorized_party
        self.authorized_party_claim = authorized_party_claim
        self.max_token_age_seconds = max_token_age_seconds
        self.leeway_seconds = leeway_seconds
        self.jwks_cache_ttl_seconds = jwks_cache_ttl_seconds
        self.max_token_length = max_token_length
        self.require_jti = require_jti
        self.allow_legacy_jwt_type = allow_legacy_jwt_type
        self.clock = clock
        self._jwks_client = jwks_client
        self._client_lock = threading.Lock()

    @staticmethod
    def _validate_https_url(value: str, name: str) -> None:
        if not isinstance(value, str) or not value or value.strip() != value:
            raise OIDCIdentityConfigurationError(
                name + " must be a non-empty, trimmed HTTPS URL"
            )
        parsed = urlsplit(value)
        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
        ):
            raise OIDCIdentityConfigurationError(
                name + " must be an HTTPS URL without user information or a fragment"
            )

    @staticmethod
    def _load_jwt() -> Any:
        try:
            import jwt
        except ImportError as exc:
            raise OIDCIdentityConfigurationError(
                "OIDC verification requires the optional 'oidc' extra "
                "(pip install paca-plus-plus[oidc])"
            ) from exc
        return jwt

    def _get_jwks_client(self, jwt_module: Any) -> Any:
        if self._jwks_client is not None:
            return self._jwks_client
        with self._client_lock:
            if self._jwks_client is None:
                self._jwks_client = jwt_module.PyJWKClient(
                    self.jwks_url,
                    cache_jwk_set=True,
                    lifespan=self.jwks_cache_ttl_seconds,
                    timeout=5,
                )
        return self._jwks_client

    @staticmethod
    def _required_string(
        claims: dict[str, Any],
        claim_name: str,
        *,
        label: str,
    ) -> str:
        value = claims.get(claim_name)
        if (
            not isinstance(value, str)
            or not value
            or value.strip() != value
            or len(value) > 512
        ):
            raise OIDCIdentityVerificationError(
                "OIDC token has an invalid " + label + " claim"
            )
        return value

    def verify_access_token(
        self,
        token: str,
        *,
        expected_tenant: str | None = None,
        expected_workload: str | None = None,
    ) -> VerifiedWorkloadIdentity:
        """Authenticate a bearer access token and return its trusted identity.

        expected_tenant and expected_workload must come from trusted routing or
        orchestrator state, never from the same untrusted request body as token.
        """
        if (
            not isinstance(token, str)
            or not token
            or token.strip() != token
            or len(token) > self.max_token_length
            or token.count(".") != 2
        ):
            raise OIDCIdentityVerificationError("OIDC access token is malformed")
        for name, expected in (
            ("expected_tenant", expected_tenant),
            ("expected_workload", expected_workload),
        ):
            if expected is not None and (
                not isinstance(expected, str)
                or not expected
                or expected.strip() != expected
            ):
                raise OIDCIdentityVerificationError(
                    name + " must be a non-empty trusted value"
                )

        jwt_module = self._load_jwt()
        try:
            header = jwt_module.get_unverified_header(token)
            if not isinstance(header, dict):
                raise OIDCIdentityVerificationError(
                    "OIDC token header is invalid"
                )
            algorithm = header.get("alg")
            key_id = header.get("kid")
            if algorithm not in self.allowed_algorithms:
                raise OIDCIdentityVerificationError(
                    "OIDC token uses an unapproved signing algorithm"
                )
            if not isinstance(key_id, str) or not key_id or len(key_id) > 256:
                raise OIDCIdentityVerificationError(
                    "OIDC token must contain a bounded key identifier"
                )
            if self.FORBIDDEN_HEADER_FIELDS.intersection(header):
                raise OIDCIdentityVerificationError(
                    "OIDC token contains an untrusted key or critical header"
                )
            token_type = header.get("typ")
            accepted_type = (
                isinstance(token_type, str)
                and (
                    token_type.lower() == self.STRICT_TOKEN_TYPE
                    or (
                        self.allow_legacy_jwt_type
                        and token_type.lower() == "jwt"
                    )
                )
            )
            if not accepted_type:
                raise OIDCIdentityVerificationError(
                    "OIDC access token must use typ=at+jwt; legacy typ=JWT "
                    "requires explicit configuration"
                )

            signing_key = self._get_jwks_client(
                jwt_module
            ).get_signing_key_from_jwt(token)
            public_key = getattr(signing_key, "key", None)
            jwk_algorithm = getattr(signing_key, "algorithm_name", None)
            if public_key is None or jwk_algorithm != algorithm:
                raise OIDCIdentityVerificationError(
                    "OIDC signing key does not match the token algorithm"
                )
            claims = jwt_module.decode(
                token,
                key=public_key,
                algorithms=list(self.allowed_algorithms),
                audience=self.audience,
                issuer=self.issuer,
                leeway=self.leeway_seconds,
                options={
                    "require": ["iss", "sub", "aud", "exp", "iat"],
                    "verify_signature": True,
                    "verify_exp": True,
                    "verify_iat": True,
                    "verify_nbf": True,
                    "verify_iss": True,
                    "verify_aud": True,
                },
            )
            if not isinstance(claims, dict):
                raise OIDCIdentityVerificationError(
                    "OIDC token claims are invalid"
                )
            principal = self._required_string(claims, "sub", label="subject")
            tenant_id = self._required_string(
                claims, self.tenant_claim, label="tenant"
            )
            workload_id = self._required_string(
                claims, self.workload_claim, label="workload"
            )
            issued_at_value = claims.get("iat")
            expires_at_value = claims.get("exp")
            if (
                isinstance(issued_at_value, bool)
                or not isinstance(issued_at_value, (int, float))
                or isinstance(expires_at_value, bool)
                or not isinstance(expires_at_value, (int, float))
            ):
                raise OIDCIdentityVerificationError(
                    "OIDC token has invalid time claims"
                )
            issued_at = float(issued_at_value)
            expires_at = float(expires_at_value)
            if not math.isfinite(issued_at) or not math.isfinite(expires_at):
                raise OIDCIdentityVerificationError(
                    "OIDC token has non-finite time claims"
                )
            if expires_at <= issued_at:
                raise OIDCIdentityVerificationError(
                    "OIDC token expiry must follow its issue time"
                )
            now = float(self.clock())
            if not math.isfinite(now):
                raise OIDCIdentityVerificationError(
                    "OIDC verifier clock returned an invalid value"
                )
            if self.max_token_age_seconds is not None and (
                now - issued_at
                > self.max_token_age_seconds + self.leeway_seconds
            ):
                raise OIDCIdentityVerificationError(
                    "OIDC access token exceeds the configured maximum age"
                )
            if expected_tenant is not None and not hmac.compare_digest(
                tenant_id, expected_tenant
            ):
                raise OIDCIdentityVerificationError(
                    "OIDC token tenant does not match trusted routing context"
                )
            if expected_workload is not None and not hmac.compare_digest(
                workload_id, expected_workload
            ):
                raise OIDCIdentityVerificationError(
                    "OIDC token workload does not match trusted execution context"
                )
            if self.authorized_party is not None:
                authorized_party = self._required_string(
                    claims,
                    self.authorized_party_claim,
                    label="authorized-party",
                )
                if not hmac.compare_digest(
                    authorized_party, self.authorized_party
                ):
                    raise OIDCIdentityVerificationError(
                        "OIDC token authorized party is not trusted"
                    )
            token_id_value = claims.get("jti")
            if token_id_value is not None and (
                not isinstance(token_id_value, str)
                or not token_id_value
                or token_id_value.strip() != token_id_value
                or len(token_id_value) > 512
            ):
                raise OIDCIdentityVerificationError(
                    "OIDC token identifier is invalid"
                )
            if self.require_jti and token_id_value is None:
                raise OIDCIdentityVerificationError(
                    "OIDC token must contain a token identifier"
                )

            digest_claims = {
                "iss": self.issuer,
                "sub": principal,
                "tenant": tenant_id,
                "workload": workload_id,
                "aud": claims.get("aud"),
                "iat": issued_at,
                "exp": expires_at,
                "jti": token_id_value,
            }
            claims_digest = hashlib.sha256(
                json.dumps(
                    digest_claims,
                    sort_keys=True,
                    separators=(",", ":"),
                    ensure_ascii=False,
                ).encode("utf-8")
            ).hexdigest()
            return VerifiedWorkloadIdentity(
                issuer=self.issuer,
                principal=principal,
                tenant_id=tenant_id,
                workload_id=workload_id,
                audience=self.audience,
                issued_at=issued_at,
                expires_at=expires_at,
                token_id=token_id_value,
                claims_digest=claims_digest,
            )
        except OIDCIdentityVerificationError:
            raise
        except Exception as exc:
            # Fail closed and do not expose bearer tokens or provider error bodies.
            raise OIDCIdentityVerificationError(
                "OIDC access token verification failed"
            ) from exc
