"""Explicit machine identity and client-credentials transport."""

from __future__ import annotations

import json
import re
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from urllib.parse import urlsplit
from uuid import UUID

import httpx

from .errors import IamConfigError, IamSdkError, UnauthorizedError

_EXACT_SCOPE = re.compile(r"[A-Za-z0-9_.-]+:[A-Za-z0-9_.-]+")


def is_machine_token(claims: Mapping[str, object]) -> bool:
    subject = claims.get("sub")
    return (
        claims.get("token_use") == "machine"
        or claims.get("grant_type") == "client_credentials"
        or isinstance(subject, str) and subject.startswith("client:")
    )


@dataclass(frozen=True, slots=True)
class MachinePrincipal:
    subject: str
    application_id: str
    client_id: str
    scopes: frozenset[str]

    def has_scope(self, scope: str) -> bool:
        return _EXACT_SCOPE.fullmatch(scope) is not None and scope in self.scopes

    @classmethod
    def from_verified_claims(cls, claims: Mapping[str, object]) -> MachinePrincipal:
        client_id = claims.get("client_id")
        application_id = claims.get("app_id")
        issued = claims.get("iat")
        expires = claims.get("exp")
        audience = claims.get("aud")
        scope = claims.get("scope")
        scopes = claims.get("scp")
        if (
            claims.get("token_use") != "machine"
            or claims.get("grant_type") != "client_credentials"
            or not isinstance(client_id, str) or not client_id
            or claims.get("azp") != client_id or claims.get("sub") != f"client:{client_id}"
            or not isinstance(application_id, str)
            or not isinstance(claims.get("jti"), str) or not claims["jti"]
            or type(issued) is not int or type(expires) is not int
            or expires - issued != 300 or issued > time.time() + 30
            or not (isinstance(audience, str) or isinstance(audience, list) and len(audience) == 1)
            or not isinstance(scope, str) or not isinstance(scopes, list)
            or any(key in claims for key in (
                "sid", "roles", "permissions", "org_id", "org_role", "workspace_id", "email", "act",
            ))
        ):
            raise UnauthorizedError("invalid machine identity")
        try:
            if str(UUID(application_id)) != application_id.lower():
                raise ValueError("noncanonical UUID")
        except ValueError:
            raise UnauthorizedError("invalid machine Application") from None
        declared = scope.split(" ")
        if (
            not declared or any(_EXACT_SCOPE.fullmatch(value) is None for value in declared)
            or any(not isinstance(value, str) for value in scopes)
            or len(set(declared)) != len(declared) or len(scopes) != len(declared)
            or set(scopes) != set(declared)
        ):
            raise UnauthorizedError("invalid machine scopes")
        return cls(f"client:{client_id}", application_id, client_id, frozenset(declared))


@dataclass(frozen=True, slots=True)
class MachineAccessToken:
    access_token: str = field(repr=False)
    expires_at: float
    scopes: frozenset[str]


class MachineTokenError(IamSdkError):
    def __init__(self, status_code: int) -> None:
        self.status_code = status_code
        super().__init__("machine token request failed")


class AuthenticationDependencyError(IamSdkError):
    """The trusted key service could not complete verification."""


class ClientCredentialsTokenClient:
    def __init__(
        self, issuer: str, client_id: str, client_secret: str, scopes: Sequence[str]
    ) -> None:
        origin = urlsplit(issuer)
        if (
            not origin.hostname or origin.username or origin.password
            or origin.query or origin.fragment
            or origin.scheme != "https" and not (
                origin.scheme == "http" and origin.hostname in {"localhost", "127.0.0.1", "::1"}
            )
        ):
            raise IamConfigError("trusted HTTPS or local development issuer is required")
        if (
            not client_id.strip() or ":" in client_id or not client_secret.strip() or not scopes
            or any(_EXACT_SCOPE.fullmatch(scope) is None for scope in scopes)
            or len(set(scopes)) != len(scopes)
        ):
            raise IamConfigError("machine credentials and distinct exact scopes are required")
        self._endpoint = issuer.rstrip("/") + "/oauth2/token"
        self._credentials = httpx.BasicAuth(client_id, client_secret)
        self._scopes = tuple(sorted(scopes))

    async def request_token(self) -> MachineAccessToken:
        requested_at = time.time()
        try:
            async with (
                httpx.AsyncClient(timeout=5, follow_redirects=False) as client,
                client.stream(
                    "POST", self._endpoint, auth=self._credentials,
                    data={"grant_type": "client_credentials", "scope": " ".join(self._scopes)},
                ) as response,
            ):
                if response.status_code != 200:
                    raise MachineTokenError(503 if response.status_code >= 500 else 401)
                payload = bytearray()
                async for chunk in response.aiter_bytes():
                    payload.extend(chunk)
                    if len(payload) > 65536:
                        raise MachineTokenError(503)
            wire: object = json.loads(payload)
        except (httpx.HTTPError, ValueError):
            raise MachineTokenError(503) from None
        if not isinstance(wire, dict):
            raise MachineTokenError(503)
        access_token = wire.get("access_token")
        expires_in = wire.get("expires_in")
        scope = wire.get("scope")
        token_type = wire.get("token_type")
        if (
            not isinstance(access_token, str) or not access_token.strip()
            or not isinstance(token_type, str) or token_type.lower() != "bearer"
            or type(expires_in) is not int or not 0 < expires_in <= 300
            or not isinstance(scope, str) or tuple(sorted(scope.split(" "))) != self._scopes
            or "refresh_token" in wire or "id_token" in wire
        ):
            raise MachineTokenError(503)
        return MachineAccessToken(access_token, requested_at + expires_in, frozenset(self._scopes))
