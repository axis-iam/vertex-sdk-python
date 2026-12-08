"""Configuration for the server-side IAM SDK."""

from __future__ import annotations

from dataclasses import dataclass, field
from urllib.parse import urlsplit

from .errors import IamConfigError


def normalize_endpoint(endpoint: str) -> str:
    """Return endpoint without trailing slashes."""

    value = endpoint.strip().rstrip("/")
    if not value:
        raise IamConfigError("endpoint is required")
    return value


@dataclass(frozen=True, slots=True)
class IamConfig:
    """Runtime configuration for :class:`axis_vertex.IamClient`.

    ``client_id`` is ``ApplicationClient.clientId`` for a WEB/M2M confidential
    ApplicationClient. ``resource_audience`` is ``Application.resourceAudience``
    and is used to verify access-token ``aud``. ``client_secret`` is required
    because this SDK resolves permissions and optionally registers permission
    definitions server-side.
    """

    endpoint: str
    client_id: str
    client_secret: str = field(repr=False)
    resource_audience: str = ""
    issuer: str | None = None
    http_timeout: float = 5.0
    jwks_cache_ttl: float = 300.0
    permission_cache_ttl: float = 300.0
    user_profile_cache_ttl: float = 60.0
    fail_open: bool = False
    allow_machine_tokens: bool = False
    accepted_token_formats: tuple[str, ...] = ("JWT",)
    introspection_endpoint: str | None = None
    introspection_client_id: str | None = None
    introspection_client_secret: str | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        endpoint = normalize_endpoint(self.endpoint)
        client_id = self.client_id.strip()
        client_secret = self.client_secret.strip()
        resource_audience = (self.resource_audience or "").strip()
        if not client_id:
            raise IamConfigError("client_id is required")
        if not client_secret:
            raise IamConfigError(
                "client_secret is required for WEB/M2M confidential ApplicationClient"
            )
        if not resource_audience:
            raise IamConfigError("resource_audience is required")
        object.__setattr__(self, "endpoint", endpoint)
        object.__setattr__(self, "client_id", client_id)
        object.__setattr__(self, "client_secret", client_secret)
        object.__setattr__(self, "resource_audience", resource_audience)
        object.__setattr__(self, "issuer", normalize_endpoint(self.issuer or endpoint))

        if self.http_timeout <= 0:
            raise IamConfigError("http_timeout must be positive")
        if not self.accepted_token_formats or set(self.accepted_token_formats) - {"JWT", "OPAQUE"}:
            raise IamConfigError("accepted_token_formats must contain JWT or OPAQUE")
        if "OPAQUE" in self.accepted_token_formats:
            address = urlsplit(self.introspection_endpoint or "")
            if (
                not address.hostname or address.username or address.password
                or address.query or address.fragment
                or address.scheme != "https" and not (
                    address.scheme == "http"
                    and address.hostname in {"localhost", "127.0.0.1", "::1"}
                )
                or not self.introspection_client_id or ":" in self.introspection_client_id
                or not self.introspection_client_secret
            ):
                raise IamConfigError(
                    "trusted introspection endpoint and server credentials are required"
                )
        if self.jwks_cache_ttl <= 0:
            raise IamConfigError("jwks_cache_ttl must be positive")
        if self.permission_cache_ttl <= 0:
            raise IamConfigError("permission_cache_ttl must be positive")
        if self.user_profile_cache_ttl <= 0:
            raise IamConfigError("user_profile_cache_ttl must be positive")
