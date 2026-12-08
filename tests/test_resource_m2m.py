from __future__ import annotations

import json
import time

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi import Depends, FastAPI

from axis_vertex import (
    ClientCredentialsTokenClient,
    IamClient,
    IamConfig,
    MachinePrincipal,
    MachineTokenError,
    UnauthorizedError,
)
from axis_vertex.fastapi import get_iam_context, require_machine_scope
from axis_vertex.machine import AuthenticationDependencyError
from axis_vertex.testing import MockIamServer


async def test_opaque_strict_state_never_caches_or_downgrades():
    now = int(time.time())
    active = {
        "active": True, "iss": "https://issuer.example", "aud": ["api://orders"],
        "sub": "client:service-a",
        "app_id": "019a9fff-1234-7000-8000-000000000001",
        "client_id": "service-a", "azp": "service-a",
        "token_use": "machine", "grant_type": "client_credentials",
        "jti": "opaque-id", "iat": now, "exp": now + 300,
        "scope": "orders:read", "scp": ["orders:read"],
    }
    state = {"status": 200, "body": active}
    calls = []

    def transport(request):
        calls.append(request.url.path)
        assert request.url.path == "/oauth2/introspect"
        assert request.headers["cache-control"] == "no-store"
        return httpx.Response(state["status"], json=state["body"])

    settings = IamConfig(
        endpoint="https://issuer.example", client_id="resource",
        client_secret="fixture-only", resource_audience="api://orders",
        allow_machine_tokens=True, accepted_token_formats=("JWT", "OPAQUE"),
        introspection_endpoint="https://issuer.example/oauth2/introspect",
        introspection_client_id="resource", introspection_client_secret="fixture-only",
    )
    async with httpx.AsyncClient(transport=httpx.MockTransport(transport)) as http:
        iam = IamClient(settings, http_client=http)
        token = "av_at_v1_" + "a" * 43
        assert isinstance(await iam.authenticate(token), MachinePrincipal)
        state["body"] = {"active": False}
        with pytest.raises(UnauthorizedError):
            await iam.authenticate(token)
        state["status"] = 503
        with pytest.raises(AuthenticationDependencyError):
            await iam.authenticate(token)
        state.update(status=200, body=active)
        assert isinstance(await iam.authenticate(token), MachinePrincipal)
        state["body"] = {"active": "true"}
        with pytest.raises(AuthenticationDependencyError):
            await iam.authenticate(token)
        with pytest.raises(UnauthorizedError):
            await iam.authenticate("av_at_v2_" + "a" * 43)
    assert calls == ["/oauth2/introspect"] * 5
    assert "fixture-only" not in repr(settings)


@pytest.fixture
def protocol():
    key = ec.generate_private_key(ec.SECP256R1())
    public = json.loads(jwt.algorithms.ECAlgorithm.to_jwk(key.public_key()))
    public.update({"kid": "resource-test", "alg": "ES256", "use": "sig"})
    calls: list[str] = []

    def transport(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.path)
        if request.url.path == "/.well-known/openid-configuration":
            return httpx.Response(200, json={"jwks_uri": "https://issuer.example/oauth2/jwks"})
        if request.url.path == "/oauth2/jwks":
            return httpx.Response(200, json={"keys": [public]})
        return httpx.Response(500)

    def signed(**overrides: object) -> str:
        now = int(time.time())
        claims: dict[str, object] = {
            "iss": "https://issuer.example", "aud": "api://orders", "sub": "client:service-a",
            "app_id": "019a9fff-1234-7000-8000-000000000001", "client_id": "service-a",
            "azp": "service-a", "token_use": "machine", "grant_type": "client_credentials",
            "jti": "test-token-id", "iat": now, "exp": now + 300,
            "scope": "orders:read", "scp": ["orders:read"],
        }
        claims.update(overrides)
        return jwt.encode(claims, key, algorithm="ES256", headers={"kid": "resource-test"})

    return transport, signed, calls


def config(enabled: bool = True) -> IamConfig:
    return IamConfig(
        endpoint="https://issuer.example", client_id="resource-b",
        client_secret="fixture-management", resource_audience="api://orders",
        allow_machine_tokens=enabled,
    )


async def test_machine_principal_and_user_boundary(protocol):
    transport, signed, calls = protocol
    async with httpx.AsyncClient(transport=httpx.MockTransport(transport)) as http:
        iam = IamClient(config(), http_client=http)
        principal = await iam.authenticate(signed())
        assert isinstance(principal, MachinePrincipal)
        assert principal.has_scope("orders:read")
        assert not principal.has_scope("orders:write")
        assert not principal.has_scope("*:*")
        assert all("/permissions" not in path for path in calls)
        disabled = IamClient(config(False), http_client=http)
        with pytest.raises(UnauthorizedError):
            await disabled.authenticate(signed())


@pytest.mark.parametrize("enabled", [False, True])
async def test_machine_opt_in_preserves_user_expiration(enabled):
    server = MockIamServer()
    async with server.http_client() as http:
        iam = IamClient(IamConfig(
            endpoint=server.url, client_id=server.client_id,
            client_secret=server.client_secret, resource_audience=server.resource_audience,
            allow_machine_tokens=enabled,
        ), http_client=http)
        with pytest.raises(UnauthorizedError):
            await iam.verify_token(server.expired_token())


@pytest.mark.parametrize("overrides", [
    {"aud": "api://other"}, {"aud": ["api://orders", "api://other"]},
    {"iss": "https://wrong.example"}, {"roles": []}, {"sid": None},
    {"scope": "*:*", "scp": ["*:*"]}, {"scp": ["orders:write"]},
    {"scope": "orders:read orders:read"}, {"app_id": "other"}, {"azp": "other"},
    {"token_use": "user"},
])
async def test_machine_vectors_reject(protocol, overrides):
    transport, signed, _ = protocol
    async with httpx.AsyncClient(transport=httpx.MockTransport(transport)) as http:
        iam = IamClient(config(), http_client=http)
        with pytest.raises(UnauthorizedError):
            await iam.authenticate(signed(**overrides))


@pytest.mark.parametrize(("issued_offset", "expires_offset", "accepted"), [
    (-329, -29, True), (29, 329, True),
    (-331, -31, False), (31, 331, False), (0, 301, False),
])
async def test_machine_lifetime_and_clock_allowance(
    protocol, issued_offset, expires_offset, accepted,
):
    transport, signed, _ = protocol
    now = int(time.time())
    token = signed(iat=now + issued_offset, exp=now + expires_offset)
    async with httpx.AsyncClient(transport=httpx.MockTransport(transport)) as http:
        iam = IamClient(config(), http_client=http)
        if accepted:
            assert isinstance(await iam.authenticate(token), MachinePrincipal)
        else:
            with pytest.raises(UnauthorizedError):
                await iam.authenticate(token)


async def test_fastapi_machine_scope_and_request_isolation(protocol):
    transport, signed, calls = protocol
    async with httpx.AsyncClient(transport=httpx.MockTransport(transport)) as http:
        iam = IamClient(config(), http_client=http)
        app = FastAPI()
        read_dependency = Depends(require_machine_scope(iam, "orders:read"))
        write_dependency = Depends(require_machine_scope(iam, "orders:write"))
        user_dependency = Depends(get_iam_context(iam))

        @app.get("/read")
        async def read(principal=read_dependency):
            return {"client": principal.client_id}

        @app.get("/write")
        async def write(principal=write_dependency):
            return {"client": principal.client_id}

        @app.get("/user")
        async def user(context=user_dependency):
            return {"user": context.user_id}

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="https://resource.example",
        ) as caller:
            headers = {"Authorization": "Bearer " + signed()}
            assert (await caller.get("/read", headers=headers)).status_code == 200
            assert (await caller.get("/write", headers=headers)).status_code == 403
            assert (await caller.get("/user", headers=headers)).status_code == 403
            assert (await caller.get("/read")).status_code == 401
            invalid = await caller.get("/read", headers={"Authorization": "Bearer invalid"})
            assert invalid.status_code == 401


async def test_token_transport_and_typed_failures(monkeypatch):
    original = httpx.AsyncClient
    status = 200
    refresh = False
    calls = 0

    def transport(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        assert request.url.path == "/oauth2/token"
        assert request.headers["authorization"].startswith("Basic ")
        assert request.content == b"grant_type=client_credentials&scope=orders%3Aread"
        value = {"access_token": "private-token", "token_type": "Bearer",
                 "expires_in": 300, "scope": "orders:read"}
        if refresh:
            value["refresh_token"] = None
        return httpx.Response(status, json=value)

    monkeypatch.setattr(httpx, "AsyncClient", lambda **kwargs: original(
        **kwargs, transport=httpx.MockTransport(transport)))
    caller = ClientCredentialsTokenClient(
        "https://issuer.example", "caller", "private-test", ["orders:read"],
    )
    token = await caller.request_token()
    assert token.access_token == "private-token"
    assert "private-token" not in repr(token)
    assert calls == 1
    for code in (401, 503):
        status = code
        with pytest.raises(MachineTokenError) as failure:
            await caller.request_token()
        assert failure.value.status_code == code
    status = 200
    refresh = True
    with pytest.raises(MachineTokenError):
        await caller.request_token()


async def test_authentication_dependency_returns_503(protocol):
    _, signed, _ = protocol
    def unavailable(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503)
    async with httpx.AsyncClient(transport=httpx.MockTransport(unavailable)) as http:
        iam = IamClient(config(), http_client=http)
        app = FastAPI()

        @app.get("/read", dependencies=[Depends(require_machine_scope(iam, "orders:read"))])
        async def read():
            return {}

        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="https://resource.example",
        ) as caller:
            response = await caller.get("/read", headers={"Authorization": "Bearer " + signed()})
            assert response.status_code == 503
