"""Execute only after installing the candidate archive in a fresh environment."""
import asyncio
import importlib.metadata
import json
import os
import subprocess
import sys
from pathlib import Path

import django
import httpx
from django.conf import settings
from django.http import JsonResponse
from django.test import Client
from django.urls import path
from fastapi import Depends, FastAPI

import axis_vertex
from axis_vertex import ClientCredentialsTokenClient, IamClient, IamConfig, MachinePrincipal
from axis_vertex.django import require_machine_scope as django_scope
from axis_vertex.django import require_permission
from axis_vertex.fastapi import get_iam_context, require_machine_scope

FIXTURE = json.loads(Path(os.environ["RESOURCE_M2M_FIXTURE"]).read_text())
assert Path(axis_vertex.__file__).resolve().is_relative_to(Path(sys.prefix).resolve())
ORIGIN = importlib.metadata.distribution("axis-iam-vertex").read_text("direct_url.json")
assert ORIGIN and "archive_info" in json.loads(ORIGIN)


def configuration(endpoint=None):
    resource = FIXTURE["primary"]["resource"]
    return IamConfig(
        endpoint=endpoint or FIXTURE["issuer"], client_id=resource["client"]["clientId"],
        client_secret=resource["clientSecret"],
        resource_audience=FIXTURE["primary"]["app"]["resourceAudience"],
        allow_machine_tokens=True, issuer=FIXTURE["issuer"],
        accepted_token_formats=("JWT", "OPAQUE"),
        introspection_endpoint=(endpoint or FIXTURE["issuer"]) + "/oauth2/introspect",
        introspection_client_id=resource["client"]["clientId"],
        introspection_client_secret=resource["clientSecret"],
    )


def control(operation, *arguments):
    subprocess.run(
        [FIXTURE["controlPython"], FIXTURE["controlScript"], "control", operation, *arguments],
        check=True, capture_output=True,
    )


async def acquire(which):
    caller = FIXTURE[which]["caller"]
    return await ClientCredentialsTokenClient(
        FIXTURE["issuer"], caller["client"]["clientId"],
        caller["clientSecret"], ["orders:read"],
    ).request_token()


async def verify_async():
    iam = IamClient(configuration())
    calls = 0

    async def forbidden_resolver(*args, **kwargs):
        nonlocal calls
        calls += 1
        raise AssertionError("Machine authorization reached user role resolver")

    iam.resolve_permissions = forbidden_resolver
    app = FastAPI()

    read_dependency = Depends(require_machine_scope(iam, "orders:read"))

    @app.get("/read")
    async def read(principal=read_dependency):
        assert isinstance(principal, MachinePrincipal)
        assert principal.client_id == FIXTURE["primary"]["caller"]["client"]["clientId"]
        return {"allowed": True}

    @app.get("/write", dependencies=[Depends(require_machine_scope(iam, "orders:write"))])
    async def write():
        return {}

    @app.get("/user", dependencies=[Depends(get_iam_context(iam))])
    async def user():
        return {}

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://localhost",
    ) as caller:
        for format in ("JWT", "OPAQUE", "JWT"):
          control(format)
          control(format, "--group", "other")
          token = await acquire("primary")
          other = await acquire("other")
          assert token.access_token.startswith("av_at_v1_") == (format == "OPAQUE")
          for path, bearer, expected in (
            ("/read", token.access_token, 200), ("/write", token.access_token, 403),
            ("/user", token.access_token, 403), ("/read", "", 401), ("/read", "invalid", 401),
            ("/read", other.access_token, 401), ("/read", "", 401),
            ("/read", token.access_token, 200),
        ):
            headers = {"Authorization": "Bearer " + bearer} if bearer else {}
            response = await caller.get(path, headers=headers)
            assert response.status_code == expected, (path, response.status_code, expected)
          if format == "OPAQUE":
            async def check(bearer, expected):
                result = await caller.get("/read", headers={"Authorization": "Bearer " + bearer})
                assert result.status_code == expected, ("strict", result.status_code, expected)
            await check("av_at_v1_" + "a" * 43, 401)
            control("unlicense", "--client", "resource")
            await check(token.access_token, 503)
            control("license", "--client", "resource")
            await check(token.access_token, 200)
            credentials = FIXTURE["primary"]["caller"]
            async with httpx.AsyncClient() as protocol:
                revoked = await protocol.post(
                    FIXTURE["issuer"] + "/oauth2/revoke",
                    data={"token": token.access_token},
                    auth=(credentials["client"]["clientId"], credentials["clientSecret"]),
                )
                assert revoked.status_code == 200
            await check(token.access_token, 401)
            token = await acquire("primary")
            await check(token.access_token, 200)
            control("expire")
            await check(token.access_token, 401)
            token = await acquire("primary")
            control("disable")
            await check(token.access_token, 401)
            control("enable")
            await check(token.access_token, 401)
    assert calls == 0
    unavailable = IamClient(configuration("http://localhost:1"))
    outage = FastAPI()

    @outage.get("/read", dependencies=[Depends(require_machine_scope(unavailable, "orders:read"))])
    async def read_outage():
        return {}

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=outage), base_url="http://localhost",
    ) as caller:
        headers = {"Authorization": "Bearer " + token.access_token}
        response = await caller.get("/read", headers=headers)
        assert response.status_code == 503
    await unavailable.close()
    await iam.close()
    return token.access_token, other.access_token


TOKEN, OTHER = asyncio.run(verify_async())
control("OPAQUE")
control("OPAQUE", "--group", "other")
TOKEN = asyncio.run(acquire("primary")).access_token
OTHER = asyncio.run(acquire("other")).access_token

settings.configure(
    SECRET_KEY="noncredential-local-test-settings", ROOT_URLCONF=__name__,
    ALLOWED_HOSTS=["testserver"],
    MIDDLEWARE=["axis_vertex.django.IamAuthenticationMiddleware"], IAM_SDK={
        "ENDPOINT": FIXTURE["issuer"],
        "CLIENT_ID": FIXTURE["primary"]["resource"]["client"]["clientId"],
        "CLIENT_SECRET": FIXTURE["primary"]["resource"]["clientSecret"],
        "RESOURCE_AUDIENCE": FIXTURE["primary"]["app"]["resourceAudience"],
        "ALLOW_MACHINE_TOKENS": True,
        "ACCEPTED_TOKEN_FORMATS": ["JWT", "OPAQUE"],
        "INTROSPECTION_ENDPOINT": FIXTURE["issuer"] + "/oauth2/introspect",
        "INTROSPECTION_CLIENT_ID": FIXTURE["primary"]["resource"]["client"]["clientId"],
        "INTROSPECTION_CLIENT_SECRET": FIXTURE["primary"]["resource"]["clientSecret"],
    },
)
django.setup()


@django_scope("orders:read")
def read(request):
    assert isinstance(request.iam_context, MachinePrincipal)
    return JsonResponse({"allowed": True})


@django_scope("orders:write")
def write(request):
    return JsonResponse({})


@require_permission("orders", "read")
def user(request):
    return JsonResponse({})


urlpatterns = [path("read", read), path("write", write), path("user", user)]
caller = Client()
for route, bearer, expected in (("read", TOKEN, 200), ("write", TOKEN, 403), ("user", TOKEN, 403),
    ("read", "", 401), ("read", "invalid", 401), ("read", OTHER, 401), ("read", TOKEN, 200)):
    headers = {"HTTP_AUTHORIZATION": "Bearer " + bearer} if bearer else {}
    response = caller.get("/" + route, **headers)
    assert response.status_code == expected, (route, response.status_code, expected)
control("JWT")
control("JWT", "--group", "other")
print(
    "Installed Python archive: real FastAPI JWT/Opaque/JWT and Django Opaque requests PASS; "
    "credentials redacted"
)
