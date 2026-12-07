#!/usr/bin/env python3
"""Build and install wheel and sdist into independent customer environments."""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORK = ROOT / "build/resource-m2m"
ENV = dict(os.environ)
ENV.pop("PYTHONPATH", None)
ENV.update({
    key: "http://127.0.0.1:7897"
    for key in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy")
})
ENV.update(NO_PROXY="localhost,127.0.0.1,::1", no_proxy="localhost,127.0.0.1,::1")
if "RESOURCE_M2M_FIXTURE" not in ENV:
    raise ValueError("Explicit task-owned RESOURCE_M2M_FIXTURE is required")
ENV["RESOURCE_M2M_FIXTURE"] = str(Path(ENV["RESOURCE_M2M_FIXTURE"]).resolve())


def run(args, cwd=ROOT):
    subprocess.run([str(arg) for arg in args], cwd=cwd, env=ENV, check=True)


def main():
    json.loads(Path(ENV["RESOURCE_M2M_FIXTURE"]).read_text())
    producer = ROOT / ".venv-bff/bin/python"
    run([producer, "-m", "pytest", "tests/test_resource_m2m.py",
         "tests/test_client.py::test_verify_token_and_authenticate_resolves_permissions",
         "tests/test_client.py::test_verify_token_rejects_expired_and_malformed_tokens",
         "tests/test_fastapi.py::test_fastapi_dependencies_and_guards",
         "tests/test_fastapi.py::test_fastapi_permission_and_step_up_failures",
         "tests/test_django.py::test_django_middleware_and_permission_decorator",
         "tests/test_django.py::test_django_rejects_auth_without_leaking_adjacent_request_identity",
         "-q"])
    WORK.mkdir(parents=True, exist_ok=True)
    artifacts = WORK / "artifacts"
    artifacts.mkdir(exist_ok=True)
    run([producer, "-m", "build", "--outdir", artifacts])
    wheel = artifacts / "axis_iam_vertex-0.1.0-py3-none-any.whl"
    sdist = artifacts / "axis_iam_vertex-0.1.0.tar.gz"
    hashes = {}
    for archive in (wheel, sdist):
        hashes[archive.name] = hashlib.sha256(archive.read_bytes()).hexdigest()
        if archive.suffix == ".whl":
            with zipfile.ZipFile(archive) as package:
                contents = {
                    name: package.read(name)
                    for name in package.namelist() if not name.endswith("/")
                }
        else:
            with tarfile.open(archive) as package:
                contents = {}
                for entry in package:
                    if entry.isfile():
                        stream = package.extractfile(entry)
                        assert stream is not None
                        contents[entry.name] = stream.read()
        assert any(name.endswith("axis_vertex/py.typed") for name in contents)
        for name, content in contents.items():
            forbidden = (".env", "docs/tasks/", "__pycache__", "fixture.json")
            assert not any(part in name for part in forbidden), name
            assert b"/home/chaos/" not in content, name
    dependencies = {}
    for kind, archive in (("wheel", wheel), ("sdist", sdist)):
        consumer = WORK / kind
        if consumer.exists():
            shutil.rmtree(consumer)
        run([sys.executable, "-m", "venv", consumer])
        python = consumer / "bin/python"
        run([python, "-m", "pip", "install", "--disable-pip-version-check",
             str(archive) + "[fastapi,django]"])
        shutil.copyfile(ROOT / "tests/resource_m2m_consumer.py", consumer / "verify.py")
        run([python, "verify.py"], consumer)
        metadata = subprocess.check_output(
            [python, "-m", "pip", "inspect", "--local"], cwd=consumer, env=ENV, text=True,
        )
        installed = json.loads(metadata)["installed"]
        dependencies[kind] = [
            {"name": item["metadata"]["name"], "version": item["metadata"]["version"],
             "directUrl": item.get("direct_url")}
            for item in installed
        ]
    paths = subprocess.check_output(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"], cwd=ROOT,
    ).split(b"\0")
    source = hashlib.sha256()
    for path in sorted(filter(None, paths)):
        source.update(path + b"\0" + (ROOT / os.fsdecode(path)).read_bytes() + b"\0")
    result = {
        "status": "PASS", "sourceSha256": source.hexdigest(), "artifacts": hashes,
        "dependencies": dependencies, "consumer": "two fresh venvs, wheel and sdist",
        "frameworks": "FastAPI async, Django sync",
        "requests": "task-owned Server JWT/Opaque/JWT: 200/401/403/503, strict revoke/expiry/client state and cross-App denial",
        "fixture": json.loads(Path(ENV["RESOURCE_M2M_FIXTURE"]).read_text())["runtimeIdentity"],
    }
    (WORK / "result.json").write_text(json.dumps(result, indent=2))
    print(json.dumps(result))


if __name__ == "__main__":
    main()
