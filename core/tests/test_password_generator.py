"""Secure password choices and the vault generator's real bucket guard."""
import ast
import json
import string
from pathlib import Path
from types import SimpleNamespace

import password_generator
import pytest
from fastapi.responses import JSONResponse
from test_credential_rotation import route_guard


@pytest.mark.parametrize("numbers,specials", [(True, True), (False, True), (True, False), (False, False)])
@pytest.mark.parametrize("length", [8, 24, 128])
def test_generator_honors_length_and_selected_character_classes(length, numbers, specials):
    """Every requested class appears; disabled classes are never generated."""
    password = password_generator.generate_password(length, numbers, specials)
    assert len(password) == length
    assert any(c in string.ascii_lowercase for c in password)
    assert any(c in string.ascii_uppercase for c in password)
    assert any(c in string.digits for c in password) is numbers
    assert any(c in string.punctuation for c in password) is specials
    assert all(c in string.ascii_letters + string.digits + string.punctuation for c in password)


@pytest.mark.parametrize("options", [{"length": True}, {"length": "24"}, {"length": 7},
                                   {"length": 129}, {"numbers": "false"}, {"specials": 0}])
def test_generator_rejects_invalid_options(options):
    """Do not coerce unsupported lengths or non-boolean character choices."""
    with pytest.raises((TypeError, ValueError)):
        password_generator.generate_password(**options)


@pytest.mark.asyncio
@pytest.mark.parametrize("bucket,options,expected", [
    ("t1", {}, 200), ("t1", {"length": 32, "numbers": False, "specials": False}, 200),
    ("t1", {"numbers": False}, 200), ("t1", {"specials": False}, 200),
    ("t2", {}, 404), ("__admin__", {}, 404), ("t1", {"length": False}, 400),
    ("t1", {"seed": "predictable"}, 400),
])
async def test_generator_route_checks_real_reach_and_never_reads_or_saves_vault(bucket, options, expected):
    """An own-bucket utility returns uncached new randomness without a vault/hub."""
    session = {"user": {"permissions": {"role": "tenant_admin"}, "tenants": ["t1"]}}
    namespace = route_guard(None, session)
    namespace.update({"_passwords": password_generator, "JSONResponse": JSONResponse})
    tree = ast.parse((Path(__file__).parents[1] / "src/routes/cred_vault.py").read_text())
    headers = next(node for node in tree.body if isinstance(node, ast.Assign)
                   and any(isinstance(t, ast.Name) and t.id == "_NO_STORE" for t in node.targets))
    exec(compile(ast.Module(body=[headers], type_ignores=[]), "<headers>", "exec"), namespace)  # noqa: S102
    route = next(node for node in ast.walk(tree) if isinstance(node, ast.AsyncFunctionDef)
                 and node.name == "cv_generate_password")
    route.decorator_list = []
    exec(compile(ast.Module(body=[route], type_ignores=[]), "<generator-route>", "exec"), namespace)  # noqa: S102

    async def body():
        """Return the requested generator options."""
        return {"bucket": bucket, **options}

    if expected == 200:
        response = await namespace["cv_generate_password"](SimpleNamespace(json=body))
        assert "no-store" in response.headers["cache-control"]
        password = json.loads(response.body)["password"]
        assert len(password) == options.get("length", 24)
        assert any(c.islower() for c in password) and any(c.isupper() for c in password)
        assert any(c in string.digits for c in password) is options.get("numbers", True)
        assert any(c in string.punctuation for c in password) is options.get("specials", True)
    else:
        with pytest.raises(namespace["HTTPException"]) as error:
            await namespace["cv_generate_password"](SimpleNamespace(json=body))
        assert error.value.status_code == expected
