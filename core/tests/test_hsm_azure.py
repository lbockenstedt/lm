"""Provider contract and custody checks without optional SDKs or network access."""
import sys
from types import ModuleType, SimpleNamespace

import pytest

from security import hsm

KEY_ID = "https://example.vault.azure.net/keys/custody/" + "1" * 32


@pytest.fixture
def sdk(monkeypatch):
    """Provide strict fake SDK surfaces; no metadata endpoint can be contacted."""
    calls = []
    key = SimpleNamespace(id=KEY_ID, key_type="RSA-HSM", key=SimpleNamespace(n=b"x" * 384),
                          properties=SimpleNamespace(enabled=True, exportable=False, release_policy=None))

    class Credential:
        """Only managed identity is available; no developer credential fallback."""

        def __init__(self, *, client_id, **kwargs):
            """Record the selected identity without authenticating it."""
            assert kwargs == {"connection_timeout": 5, "read_timeout": 10, "retry_total": 1}
            calls.append(("identity", client_id))

        def close(self):
            """Record resource cleanup."""
            calls.append(("close-identity",))

    class Client:
        """Metadata/crypto fake matching the operations this adapter may use."""

        def __init__(self, target, credential, **kwargs):
            """Require bounded network settings and no TLS/challenge bypass."""
            assert kwargs == {"connection_timeout": 5, "read_timeout": 10, "retry_total": 1}
            calls.append(("client", target))

        def __enter__(self):
            """Open the metadata client context."""
            return self

        def __exit__(self, *args):
            """No real transport is present."""

        def get_key(self, name, version):
            """Return metadata for exactly the requested version."""
            assert name == "custody" and version == "1" * 32
            return key

        def wrap_key(self, algorithm, value):
            """Return the SDK's documented wrapped-result shape."""
            assert algorithm == "RSA-OAEP-256"
            return SimpleNamespace(encrypted_key=b"wrapped:" + value)

        def unwrap_key(self, algorithm, value):
            """Return the SDK's documented unwrapped-result shape."""
            assert algorithm == "RSA-OAEP-256"
            return SimpleNamespace(key=value.removeprefix(b"wrapped:"))

        def close(self):
            """Record transport cleanup."""
            calls.append(("close-client",))

    for name in ("azure", "azure.identity", "azure.keyvault", "azure.keyvault.keys",
                 "azure.keyvault.keys.crypto"):
        module = ModuleType(name)
        module.__path__ = []
        monkeypatch.setitem(sys.modules, name, module)
    sys.modules["azure.identity"].ManagedIdentityCredential = Credential
    sys.modules["azure.keyvault.keys"].KeyClient = Client
    sys.modules["azure.keyvault.keys.crypto"].CryptographyClient = Client
    sys.modules["azure.keyvault.keys.crypto"].KeyWrapAlgorithm = SimpleNamespace(rsa_oaep_256="RSA-OAEP-256")
    return key, calls


def test_azure_adapter_uses_hardware_metadata_and_managed_identity(sdk, monkeypatch):
    """Wrap/unwrap do not call secret retrieval or accept developer credentials."""
    monkeypatch.setenv("LM_HSM_CLIENT_ID", "configured-identity")
    client = hsm.AzureKeyWrapper(KEY_ID)
    assert client.unwrap(client.wrap(b"disposable payload")) == b"disposable payload"
    client.close()
    assert ("identity", "configured-identity") in sdk[1]
    assert ("close-identity",) in sdk[1]


@pytest.mark.parametrize("damage", ["software", "exportable", "release", "disabled", "weak", "wrong-version"])
def test_azure_adapter_rejects_wrong_key_custody(sdk, damage):
    """A successful metadata request is not enough to claim HSM custody."""
    key, calls = sdk
    if damage == "software":
        key.key_type = "RSA"
    elif damage == "exportable":
        key.properties.exportable = True
    elif damage == "release":
        key.properties.release_policy = object()
    elif damage == "disabled":
        key.properties.enabled = False
    elif damage == "weak":
        key.key.n = b"x" * 256
    else:
        key.id = KEY_ID[:-1] + "2"
    with pytest.raises(hsm.HSMError, match="non-exportable RSA-HSM"):
        hsm.AzureKeyWrapper(KEY_ID)
    assert ("close-identity",) in calls


def test_missing_sdk_is_explicit_not_a_raw_key_fallback(monkeypatch):
    """Optional dependency absence must refuse HSM startup, not weaken it."""
    monkeypatch.setitem(sys.modules, "azure.identity", None)
    with pytest.raises(hsm.HSMError, match="requirements-hsm"):
        hsm.AzureKeyWrapper(KEY_ID)
