from pathlib import Path

from proxy.config import ProxyConfig
from proxy.modules.setup import build_module_registry
from proxy.modules.secret_guard import SecretGuard
from proxy.modules.prompt_shield import PromptShield
from proxy.modules.tool_integrity import ToolIntegrity

def make_config(
    pins_file: Path | None = None,
    known_secrets: set[str] | None = None,
) -> ProxyConfig:
    return ProxyConfig(
        listen_host="127.0.0.1",
        listen_port=8080,
        upstream_url="http://localhost:9000/mcp",
        mode="ask",
        log_dir=Path("./logs"),
        rules_file=None,
        pins_file=pins_file,
        log_bodies=False,
        known_secrets=known_secrets or set(),
    )

def test_registers_all_modules_when_pins_configured(tmp_path):
    config = make_config(
        pins_file=tmp_path / "pins.json",
    )

    registry = build_module_registry(config)

    modules = registry.get_all()

    assert len(modules) == 3
    assert any(isinstance(module, SecretGuard) for module in modules)
    assert any(isinstance(module, PromptShield) for module in modules)
    assert any(isinstance(module, ToolIntegrity) for module in modules)

def test_omits_tool_integrity_without_pins_file():
    config = make_config()

    registry = build_module_registry(config)

    modules = registry.get_all()

    assert len(modules) == 2
    assert not any(isinstance(module, ToolIntegrity) for module in modules)
    assert any(isinstance(module, SecretGuard) for module in modules)
    assert any(isinstance(module, PromptShield) for module in modules)

def test_passes_known_secrets_to_secret_guard():
    secrets = {
        "CANARY_SECRET_ALPHA",
        "CANARY_SECRET_BETA",
    }

    config = make_config(known_secrets=secrets)

    registry = build_module_registry(config)

    secret_guard = next(
        module
        for module in registry.get_all()
        if isinstance(module, SecretGuard)
    )

    assert secret_guard.known_secrets == frozenset(secrets)
