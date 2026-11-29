from proxy.config import ProxyConfig
from proxy.modules.registry import ModuleRegistry
from proxy.modules.secret_guard import SecretGuard
from proxy.modules.prompt_shield import PromptShield
from proxy.modules.tool_integrity import ToolIntegrity


def build_module_registry(config: ProxyConfig) -> ModuleRegistry:
    registry = ModuleRegistry()

    registry.register(
        SecretGuard(known_secrets=config.known_secrets)
    )

    registry.register(PromptShield())

    if config.pins_file is not None:
        registry.register(ToolIntegrity(pins_file=config.pins_file))

    return registry
