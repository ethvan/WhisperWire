import logging

# == whisperWire libs == #
from proxy.config import ProxyConfig
from proxy.modules.setup import build_module_registry
from proxy.adapters.mcp_adapter import MCPAdapter
from proxy.audit import AuditLogger
from proxy.inspection import InspectionEngine
from proxy.policy import PolicyEngine

logger = logging.getLogger("whisperwire")


async def run_proxy(config: ProxyConfig):
    """
    Assemble and start the whisperWire application.
    """

    logger.info("Initializing whisperWire...")

    # Initialize shared components
    auditor = AuditLogger(config)

    # Register modules
    registry = build_module_registry(config)
    inspection_engine = InspectionEngine(registry)
    policy_engine = PolicyEngine()

    # Initialize MCP adapter with shared dependencies
    adapter = MCPAdapter(
        config=config,
        auditor=auditor,
        inspection_engine=inspection_engine,
        policy_engine=policy_engine,
    )

    logger.info("Starting MCP adapter...")

    await adapter.run()
