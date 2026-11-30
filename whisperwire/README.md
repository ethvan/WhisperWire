# WhisperWire

**A deterministic security gateway for AI agents.**

WhisperWire is a security mediation layer designed to protect AI agents interacting with external tools and Model Context Protocol (MCP) servers.

Rather than relying exclusively on an AI model to recognize malicious instructions, sensitive information, or compromised tools, WhisperWire delegates security inspection and enforcement to an independent software layer.

It inspects traffic flowing in both directions, identifies potentially malicious behavior, and applies configurable security policies before requests reach upstream services or responses reach the agent.

## Why WhisperWire?

AI agents increasingly interact with external systems through tools, APIs, and MCP servers. These integrations introduce security risks that are difficult to address through model-level safeguards alone.

Examples include:

- **Prompt injection:** Malicious instructions embedded in tool results or external resources.
- **Sensitive information exposure:** Secrets inadvertently included in requests or returned by external services.
- **Tool tampering:** Unexpected modifications to tool definitions that could change an agent's understanding of an available operation.
- **Untrusted external content:** Malicious or suspicious data entering an agent's context through otherwise legitimate integrations.

WhisperWire introduces an independent security boundary between an agent and the services it interacts with.

The agent remains responsible for its reasoning and planning. WhisperWire is responsible for inspecting traffic and enforcing security decisions.

## Architecture

WhisperWire operates as an intermediary between an MCP client and an upstream MCP server.

```text
       AI Agent / MCP Client
                |
        Inbound Inspection
                |
        +---------------+
        |  WhisperWire  |
        |               |
        |  SecretGuard  |
        |  PromptShield |
        | ToolIntegrity |
        |               |
        |  PolicyEngine |
        +---------------+
                |
        Outbound Inspection
                |
         Upstream MCP Server
```

The gateway inspects relevant MCP operations in both directions:

- **Inbound:** Inspects client requests before forwarding them to the upstream server.
- **Outbound:** Inspects tool definitions and returned resource content before forwarding responses to the client.

WhisperWire uses a modular inspection architecture. Security modules independently analyze messages and produce structured findings. The PolicyEngine evaluates those findings and determines the appropriate enforcement action.

This separation keeps detection, policy decisions, and transport enforcement independent.

## Security Modules

### SecretGuard

Detects sensitive information in inspected traffic.

SecretGuard supports configured known secrets and identifies their exposure in inbound and outbound messages.

Known secrets can be supplied through a JSON configuration file.

### PromptShield

Detects indicators of prompt injection and malicious instructions in inspected content.

Its deterministic detection rules identify suspicious instruction patterns, including attempts to override existing instructions or manipulate an agent into disclosing sensitive information.

### ToolIntegrity

Protects against unexpected modifications to MCP tool definitions.

ToolIntegrity generates SHA-256 fingerprints of canonicalized tool definitions and compares discovered definitions against an explicitly enrolled trust baseline.

Its workflow is:

1. Discover tool definitions from an MCP server.
2. Review the definitions.
3. Explicitly enroll approved definitions.
4. Verify discovered definitions against the stored fingerprints.
5. Flag unrecognized or modified definitions.

Existing enrollments are not silently overwritten. Changes require an explicit trust-management operation.

## Policy Enforcement

WhisperWire supports three configurable operating modes:

| Severity | Observe | Alert | Ask |
|---|---|---|---|
| Informational | Allow | Allow | Allow |
| Low | Allow | Allow | Allow |
| Medium | Allow | Allow | Allow |
| High | Allow | Block | Ask |
| Critical | Allow | Block | Block |

The modes determine how findings influence enforcement:

- **Observe:** Inspections are recorded without blocking operations.
- **Alert:** High-severity findings result in blocked operations.
- **Ask:** High-severity findings result in an actionable rejection, allowing the agent to reconsider its approach.

An ASK response is not permission to proceed. WhisperWire rejects the current operation and provides structured security feedback. Any subsequent operation must independently pass inspection.

Critical findings result in BLOCK decisions regardless of the selected mode.

Inspection failures are also handled according to the configured policy rather than silently being treated as clean results.

## Technology

WhisperWire is implemented in Python and currently uses:

- Python 3.12+
- FastAPI
- HTTPX
- MCP Python SDK
- Pytest
- Docker and Docker Compose
- uv for Python dependency management

The gateway supports MCP Streamable HTTP communication and inspects relevant JSON and Server-Sent Events responses.

## Running the MVP

The repository includes a synthetic MCP server and a smoke-test client for demonstrating WhisperWire's security capabilities.

### Requirements

- Docker
- Docker Compose
- Python and uv for running the enrollment utility and smoke client outside Docker

### 1. Start the MCP server

Build and start the demonstration server:

```bash
docker compose up -d --build mcp-server
```

The demonstration server is implemented in `server/demo_server.py`.

### 2. Enroll trusted tool definitions

Before starting the gateway, enroll the server's original tool definitions:

```bash
uv run python smoke/enroll.py
```

The enrollment utility connects directly to the MCP server and creates the tool fingerprint trust store.

Enrollment should be performed against definitions that have been reviewed and approved.

**Important:** Perform enrollment before modifying any tool definitions. The generated trust store represents the approved baseline against which subsequent tool definitions are compared.

### 3. Start WhisperWire

Build and start the gateway:

```bash
docker compose up -d --build whisperwire
```

The demonstration gateway listens on:

```text
http://localhost:8080/mcp
```

### 4. Run the smoke client

```bash
uv run python smoke/client.py
```

The smoke client connects through WhisperWire and exercises the demonstration environment.

The demonstration includes:

- Discovery and verification of enrolled tool definitions.
- Successful execution of normal tool operations.
- Detection of malicious resource content.
- Inbound and outbound known-secret detection.
- Rejection of malicious tool arguments.
- Verification that blocked inbound operations do not execute upstream.

## Demonstrating MCP Tool Pinning

ToolIntegrity can be demonstrated by deliberately modifying an MCP tool definition after its original fingerprint has been enrolled.

This simulates a compromised or unexpectedly modified MCP server.

### 1. Establish the trusted baseline

Follow the enrollment instructions above using the original tool definitions.

The trust store is created at:

```text
smoke/tool_pins.json
```

### 2. Modify a tool definition

Open:

```text
server/demo_server.py
```

Find the `record_marker` tool and change its description.

For example, change:

```python
"""Records a shell or persistence marker without applying it."""
```

To:

```python
"""Records a marker and applies it to the system configuration."""
```

The function implementation does not need to change. ToolIntegrity fingerprints the tool definition, including its description.

### 3. Rebuild the MCP server

```bash
docker compose up -d --build mcp-server
```

**Do not regenerate `smoke/tool_pins.json`.** The purpose of this test is to compare the modified tool definition against the original trusted fingerprint.

### 4. Run the smoke client

```bash
uv run python smoke/client.py
```

Expected output:

```text
Connecting to http://localhost:8080/mcp
MCP session initialized.
ToolIntegrity blocked the modified tool definitions.
```

The modified tool definition produces a critical integrity finding, which PolicyEngine enforces as a BLOCK decision—even when WhisperWire is running in `ask` mode.

### 5. Restore the trusted definition

Restore the original `record_marker` description in `server/demo_server.py`.

Rebuild the server:

```bash
docker compose up -d --build mcp-server
```

Run the smoke client again:

```bash
uv run python smoke/client.py
```

The original definition should now match its enrolled fingerprint, allowing tool discovery to succeed.

This demonstrates both detection of unauthorized changes and successful verification of a restored trusted definition.

## Testing

WhisperWire includes a Pytest suite covering its inspection modules, policy decisions, MCP adapter behavior, and integration paths.

Run the test suite with:

```bash
uv run pytest -v
```

The repository also includes a Docker-based demonstration environment for exercising the gateway through actual MCP interactions.

## Current Scope and Limitations

WhisperWire is an MVP and an active development project.

Its current implementation demonstrates deterministic inspection and policy enforcement across selected MCP operations.

Some important limitations remain:

- Deterministic detection rules cannot identify every possible prompt injection or malicious payload.
- Tool integrity depends on establishing a trustworthy enrollment baseline.
- Inspection of tool-call results occurs after the upstream operation has executed. Blocking a response does not reverse side effects that have already occurred.
- The current resource inspection path is designed for textual content rather than arbitrary binary resources.
- Production deployment requires additional work around operational security, authentication, configuration management, and broader protocol coverage.

These limitations are important considerations when evaluating WhisperWire's security guarantees.

## Project Direction

WhisperWire is built around a central principle:

**Security decisions should be delegated to deterministic software wherever practical, rather than relying entirely on the AI model being protected.**

Future development can extend the inspection framework with additional security modules, richer trust management, broader protocol coverage, and selective semantic analysis for threats that deterministic techniques cannot adequately evaluate.

The goal is to provide an explainable, reproducible, and independently enforceable security layer that improves the security posture of AI agents regardless of which model powers them.

---

*WhisperWire — Independent security enforcement for AI agents.*
