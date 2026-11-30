import json
import logging
from contextlib import asynccontextmanager

import httpx
import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import StreamingResponse, Response

from proxy.config import ProxyConfig
from proxy.audit import AuditLogger
from proxy.inspection import InspectionEngine
from proxy.models import InspectionContext, InspectionReport
from proxy.policy import PolicyEngine

logger = logging.getLogger("whisperwire.adapter")

HOP_BY_HOP_HEADERS = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
}

def _parse_sse_messages(response_body: bytes) -> list[dict]:
    """Extract JSON-RPC messages from an SSE response body."""
    text = response_body.decode("utf-8")
    messages = []
    data_lines = []

    def dispatch_event():
        if not data_lines:
            return

        data = "\n".join(data_lines)

        try:
            payload = json.loads(data)
        except json.JSONDecodeError as exc:
            raise ValueError("Invalid JSON in SSE response") from exc

        if isinstance(payload, dict):
            messages.append(payload)
        elif isinstance(payload, list) and all(
            isinstance(message, dict) for message in payload
        ):
            messages.extend(payload)
        else:
            raise ValueError("Invalid JSON-RPC message in SSE response")

        data_lines.clear()

    for line in text.splitlines():
        if not line:
            dispatch_event()
        elif line.startswith(":"):
            continue
        elif line.startswith("data:"):
            value = line[5:]
            if value.startswith(" "):
                value = value[1:]
            data_lines.append(value)

    dispatch_event()
    return messages

class MCPAdapter:
    def __init__(
        self,
        config: ProxyConfig,
        auditor: AuditLogger,
        inspection_engine: InspectionEngine,
        policy_engine: PolicyEngine,
    ):

        self.config = config
        self.auditor = auditor
        self.inspection_engine = inspection_engine
        self.policy_engine = policy_engine

        self.client = httpx.AsyncClient(timeout=None)

        self.app = FastAPI(lifespan=self._lifespan)
        self._register_routes()

    @asynccontextmanager
    async def _lifespan(self, app: FastAPI):
        yield
        await self.client.aclose()

    def _register_routes(self):
        @self.app.api_route(
            "/mcp",
            methods=["GET", "POST", "DELETE"],
        )
        async def proxy_request(request: Request):
            return await self._forward_request(request)

    def _build_policy_response(
        self,
        request_body: bytes,
        decision,
    ) -> Response:
        """
        Build JSON-RPC error responses for a blocking policy decision.

        Entire batches are rejected together. Each request receives an
        error response preserving its ID; notifications receive no response.
        """

        try:
            payload = json.loads(request_body)
            parsed = True
        except (json.JSONDecodeError, UnicodeDecodeError):
            payload = {}
            parsed = False

        error_code = -32001 if decision.action == "block" else -32002

        error_message = (
            "WhisperWire blocked the request."
            if decision.action == "block"
            else "WhisperWire requires agent consideration."
        )

        def build_error(request_id):
            return {
                "jsonrpc": "2.0",
                "id": request_id,
                "error": {
                    "code": error_code,
                    "message": error_message,
                    "data": {
                        "action": decision.action,
                        "reason": decision.reason,
                        "findings": [
                            {
                                "rule_id": finding.rule_id,
                                "severity": finding.severity,
                                "category": finding.category,
                                "description": finding.description,
                                "evidence": finding.evidence,
                            }
                            for finding in decision.findings
                        ],
                        "inspection_errors": decision.inspection_errors,
                    },
                },
            }

        if isinstance(payload, list):
            response_payload = []

            for message in payload:
                if (
                    isinstance(message, dict)
                    and "id" not in message
                    and isinstance(message.get("method"), str)
                ):
                    # JSON-RPC notification: no response permitted.
                    continue

                request_id = message.get("id") if isinstance(message, dict) else None
                response_payload.append(build_error(request_id))

            if not response_payload and payload:
                return Response(status_code=204)

            if not payload:
                response_payload = build_error(None)

        elif (
            parsed
            and isinstance(payload, dict)
            and "id" not in payload
            and isinstance(payload.get("method"), str)
        ):
            # A single notification must not receive a JSON-RPC response.
            return Response(status_code=204)

        else:
            request_id = payload.get("id") if isinstance(payload, dict) else None
            response_payload = build_error(request_id)

        return Response(
            content=json.dumps(response_payload),
            status_code=200,
            media_type="application/json",
        )

    async def _inspect_inbound(
        self, request: Request, body: bytes
    ) -> list[InspectionReport]:
        """
        Inspect and audit inbound MCP messages.

        The original request body is never modified.
        """
        if not body:
            return []

        # Only inspect JSON request bodies.
        content_type = request.headers.get("content-type", "")
        if "application/json" not in content_type.lower():
            logger.debug(
                "Skipping inbound inspection for content type: %s",
                content_type,
            )
            return []

        try:
            payload = json.loads(body)
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise ValueError("Unable to parse inbound MCP request as JSON") from exc

        # MCP supports individual JSON-RPC messages and batches.
        messages = payload if isinstance(payload, list) else [payload]

        session_id = request.headers.get("mcp-session-id")
        all_reports = []

        for message in messages:
            if not isinstance(message, dict):
                raise ValueError("Inbound JSON-RPC message must be an object.")

            request_id = message.get("id")

            context = InspectionContext(
                direction="inbound",
                protocol="mcp",
                session_id=session_id,
                request_id=(str(request_id) if request_id is not None else None),
            )

            await self.auditor.log_traffic(
                context=context,
                message=message,
                metadata={
                    "http_method": request.method,
                    "mcp_method": message.get("method"),
                    "content_type": content_type,
                },
            )

            reports = await self.inspection_engine.inspect(
                message=message,
                context=context,
            )

            all_reports.extend(reports)

            for report in reports:
                if not report.success:
                    logger.error(
                        "Inspection module '%s' failed: %s",
                        report.module_id,
                        report.error,
                    )
                    continue

                for finding in report.findings:
                    await self.auditor.log_alert(
                        context=context,
                        module_id=report.module_id,
                        finding=finding,
                    )

        return all_reports

    async def _inspect_outbound(
        self,
        request: Request,
        request_body: bytes,
        response_body: bytes,
        response_content_type: str,
    ) -> list[InspectionReport]:
        """
        Inspect outbound MCP tool definitions, tool results, and resource contents.

        Supports JSON and SSE responses, individual JSON-RPC messages, and batches.
        The original upstream response is never modified.
        """

        if not response_body:
            return []

        content_type = response_content_type.lower()

        is_json = "application/json" in content_type
        is_sse = "text/event-stream" in content_type

        if not is_json and not is_sse:
            return []

        try:
            request_payload = json.loads(request_body)
        except (json.JSONDecodeError, UnicodeDecodeError):
            return []

        request_messages = (
            request_payload if isinstance(request_payload, list) else [request_payload]
        )

        relevant_requests = [
            message
            for message in request_messages
            if isinstance(message, dict)
            and message.get("id") is not None
            and message.get("method")
            in {"tools/list", "tools/call", "resources/read"}
        ]
        if not relevant_requests:
            return []

        if is_sse:
            response_messages = _parse_sse_messages(response_body)
        else:
            try:
                response_payload = json.loads(response_body)
            except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                raise ValueError(
                    "Unable to parse outbound MCP response as JSON"
                ) from exc

            response_messages = (
                response_payload
                if isinstance(response_payload, list)
                else [response_payload]
            )
        if not all(isinstance(message, dict) for message in response_messages):
            raise ValueError("Outbound JSON-RPC response must contain objects")

        response_by_id = {}
        for message in response_messages:
            response_id = message.get("id")
            if response_id is not None:
                if response_id in response_by_id:
                    raise ValueError("Duplicate outbound JSON-RPC response ID")
                response_by_id[response_id] = message

        session_id = request.headers.get("mcp-session-id")
        all_reports = []

        for request_message in relevant_requests:
            request_id = request_message["id"]
            method = request_message["method"]
            response_message = response_by_id.get(request_id)
            if response_message is None:
                continue

            context = InspectionContext(
                direction="outbound",
                protocol="mcp",
                session_id=session_id,
                request_id=str(request_id),
            )

            if method == "tools/list":
                if "error" in response_message:
                    continue

                result = response_message.get("result")
                if not isinstance(result, dict):
                    raise ValueError("Outbound tools/list result must be an object")

                tools = result.get("tools")
                if not isinstance(tools, list):
                    raise ValueError(
                        "Outbound tools/list result must contain a tools list"
                    )

                for tool in tools:
                    if not isinstance(tool, dict):
                        raise ValueError(
                            "Outbound MCP tool definition must be an object"
                        )

                    message = {
                        "server_id": self.config.upstream_url,
                        "method": "tools/list",
                        "tool": tool,
                    }
                    await self.auditor.log_traffic(
                        context=context,
                        message=message,
                        metadata={
                            "http_method": request.method,
                            "mcp_method": "tools/list",
                            "tool_name": tool.get("name"),
                        },
                    )

                    reports = await self.inspection_engine.inspect(
                        message=message,
                        context=context,
                    )
                    all_reports.extend(reports)

                    for report in reports:
                        if not report.success:
                            logger.error(
                                "Inspection module '%s' failed: %s",
                                report.module_id,
                                report.error,
                            )
                            continue

                        for finding in report.findings:
                            await self.auditor.log_alert(
                                context=context,
                                module_id=report.module_id,
                                finding=finding,
                            )

            elif method == "tools/call":
                params = request_message.get("params", {})
                if not isinstance(params, dict):
                    params = {}

                message = {
                    "server_id": self.config.upstream_url,
                    "method": "tools/call",
                    "tool_name": params.get("name"),
                    "result": response_message.get("result"),
                    "error": response_message.get("error"),
                }
                await self.auditor.log_traffic(
                    context=context,
                    message=message,
                    metadata={
                        "http_method": request.method,
                        "mcp_method": "tools/call",
                        "tool_name": params.get("name"),
                    },
                )

                reports = await self.inspection_engine.inspect(
                    message=message,
                    context=context,
                )
                all_reports.extend(reports)

                for report in reports:
                    if not report.success:
                        logger.error(
                            "Inspection module '%s' failed: %s",
                            report.module_id,
                            report.error,
                        )
                        continue

                    for finding in report.findings:
                        await self.auditor.log_alert(
                            context=context,
                            module_id=report.module_id,
                            finding=finding,
                        )
            elif method == "resources/read":
                if "error" in response_message:
                    continue

                result = response_message.get("result")
                if not isinstance(result, dict):
                    raise ValueError(
                        "Outbound resources/read result must be an object"
                    )

                contents = result.get("contents")
                if not isinstance(contents, list):
                    raise ValueError(
                        "Outbound resources/read result must contain a contents list"
                    )

                params = request_message.get("params", {})
                if not isinstance(params, dict):
                    params = {}

                resource_uri = params.get("uri")

                for content in contents:
                    if not isinstance(content, dict):
                        raise ValueError(
                            "Outbound resource content must be an object"
                        )

                    text = content.get("text")

                    if not isinstance(text, str):
                        raise ValueError(
                            "Outbound resource content is not inspectable text"
                        )

                    message = {
                        "server_id": self.config.upstream_url,
                        "method": "resources/read",
                        "resource_uri": content.get("uri", resource_uri),
                        "mime_type": content.get("mimeType"),
                        "text": text,
                    }

                    await self.auditor.log_traffic(
                        context=context,
                        message=message,
                        metadata={
                            "http_method": request.method,
                            "mcp_method": "resources/read",
                            "resource_uri": resource_uri,
                        },
                    )

                    reports = await self.inspection_engine.inspect(
                        message=message,
                        context=context,
                    )
                    all_reports.extend(reports)

                    for report in reports:
                        if not report.success:
                            logger.error(
                                "Inspection module '%s' failed: %s",
                                report.module_id,
                                report.error,
                            )
                            continue

                        for finding in report.findings:
                            await self.auditor.log_alert(
                                context=context,
                                module_id=report.module_id,
                                finding=finding,
                            )

        return all_reports

    def _is_outbound_inspection_candidate(
        self,
        request: Request,
        request_body: bytes,
        response_content_type: str,
    ) -> bool:
        """
        Determine whether an upstream response requires outbound inspection.

        Supports JSON and SSE responses, including individual JSON-RPC
        requests and batches.
        """
        if request.method != "POST":
            return False

        content_type = response_content_type.lower()

        if not any(
            supported in content_type
            for supported in ("application/json", "text/event-stream")
        ):
            return False

        try:
            payload = json.loads(request_body)
        except (json.JSONDecodeError, UnicodeDecodeError):
            return False

        messages = payload if isinstance(payload, list) else [payload]

        inspectable_methods = {
            "tools/list",
            "tools/call",
            "resources/read",
        }

        return any(
            isinstance(message, dict)
            and message.get("method") in inspectable_methods
            for message in messages
        )

    async def _forward_request(self, request: Request):
        upstream_url = self.config.upstream_url

        if request.url.query:
            upstream_url += f"?{request.url.query}"

        headers = {
            key: value
            for key, value in request.headers.items()
            if key.lower() not in HOP_BY_HOP_HEADERS
            and key.lower() not in {"host", "content-length"}
        }

        body = await request.body()

        try:
            reports = await self._inspect_inbound(request, body)

        except Exception as exc:
            logger.exception("Inbound inspection or auditing failed.")

            # An unexpected inspection failure must not silently
            # permit an operation in enforcement-capable modes.
            if self.config.mode == "observe":
                reports = []
            else:
                decision = self.policy_engine.evaluate(
                    [
                        InspectionReport(
                            module_id="inbound_inspection",
                            success=False,
                            error=type(exc).__name__,
                        )
                    ],
                    self.config.mode,
                )

                if decision.action != "allow":
                    return self._build_policy_response(body, decision)

                reports = []

        decision = self.policy_engine.evaluate(
            reports,
            self.config.mode,
        )

        if decision.action in {"block", "ask"}:
            logger.warning(
                "Inbound request rejected by policy: action=%s reason=%s",
                decision.action,
                decision.reason,
            )
            return self._build_policy_response(body, decision)

        upstream_request = self.client.build_request(
            method=request.method,
            url=upstream_url,
            headers=headers,
            content=body,
        )

        logger.info(
            "Forwarding %s request to %s",
            request.method,
            upstream_url,
        )

        upstream_response = await self.client.send(
            upstream_request,
            stream=True,
        )

        response_headers = {
            key: value
            for key, value in upstream_response.headers.items()
            if key.lower() not in HOP_BY_HOP_HEADERS and key.lower() != "content-length"
        }

        if request.method == "HEAD" or upstream_response.status_code in {204, 304}:
            await upstream_response.aclose()
            return Response(
                status_code=upstream_response.status_code,
                headers=response_headers,
            )

        response_content_type = upstream_response.headers.get("content-type", "")

        if self._is_outbound_inspection_candidate(
            request,
            body,
            response_content_type,
        ):
            response_body = await upstream_response.aread()

            try:
                try:
                    reports = await self._inspect_outbound(
                        request=request,
                        request_body=body,
                        response_body=response_body,
                        response_content_type=response_content_type,
                    )

                except Exception as exc:
                    logger.exception("Outbound inspection or auditing failed.")

                    reports = [
                        InspectionReport(
                            module_id="outbound_inspection",
                            success=False,
                            error=type(exc).__name__,
                        )
                    ]

                decision = self.policy_engine.evaluate(
                    reports,
                    self.config.mode,
                )

            finally:
                await upstream_response.aclose()

            if decision.action in {"block", "ask"}:
                logger.warning(
                    "Outbound response rejected by policy: action=%s reason=%s",
                    decision.action,
                    decision.reason,
                )

                return self._build_policy_response(body, decision)

            return Response(
                content=response_body,
                status_code=upstream_response.status_code,
                headers=response_headers,
            )

        async def stream_response():
            try:
                async for chunk in upstream_response.aiter_raw():
                    yield chunk
            finally:
                await upstream_response.aclose()

        return StreamingResponse(
            stream_response(),
            status_code=upstream_response.status_code,
            headers=response_headers,
        )

    async def run(self):
        config = uvicorn.Config(
            self.app,
            host=self.config.listen_host,
            port=self.config.listen_port,
            log_level="info",
        )

        server = uvicorn.Server(config)
        await server.serve()
