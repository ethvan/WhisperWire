import argparse
import asyncio
from pathlib import Path

from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

from proxy.modules.tool_integrity import ToolIntegrity


async def enroll_tools(url: str, server_id: str, pins_file: Path) -> None:
    integrity = ToolIntegrity(pins_file)

    print(f"Connecting to MCP server: {url}")

    async with streamable_http_client(url) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()

            response = await session.list_tools()
            tools = response.tools

            print(f"\nDiscovered {len(tools)} tools.")

            for tool in tools:
                tool_definition = tool.model_dump(
                    by_alias=True,
                    exclude_none=True,
                )

                print(f"Enrolling: {tool.name}")

                integrity.enroll(
                    server_id=server_id,
                    tool=tool_definition,
                )

            print(f"\nSuccessfully enrolled {len(tools)} tools.")
            print(f"Trust store: {pins_file}")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Explicitly enroll MCP tools into the ToolIntegrity trust store."
    )

    parser.add_argument(
        "--url",
        default="http://localhost:9000/mcp",
        help="MCP server URL",
    )

    parser.add_argument(
        "--server-id",
        default="http://mcp-server:9000/mcp",
        help="Canonical server identity used by WhisperWire",
    )

    parser.add_argument(
        "--pins",
        type=Path,
        default=Path("smoke/tool_pins.json"),
        help="Path to the ToolIntegrity trust store",
    )

    args = parser.parse_args()

    asyncio.run(
        enroll_tools(
            url=args.url,
            server_id=args.server_id,
            pins_file=args.pins,
        )
    )


if __name__ == "__main__":
    main()

