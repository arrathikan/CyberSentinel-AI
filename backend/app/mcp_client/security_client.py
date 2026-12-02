"""Bounded stdio MCP client for the local CyberSentinel server."""

import argparse
import asyncio
import json
import os
import sys
from contextlib import asynccontextmanager
from typing import Any, Mapping

from jsonschema import Draft202012Validator, FormatChecker
from mcp import Client
from mcp.client.stdio import StdioServerParameters

from backend.app.ml.inference import ROOT

ENVIRONMENT_KEYS = ("SECURITY_MCP_DATABASE_URL", "SECURITY_MCP_SCOPES", "DRIFT_SOURCE")


class SecurityClientError(RuntimeError):
    """Safe error suitable for an operator-facing CLI."""


@asynccontextmanager
async def connect_security_tools(
    *, timeout: float = 10, environment: Mapping[str, str] | None = None
):
    source = os.environ if environment is None else environment
    config = StdioServerParameters(
        command=sys.executable,
        args=["-m", "backend.mcp_servers.server"],
        cwd=ROOT,
        env={key: source[key] for key in ENVIRONMENT_KEYS if key in source},
    )
    async with Client(config, read_timeout_seconds=timeout) as client:
        yield client


async def discover_tools(client: Client):
    return list((await client.list_tools()).tools)


async def call_tool(
    client: Client, name: str, arguments: dict[str, Any] | None = None
) -> dict:
    arguments = {} if arguments is None else arguments
    tools = {tool.name: tool for tool in await discover_tools(client)}
    if name not in tools:
        raise SecurityClientError("Unknown security tool.")
    tool = tools[name]
    schema = {**tool.input_schema, "additionalProperties": False}
    if not Draft202012Validator(schema, format_checker=FormatChecker()).is_valid(
        arguments
    ):
        raise SecurityClientError("Invalid security tool arguments.")
    try:
        result = await client.call_tool(name, arguments)
    except Exception:
        raise SecurityClientError(
            "Security tool request failed or timed out."
        ) from None
    data = result.structured_content
    if result.is_error or not isinstance(data, dict):
        raise SecurityClientError(
            "Security tool returned an error or malformed response."
        )
    if tool.output_schema and not Draft202012Validator(tool.output_schema).is_valid(
        data
    ):
        raise SecurityClientError(
            "Security tool returned a response outside its schema."
        )
    return data["result"] if set(data) == {"result"} else data


async def demonstrate(incident_id: int | None):
    async with connect_security_tools() as client:
        output = {
            "protocol_version": client.protocol_version,
            "tools": [tool.name for tool in await discover_tools(client)],
            "model": await call_tool(client, "get_model_info"),
        }
        if incident_id is not None:
            arguments = {"incident_id": incident_id}
            output["incident"] = await call_tool(client, "get_incident", arguments)
            output["alerts"] = await call_tool(
                client, "list_incident_alerts", arguments
            )
            output["timeline"] = await call_tool(
                client, "get_incident_timeline", arguments
            )
            output["evidence"] = await call_tool(
                client, "get_incident_evidence", arguments
            )
        print(json.dumps(output, indent=2))


def main():
    parser = argparse.ArgumentParser(
        description="Discover and call local read-only MCP tools"
    )
    parser.add_argument("--incident-id", type=int)
    try:
        asyncio.run(demonstrate(parser.parse_args().incident_id))
    except ExceptionGroup as exc:
        parser.exit(1, f"MCP connection failed ({type(exc).__name__}).\n")
    except SecurityClientError as exc:
        parser.exit(1, f"{exc}\n")


if __name__ == "__main__":
    main()
