"""Gives an MCP server on AgentCore Runtime its own IAM identity (IAM for agents).

AgentCore sends the identity context in a header of every request. BedrockAgentCoreApp turns it
into credentials, but an MCP server brings its own web app, so this middleware takes the same steps.
The SDK has no public function for that. Keep its version pinned, and check these three calls when you upgrade.
"""
import asyncio
from typing import Callable

import uvicorn
from bedrock_agentcore.runtime import workload_identity_credentials as sdk
from bedrock_agentcore.runtime.models import SESSION_HEADER, WARMUP_TYPE_HEADER
from starlette.datastructures import Headers
from starlette.responses import Response


class WithAgentIdentity:
    def __init__(self, app, warm_up: Callable[[], None] | None = None) -> None:
        self.app, self.warm_up = app, warm_up

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] == "http":
            headers = Headers(scope=scope)
            if scope["path"] == "/warmup" and self.warm_up:  # called by AgentCore while it builds a version, never by a user
                if headers.get(WARMUP_TYPE_HEADER) == "disk":
                    await asyncio.to_thread(self.warm_up)
                return await Response()(scope, receive, send)
            sdk._capture_workload_identity_context(sdk._read_workload_identity_context(headers), headers.get(SESSION_HEADER))
            await sdk._aprepare_workload_identity_credentials()  # raises, so the request fails, when there is no identity
        await self.app(scope, receive, send)


def serve(mcp, warm_up: Callable[[], None] | None = None) -> None:
    app = mcp.streamable_http_app(stateless_http=True, json_response=True, host="0.0.0.0")
    uvicorn.run(WithAgentIdentity(app, warm_up), host="0.0.0.0", port=8000)
