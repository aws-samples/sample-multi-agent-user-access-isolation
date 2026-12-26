"""Calls the sub-agents through the internal gateway, always as the signed-in user."""
import base64
import json
import os
import urllib3
from dataclasses import dataclass

import boto3

REGION = os.environ.get("AWS_REGION", "us-east-1")
MCP_VERSION = "2025-11-25"
ACCESS_TOKEN = "urn:ietf:params:oauth:token-type:access_token"
_http = urllib3.PoolManager(timeout=urllib3.Timeout(connect=5, read=240), retries=False)
_identity = boto3.client("bedrock-agentcore", region_name=REGION)
POLICY_SESSION_HEADER = "x-amzn-bedrock-agentcore-policy-session-id"
_sessions: dict[str, str] = {}  # user -> gateway session. The gateway also checks that a session belongs to the user.


class Denied(Exception):
    """The gateway refused the call."""

    @property
    def too_often(self) -> bool:
        return "repeat_" in str(self)  # the gateway names the policy that denied


class SessionLost(Exception):
    """The gateway session expired, or a sub-agent behind it was recycled."""


def claims(token: str) -> dict:
    """Reads a token without verifying it. Verify it first with SubAgents.on_behalf_of."""
    part = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


@dataclass
class SubAgents:
    token: str
    conversation: str  # the gateway counts repeated questions per user and conversation

    @classmethod
    def on_behalf_of(cls, user_token: str, conversation: str) -> "SubAgents":
        """Swap the user's token for one that names the user and this agent, and is valid only for the sub-agents.

        AgentCore Identity verifies the token first, so a forged one fails here.
        """
        workload_token = _identity.get_workload_access_token_for_jwt(workloadName=os.environ["WORKLOAD_NAME"], userToken=user_token)["workloadAccessToken"]
        issued = _identity.get_resource_oauth2_token(
            workloadIdentityToken=workload_token,
            resourceCredentialProviderName=os.environ["DELEGATION_PROVIDER"],
            oauth2Flow="ON_BEHALF_OF_TOKEN_EXCHANGE",
            scopes=[],
            audiences=[os.environ["SUB_AGENT_AUDIENCE"]],
            customParameters={"subject_token_type": ACCESS_TOKEN},
        )
        return cls(issued["accessToken"], conversation)

    def _rpc(self, method: str, params: dict) -> dict:
        user = claims(self.token)["sub"]
        for attempt in range(2):
            if user not in _sessions:
                start = {"protocolVersion": MCP_VERSION, "capabilities": {}, "clientInfo": {"name": "main-agent", "version": "1.0"}}
                self._post("initialize", start)
                self._post("notifications/initialized", {}, notify=True)
            try:
                return self._post(method, params)
            except SessionLost:
                _sessions.pop(user, None)
                if attempt:
                    raise
        raise AssertionError("unreachable")

    def _post(self, method: str, params: dict, notify: bool = False) -> dict:
        user = claims(self.token)["sub"]
        reply = _http.request(
            "POST",
            os.environ["SUB_AGENT_GATEWAY_URL"],
            body=json.dumps({"jsonrpc": "2.0", "method": method, "params": params, **({} if notify else {"id": 1})}).encode(),
            headers={
                "Connection": "close",  # one left idle between two questions gets reset by the far end
                "Authorization": f"Bearer {self.token}",
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
                "MCP-Protocol-Version": MCP_VERSION,
                POLICY_SESSION_HEADER: self.conversation,
                **({"Mcp-Session-Id": _sessions[user]} if user in _sessions else {}),
            },
        )
        text = reply.data.decode()
        if reply.headers.get("content-type", "").startswith("text/event-stream"):
            text = next(line[6:] for line in text.splitlines() if line.startswith("data: "))
        if reply.status in (401, 403):
            raise Denied(f"HTTP {reply.status}")
        if reply.status == 404 or (reply.status == 400 and "session" in text.lower()):
            raise SessionLost(text[:200])
        if notify and reply.status in (200, 202):
            return {}
        if reply.status != 200:
            raise RuntimeError(f"gateway returned HTTP {reply.status}: {text[:300]}")
        if method == "initialize":
            _sessions[user] = reply.headers["Mcp-Session-Id"]
        body = json.loads(text)
        if "error" in body:
            message = str(body["error"].get("message", ""))
            if "session" in message.lower():
                raise SessionLost(message[:200])
            if "denied" in message.lower() or "not authorized" in message.lower():
                raise Denied(message[:300])
            raise RuntimeError(f"gateway error {body['error'].get('code')}: {message[:300]}")
        return body["result"]

    def allowed_tools(self) -> list[str]:
        return [t["name"] for t in self._rpc("tools/list", {})["tools"]]

    def call(self, tool: str, arguments: dict) -> dict:
        """Returns the envelope {status, content, trace} that the interceptor let through."""
        result = self._rpc("tools/call", {"name": tool, "arguments": {k: v for k, v in arguments.items() if v}})
        text = result["content"][0]["text"]
        if result.get("isError"):
            if "denied" in text.lower():
                raise Denied(text[:300])
            raise RuntimeError(f"tool error: {text[:300]}")
        return json.loads(text)
