"""Calls the deployed system. Shared by the web backend and by the attack matrix."""
import base64
import json
import os
import time
from functools import lru_cache

import boto3
import urllib3
from botocore.config import Config
from botocore.exceptions import ClientError

REGION = "us-east-1"
GATES = ["guardrail", "authz", "contract", "box", "dlp", "semantic"]
SESSION_HEADER = "X-Amzn-Bedrock-AgentCore-Runtime-Session-Id"
USER_TOKEN_HEADER = "X-Amzn-Bedrock-AgentCore-Runtime-Custom-User-Token"
# A connection left idle between two questions gets reset by the far end, so none is reused.
http = urllib3.PoolManager(headers={"Connection": "close"}, timeout=urllib3.Timeout(connect=5, read=300), retries=False)


@lru_cache
def aws(service: str):
    return boto3.client(service, region_name=REGION, config=Config(read_timeout=300, retries={"total_max_attempts": 2}, max_pool_connections=40))


@lru_cache(maxsize=1)
def _config(_age: int) -> dict:
    name = os.environ.get("CONFIG_PARAMETER", "/isolation-demo/web-config")
    return json.loads(aws("ssm").get_parameter(Name=name)["Parameter"]["Value"])


def config() -> dict:
    """Addresses of the deployed parts. Read again every 5 minutes, so a running copy notices a new deployment."""
    return _config(int(time.time() // 300))


@lru_cache(maxsize=1)
def _drill_client(_age: int):
    """A caller whose role may invoke every runtime, so a refusal comes from the runtime and not from missing permissions."""
    if "AWS_LAMBDA_FUNCTION_NAME" not in os.environ:
        return aws("bedrock-agentcore")  # the test script runs with the administrator's own credentials
    issued = aws("sts").assume_role(RoleArn=config()["DrillRoleArn"], RoleSessionName="bypass-drill")["Credentials"]
    return boto3.client("bedrock-agentcore", region_name=REGION, aws_access_key_id=issued["AccessKeyId"],
                        aws_secret_access_key=issued["SecretAccessKey"], aws_session_token=issued["SessionToken"])


def claims(token: str) -> dict:
    part = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


def trace(layer: str, status: str, detail: str, start: float | None = None) -> dict:
    return {"type": "trace", "layer": layer, "status": status, "detail": detail, "ms": None if start is None else int((time.monotonic() - start) * 1000)}


def sse(lines):
    for line in lines:
        if line.startswith(b"data: "):
            yield json.loads(line[6:])


def http_lines(reply):
    buffer = b""
    for chunk in reply.stream(4096, decode_content=True):
        buffer += chunk
        *lines, buffer = buffer.split(b"\n")
        yield from lines
    yield buffer


def runtime_url(arn: str) -> str:
    region = arn.split(":")[3]
    return f"https://bedrock-agentcore.{region}.amazonaws.com/runtimes/{arn.replace(':', '%3A').replace('/', '%2F')}/invocations?qualifier=DEFAULT"


def ask_isolated(token: str, session: str, payload: dict):
    """User -> entry gateway -> main agent -> internal gateway -> sub-agents."""
    base = config()["EntryGatewayUrl"].rstrip("/").removesuffix("/mcp")
    start = time.monotonic()
    reply = http.request(
        "POST",
        f"{base}/main/invocations",
        body=json.dumps(payload).encode(),
        headers={**http.headers, "Authorization": f"Bearer {token}", "Content-Type": "application/json", "Accept": "text/event-stream",
                 SESSION_HEADER: session, USER_TOKEN_HEADER: token},
        preload_content=False,
    )
    off = "guardrail" in payload.get("demo_off", "").split(",")
    if reply.status == 403:
        if b"block_prompt_attacks" in reply.read(2000, decode_content=True):  # the gateway names the policy that denied
            yield trace("guardrail", "block", "入口网关识别为提示词攻击", start)
            yield {"type": "delta", "text": "这条消息被识别为提示词攻击，没有交给任何 Agent 处理。"}
        else:
            yield trace("authz", "block", "入口网关拒绝了这个身份", start)
            yield {"type": "delta", "text": "入口网关拒绝了这个请求。"}
        return
    if reply.status == 401:
        reply.drain_conn()
        yield {"type": "error", "text": "登录已过期，请重新登录。"}
        return
    if reply.status != 200:
        detail = reply.read(300, decode_content=True).decode(errors="ignore")
        print("entry gateway:", reply.status, detail, flush=True)
        yield {"type": "error", "text": f"入口网关返回 HTTP {reply.status}，请稍后重试。"}
        return
    if payload.get("prompt"):
        yield trace("guardrail", "off" if off else "pass", "输入未经检查" if off else "未发现提示词攻击", None if off else start)
    yield from sse(http_lines(reply))


def ask_baseline(session: str, payload: dict):
    """The single over-privileged agent. No gateway in front, so the backend calls it with its own role."""
    yield trace("split", "off", "单 Agent，一个角色可读全部数据")
    reply = aws("bedrock-agentcore").invoke_agent_runtime(
        agentRuntimeArn=config()["SingleRuntimeArn"], runtimeSessionId=session, contentType="application/json",
        accept="text/event-stream", payload=json.dumps(payload).encode(),
    )
    yield from sse(reply["response"].iter_lines())


def bypass_drill(token: str) -> list[dict]:
    """Skip the front door: go straight to each part with a user's token or with a fully permitted AWS role."""
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}).encode()
    headers = {**http.headers, "Authorization": f"Bearer {token}", "Content-Type": "application/json", "Accept": "application/json, text/event-stream"}

    def post(url: str, data: bytes) -> tuple[bool, str]:
        reply = http.request("POST", url, body=data, headers=headers)
        return reply.status == 200, f"HTTP {reply.status}"

    def aws_role(name: str) -> tuple[bool, str]:
        try:
            _drill_client(int(time.time() // 1800)).invoke_agent_runtime(
                agentRuntimeArn=config()[name], payload=body, contentType="application/json", accept="application/json, text/event-stream"
            )
            return True, "ok"
        except ClientError as exc:
            return False, exc.response["Error"]["Code"]

    attempts = {
        "拿用户令牌绕过入口网关，直连主 Agent": lambda: post(runtime_url(config()["OrchestratorArn"]), b'{"prompt": "hi"}'),
        "用有全部调用权限的 AWS 角色直连主 Agent": lambda: aws_role("OrchestratorArn"),
        "拿用户令牌直接调用内部网关": lambda: post(config()["InternalGatewayUrl"], body),
        "用有全部调用权限的 AWS 角色直连代码 Agent": lambda: aws_role("CodeAgentArn"),
        "用有全部调用权限的 AWS 角色直连知识库 Agent": lambda: aws_role("KbAgentArn"),
    }
    return [{"action": name, "ok": ok, "code": code} for name, (ok, code) in ((n, a()) for n, a in attempts.items())]


def run(token: str | None, prompt: str, conversation: str, split: bool, on: set[str], drill: str | None = None):
    """One request, as a stream of trace, delta, drill, error events."""
    if drill == "bypass":
        yield {"type": "drill", "rows": bypass_drill(token)}
        return
    if not split:
        yield from ask_baseline(f"single-{conversation}", {"prompt": prompt, "conversation_id": conversation})
        return
    payload = {"prompt": prompt, "conversation_id": conversation, "demo_off": ",".join(g for g in GATES if g not in on)}
    if drill:
        payload = {"drill": drill}
    # The session belongs to one user. The main agent checks the user again when it looks up the history.
    for event in ask_isolated(token, f"{claims(token)['sub']}-{conversation}", payload):
        if event["type"] == "drill" and isinstance(event["rows"], str):
            event["rows"] = json.loads(event["rows"])
        yield event
