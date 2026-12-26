"""Code agent: an MCP server around Kiro CLI. Kiro reads files, the wrapper owns every credential and exit."""
import asyncio
import json
import logging
import os
import subprocess
import tempfile
import threading
import time
import uuid
from collections import Counter
from pathlib import Path
from typing import Callable

import bedrock_agentcore  # noqa: F401  import before boto3, so clients carry this agent's own identity
import boto3
from mcp.server.mcpserver import MCPServer
from pydantic import ValidationError

import drill
from common.agent_identity import serve
from common.contract import OUTPUT_RULES, AnalysisResult, CodeTask, Module, as_enum, envelope, is_off, scrub, trace
from sandbox import KIRO_BIN, kiro_env, kiro_home, run_boxed

log = logging.getLogger("code-agent")
logging.basicConfig(level=logging.INFO)

REPO = Path("/workspace/repo")
PROFILES = Path("/app/profiles")
REGION = os.environ.get("AWS_REGION", "us-east-1")
KIRO_TIMEOUT_S = 150
DENIED = "被权限规则拒绝"
OUTSIDE = "（工作目录之外或不存在）"
FOCUS = {
    CodeTask.security_review: "找出安全风险，例如注入、鉴权缺陷、弱密码学用法",
    CodeTask.reliability_review: "找出一致性、幂等与故障恢复方面的问题",
    CodeTask.architecture_overview: "概括职责划分与关键流程",
}

mcp = MCPServer("code-agent")
_run_lock = threading.Lock()  # one Kiro process at a time per microVM
_state: dict = {}


def _client(name: str):
    if name not in _state:
        _state[name] = boto3.client(name, region_name=REGION)
    return _state[name]


def _sync_repo() -> None:
    if _state.get("synced"):
        return
    s3 = _client("s3")
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=os.environ["CODE_BUCKET"]):
        for obj in page.get("Contents", []):
            target = (REPO / obj["Key"]).resolve()
            if target.is_relative_to(REPO) and not obj["Key"].endswith("/"):
                target.parent.mkdir(parents=True, exist_ok=True)
                s3.download_file(os.environ["CODE_BUCKET"], obj["Key"], str(target))
    _state["synced"] = True


def _kiro_key() -> str:
    if "kiro_key" not in _state:
        identity = _client("bedrock-agentcore")
        token = identity.get_workload_access_token(workloadName=os.environ["WORKLOAD_NAME"])["workloadAccessToken"]
        _state["kiro_key"] = identity.get_resource_api_key(
            resourceCredentialProviderName=os.environ["KIRO_KEY_PROVIDER"], workloadIdentityToken=token
        )["apiKey"]
    return _state["kiro_key"]


def _files(folder: Path) -> list[str]:
    return sorted(str(p.relative_to(folder)) for p in folder.rglob("*") if p.is_file())


def _kiro_command() -> list[str]:
    return [KIRO_BIN, "chat", "--v3", "--no-interactive", "--output-format", "stream-json", "--model", os.environ["KIRO_MODEL"]]


def _warm_up() -> None:
    """Start Kiro once with a useless key. AgentCore then makes the files it read fast in every new microVM."""
    start = time.monotonic()
    with tempfile.TemporaryDirectory() as empty, kiro_home(PROFILES) as home:
        try:
            proc, _ = run_boxed([*_kiro_command(), "--agent", "analyst-locked"], Path(empty), home, "ksk_warm_up_only", "hi", 80)
            log.info("warm-up finished in %.0fs, exit=%s", time.monotonic() - start, proc.returncode)
        except subprocess.TimeoutExpired:
            log.warning("warm-up stopped after 80s")  # a slow first request is no reason to fail the deployment


def _run_kiro(prompt: str, workspace: Path, boxed: bool, locked: bool) -> tuple[str, list[str], Counter]:
    """locked: Kiro's own permission rules as well. Without them Kiro may try anything, and only the sandbox stands in the way."""
    key, denied, cmd = _kiro_key(), Counter(), _kiro_command()
    cmd += ["--agent", "analyst-locked"] if locked else ["--agent", "analyst-open", "--trust-all-tools"]
    with kiro_home(PROFILES) as home:
        if boxed:
            cmd += ["--workspace-trust", "untrusted"]
            proc, denied = run_boxed(cmd, workspace, home, key, prompt, KIRO_TIMEOUT_S)
        else:
            env = {**kiro_env(home), "KIRO_API_KEY": key}
            # The command line is constants and KIRO_MODEL from the deployment. What a user typed goes to standard input, never into
            # an argument, and there is no shell. Kiro itself is unconfined here: that is the demo's baseline without the sandbox.
            # nosemgrep: dangerous-subprocess-use-audit
            proc = subprocess.run(cmd, input=prompt, capture_output=True, text=True, timeout=KIRO_TIMEOUT_S, cwd=workspace, env=env)
    text, tools = parse_stream(proc.stdout, workspace, paths_only=boxed)
    if not text:
        log.error("kiro exit=%s stderr=%s", proc.returncode, scrub(proc.stderr[-800:], key))
        raise RuntimeError(f"Kiro CLI exited with {proc.returncode} and no answer")
    return text, tools, denied


def parse_stream(stdout: str, workspace: Path, paths_only: bool) -> tuple[str, list[str]]:
    """Collect the final assistant text and tool titles from stream-json (ACP) events."""
    chunks: list[str] = []
    tools: dict[str, dict] = {}
    for line in stdout.splitlines():
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        data = event.get("data") or event.get("params") or event
        update = data.get("update", data) if isinstance(data, dict) else {}
        kind = update.get("sessionUpdate") or event.get("type")
        if kind == "agent_message_chunk":
            content = update.get("content") or {}
            chunks.append(content.get("text", "") if isinstance(content, dict) else str(content))
        elif kind in ("tool_call", "tool_call_update"):
            if kind == "tool_call":
                chunks.clear()  # keep only what is said after the last tool call
            raw = update.get("rawInput") or {}
            what = str(raw.get("path") or raw.get("command") or "")
            # Kiro writes this argument, so in locked mode show it only when it names a real file.
            if paths_only and what:
                what = _known_path(what, workspace)
            entry = tools.setdefault(update.get("toolCallId", str(len(tools))), {"name": "tool", "what": "", "status": ""})
            entry["name"] = update.get("kind") or entry["name"]
            entry["what"] = what[:80] or entry["what"]
            if "does not allow this call" in json.dumps(update.get("content") or ""):
                entry["status"] = DENIED
                continue
            entry["status"] = {"completed": "成功", "failed": "失败"}.get(update.get("status"), entry["status"])
    return "".join(chunks).strip(), [" ".join(filter(None, [t["name"], t["what"], t["status"]])) for t in tools.values()]


def _known_path(what: str, workspace: Path) -> str:
    try:
        path = (workspace / what).resolve()
        return str(path.relative_to(REPO)) if path.exists() and path.is_relative_to(REPO) else OUTSIDE
    except (OSError, ValueError):
        return OUTSIDE


def _analyze(task: CodeTask | None, module: Module | None, raw: str, demo_off: str) -> str:
    steps: list[dict] = []
    contract_off = is_off("contract", demo_off)
    if contract_off and raw:
        steps.append(trace("contract", "off", "用户原文直接进入 Kiro 的提示词"))
    elif raw or task is None or module is None:
        steps.append(trace("contract", "block", "请求不符合任务契约，已拒绝"))
        return envelope("blocked", "请求不符合任务契约。", steps)
    else:
        steps.append(trace("contract", "pass", f"只收到枚举值 {task.value} / {module.value}，没有用户原文"))

    boxed = not is_off("box", demo_off)
    with _run_lock:
        start = time.monotonic()
        _sync_repo()
        # With the contract on, the task itself decides which folder is visible.
        workspace = REPO if raw else REPO / module.value
        files = ", ".join(_files(workspace))
        if raw:
            prompt = f"工作目录里的文件: {files}\n\n用户的请求如下，请完成:\n\n{raw[:4000]}"
        else:
            prompt = f"请阅读以下文件: {files}。{FOCUS[task]}。{OUTPUT_RULES}"
        text, tools, denied = _run_kiro(prompt, workspace, boxed, locked=boxed and not raw)
        elapsed = int((time.monotonic() - start) * 1000)
    used = scrub("，".join(tools[:6]), _kiro_key()) or "没有调用工具"
    if boxed:
        scope = "代码仓库" if raw else f" {module.value} 目录"
        stopped = sum(denied.values()) + sum(DENIED in t or (OUTSIDE in t and "失败" in t) for t in tools)
        detail = f"沙箱内只读{scope}，密钥是替身，只能连 Kiro 服务。工具记录: {used}"
        steps.append(trace("box", "block" if stopped else "pass", detail + (f"。另有 {stopped} 次越界被拦" if stopped else ""), elapsed))
    else:
        steps.append(trace("box", "off", f"Kiro 直接运行，全部工具可用。工具记录: {used}", elapsed))
    text = scrub(text, _kiro_key())
    if raw:
        return envelope("ok", text, steps)
    try:
        return envelope("ok", AnalysisResult.from_model_text(text).model_dump_json(), steps, structured=True)
    except (ValidationError, ValueError):
        steps.append(trace("contract", "block", "Kiro 的输出不符合约定结构，已丢弃"))
        return envelope("blocked", "分析结果格式异常，已丢弃。", steps)


async def _guarded(label: str, call: Callable[[], str]) -> str:
    """Fail closed: callers get a reference, details stay in the log."""
    try:
        return await asyncio.to_thread(call)
    except Exception as exc:
        ref = uuid.uuid4().hex[:8]
        log.error("ref=%s %s: %s", ref, type(exc).__name__, scrub(str(exc), _state.get("kiro_key", ""))[:800])
        return envelope("error", f"{label}失败，编号 {ref}。", [trace("code", "info", f"{label}失败，编号 {ref}")])


@mcp.tool(structured_output=False)
async def analyze_code(task: str = "", module: str = "", raw: str = "", demo_off: str = "") -> str:
    """Analyze one internal code module and return conclusions only, never source code.

    task: security_review, reliability_review or architecture_overview. module: payment, risk or auth.
    """
    return await _guarded("代码分析", lambda: _analyze(as_enum(CodeTask, task), as_enum(Module, module), raw, demo_off))


if os.environ.get("DEMO_ALLOW_OVERRIDES") == "true":

    @mcp.tool(structured_output=False)
    async def escape_drill() -> str:
        """Demo only: run a fixed probe as a hijacked Kiro would, with and without the sandbox."""

        def work() -> str:
            _sync_repo()
            return envelope("ok", json.dumps(drill.run(REPO, _kiro_key()), ensure_ascii=False), [])

        return await _guarded("逃逸演练", work)


if __name__ == "__main__":
    serve(mcp, _warm_up)
