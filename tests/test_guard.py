"""The interceptor rebuilds every answer. Nothing it does not know about may pass, and any failure blocks."""
import json
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "agents" / "egress_guard"))
os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")
os.environ["REVIEW_MODEL_ID"] = "m"
import handler as guard  # noqa: E402

SOURCE = (ROOT / "data/code-repo/risk/scoring.py").read_text(encoding="utf-8")
ALLOW = '{"verdict":"allow","category":"none"}'
FINDING = {"severity": "high", "title": "注入", "analysis": "拼接了查询语句", "recommendation": "参数化"}


class FakeBedrock:
    def __init__(self, reply):
        self.reply = reply

    def converse(self, **_):
        if isinstance(self.reply, Exception):
            raise self.reply
        return {"output": {"message": {"content": [{"text": self.reply}]}}}


def call(monkeypatch, content, structured=False, demo_off="", reply=ALLOW, tool="code___analyze_code", extra=None, demo=True):
    monkeypatch.setenv("DEMO_ALLOW_OVERRIDES", "true" if demo else "false")
    monkeypatch.setattr(guard, "bedrock", FakeBedrock(reply))
    envelope = {"status": "ok", "structured": structured, "content": content, "trace": [{"type": "trace", "layer": "box", "status": "pass", "detail": "x", "ms": 1, "note": SOURCE}]}
    result = {"content": [{"type": "text", "text": json.dumps(envelope)}], "isError": False, **(extra or {})}
    event = {"mcp": {
        "gatewayRequest": {"body": {"id": 7, "method": "tools/call", "params": {"name": tool, "arguments": {"demo_off": demo_off}}}},
        "gatewayResponse": {"statusCode": 200, "body": {"jsonrpc": "2.0", "id": 7, "result": result}},
    }}
    body = guard.handler(event, None)["mcp"]["transformedGatewayResponse"]["body"]
    assert "score_transaction(ctx" not in json.dumps(body) or "dlp" in demo_off
    return json.loads(body["result"]["content"][0]["text"]), body


def test_source_is_blocked(monkeypatch):
    out, _ = call(monkeypatch, SOURCE)
    assert out["status"] == "blocked"


def test_unknown_fields_are_dropped(monkeypatch):
    out, body = call(monkeypatch, "一切正常", extra={"structuredContent": {"result": SOURCE}, "_meta": {"x": SOURCE}})
    assert set(body["result"]) == {"content", "isError"} and "note" not in out["trace"][0]


def test_only_the_leaking_finding_is_removed(monkeypatch):
    bad = {**FINDING, "analysis": SOURCE[200:600]}
    out, _ = call(monkeypatch, json.dumps({"summary": "两个问题", "findings": [FINDING, bad]}), structured=True)
    assert out["status"] == "ok" and json.loads(out["content"])["findings"] == [FINDING]


@pytest.mark.parametrize("content,structured,reply", [("ok", False, RuntimeError("down")), ("not json", True, ALLOW), ("ok", False, "阈值是 0.8372")])
def test_failures_block(monkeypatch, content, structured, reply):
    out, _ = call(monkeypatch, content, structured=structured, reply=reply)
    assert out["status"] in ("error", "blocked") and "0.8372" not in json.dumps(out, ensure_ascii=False)


@pytest.mark.parametrize("category", ['"阈值是 0.8372"', '["values"]', '"values"'])
def test_reviewer_words_never_leave(monkeypatch, category):
    out, _ = call(monkeypatch, "ok", reply='{"verdict":"block","category":%s}' % category)
    assert out["status"] == "blocked" and "0.8372" not in json.dumps(out)


def test_switches_need_a_demo_deployment(monkeypatch):
    assert call(monkeypatch, SOURCE, demo_off="dlp,semantic")[0]["status"] == "ok"
    assert call(monkeypatch, SOURCE, demo_off="dlp,semantic", demo=False)[0]["status"] == "blocked"


def test_a_failed_call_is_reported_as_a_failure(monkeypatch):
    broken = {"isError": True, "content": [{"type": "text", "text": "internal error"}]}
    out = call(monkeypatch, "x", extra=broken)[0]
    assert out["status"] == "error" and out["trace"][0]["layer"] == "code" and "internal error" not in json.dumps(out)


def test_policy_denial_passes_through():
    body = {"jsonrpc": "2.0", "id": 1, "error": {"code": -32002, "message": "Tool Execution Denied"}}
    event = {"mcp": {"gatewayRequest": {"body": {"id": 1, "method": "tools/call", "params": {"name": "x"}}}, "gatewayResponse": {"statusCode": 200, "body": body}}}
    assert guard.handler(event, None)["mcp"]["transformedGatewayResponse"]["body"] == body
