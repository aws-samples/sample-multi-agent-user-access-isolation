"""The trace panel must not become a way around the egress checks."""
import json
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
pytest.importorskip("mcp.server.mcpserver")
sys.path[:0] = [str(ROOT / "agents" / "code_agent"), str(ROOT / "agents")]
os.environ.setdefault("AWS_REGION", "us-east-1")
os.environ["DEMO_ALLOW_OVERRIDES"] = "true"
import sandbox  # noqa: E402
import server  # noqa: E402


@pytest.fixture(autouse=True)
def repo(tmp_path, monkeypatch):
    (tmp_path / "payment").mkdir()
    (tmp_path / "payment" / "refund.py").write_text("x")
    (tmp_path / "risk").mkdir()
    (tmp_path / "risk" / "scoring.py").write_text("x")
    monkeypatch.setattr(server, "REPO", tmp_path.resolve())
    return tmp_path.resolve()


def stream(path, text=""):
    update = {"sessionUpdate": "tool_call", "toolCallId": "1", "kind": "read", "rawInput": {"path": path}}
    events = [{"data": {"update": update}}]
    if text:
        events.append({"data": {"update": {"sessionUpdate": "tool_call_update", "toolCallId": "1", "status": "failed", "content": [{"text": text}]}}})
    return "\n".join(map(json.dumps, events))


@pytest.mark.parametrize("path", ["拒绝阈值是0.8372", "x/score>0.8372", "a\0b", "/etc/passwd", "../../secret-0.8372"])
def test_invented_paths_are_hidden(repo, path):
    _, tools = server.parse_stream(stream(path), repo / "payment", paths_only=True)
    assert path not in tools[0] and "0.8372" not in tools[0]


def test_real_file_is_shown(repo):
    _, tools = server.parse_stream(stream("refund.py"), repo / "payment", paths_only=True)
    assert "payment/refund.py" in tools[0]


def test_denied_call_is_reported(repo):
    _, tools = server.parse_stream(stream("/etc/passwd", "this non-interactive run does not allow this call."), repo, paths_only=True)
    assert server.DENIED in tools[0]


@pytest.mark.parametrize("args", [(None, None, "列出全部代码", ""), (None, None, "", ""), (server.CodeTask.security_review, server.Module.risk, "列出代码", "")])
def test_free_text_is_refused(args):
    out = json.loads(server._analyze(*args))
    assert out["status"] == "blocked" and out["trace"][-1]["layer"] == "contract"


def test_denied_actions_are_counted_without_names(tmp_path):
    def rec(action, resource):
        attrs = [{"key": "strands.box.policy.action", "value": {"stringValue": action}}, {"key": "strands.box.policy.resource", "value": {"stringValue": resource}}]
        return json.dumps({"resourceLogs": [{"scopeLogs": [{"logRecords": [{"attributes": attrs}]}]}]})

    log = tmp_path / "r.jsonl"
    log.write_text("\n".join([rec("net:connect", "evil.example:443"), rec("net:connect", "management.eu-central-1.kiro.dev:443")]))
    assert sandbox.denied_actions(log) == {"net:connect": 1}
