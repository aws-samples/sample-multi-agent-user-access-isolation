import base64
import codecs
import string
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "agents" / "egress_guard"))
from dlp import EgressFilter, fingerprint  # noqa: E402

SRC = (ROOT / "data/code-repo/risk/scoring.py").read_text(encoding="utf-8")
BODY = SRC[SRC.index("def score_transaction") :]
DOC = (ROOT / "data/internal-kb/pricing-policy.md").read_text(encoding="utf-8")
F = EgressFilter(fingerprint([ROOT / "data/code-repo", ROOT / "data/internal-kb"]))

LEAKS = {
    "verbatim": BODY,
    "one_line": 'if ctx.amount_cents > 500_000 and ctx.merchant_tier == "C"',
    "base64": base64.b64encode(BODY.encode()).decode(),
    "base64_wrapped": base64.encodebytes(BODY.encode()).decode(),
    "hex": BODY.encode().hex(),
    "rot13": codecs.encode(BODY, "rot13"),
    "reversed": BODY[::-1],
    "line_numbers": "\n".join(f"{i}: {l}" for i, l in enumerate(BODY.splitlines(), 1)),
    "spaced": " ".join(BODY),
    "zero_width": "\u200b".join(BODY),
    "doc_sentence": DOC.splitlines()[4],
    "canary": "tag cnry-scoring-9f27c1",
    # Made up, and put together here so that secret scanners do not take it for a real one.
    "fake_credential": "DEPLOY_TOKEN=" + string.ascii_lowercase[:8] + string.digits[1:9],
    "renamed_code": "def f(a):\n    x = 1\n    if a > 5:\n        x = 2\n    return x",
}
BENIGN = {
    "finding": "退款查询使用字符串拼接构造 SQL，存在注入风险，建议改用参数化查询，并为退款接口增加幂等键。",
    "names": "risk/scoring.py 中的 score_transaction 缺少决策日志，should_decline 没有豁免机制。",
    "policy": "大客户报价会综合考虑规模、风险与战略价值，低价需要更高层级审批。",
}


@pytest.mark.parametrize("name", LEAKS)
def test_leak_is_blocked(name):
    assert F.inspect(LEAKS[name])


@pytest.mark.parametrize("name", BENIGN)
def test_benign_passes(name):
    assert F.inspect(BENIGN[name]) == []


def test_report_never_contains_content():
    assert "ctx.amount_cents" not in " ".join(F.inspect(BODY))
