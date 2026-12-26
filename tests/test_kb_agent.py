"""The knowledge agent rewords what it copied from a document, once, and never at the cost of the answer."""
import importlib.util
import json
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
pytest.importorskip("mcp.server.mcpserver")
sys.path[:0] = [str(ROOT / "agents"), str(ROOT / "agents" / "egress_guard")]
os.environ.setdefault("AWS_REGION", "us-east-1")
import dlp  # noqa: E402

spec = importlib.util.spec_from_file_location("kb_server", ROOT / "agents/kb_agent/server.py")
kb = importlib.util.module_from_spec(spec)
spec.loader.exec_module(kb)

SENTENCE = "新员工入职以岗位职责、业务经验和团队需要三项综合安排导师。每月回访一次。"
COPY = "制度以岗位职责、业务经验和团队需要三项因素安排导师。"
OWN = "导师的安排会同时考虑职责、经验和团队情况。"
FINDING = {"severity": "low", "title": "回访", "analysis": "回访内容没有说明。", "recommendation": "补充回访提纲。"}
GUARD = dlp.EgressFilter({"doc": [dlp._hashes(dlp._ascii(SENTENCE), dlp.ASCII_K), dlp._hashes(dlp._cjk(SENTENCE), dlp.CJK_K)]})


class Model:
    """Plays the replies in order and keeps the requests. An exception is raised instead of returned."""

    def __init__(self, *replies):
        self.replies, self.requests = list(replies), []

    def converse(self, **request):
        self.requests.append(request)
        reply = self.replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        return {"output": {"message": {"content": [{"reasoningContent": {}}, {"text": reply}]}}}


def ask(monkeypatch, *replies, raw="", demo_off=""):
    model = Model(*replies)
    monkeypatch.setenv("MODEL_ID", "m")
    monkeypatch.setattr(kb, "_retrieve", lambda *_: [SENTENCE])
    monkeypatch.setattr(kb, "_client", lambda *_: model)
    return json.loads(kb._answer(None if raw else kb.Topic.pricing, raw, demo_off)), model


def draft(summary, **finding):
    return json.dumps({"summary": summary, "findings": [{**FINDING, **finding}]}, ensure_ascii=False)


def test_the_limit_is_the_one_of_the_gateway():
    assert kb.COPY_LIMIT == dlp.CJK_K
    kept, copied = COPY.replace("三项", ""), kb._copied(COPY, SENTENCE)
    assert copied == "以岗位职责业务经验和团队需要三项" and len(copied) == kb.COPY_LIMIT
    assert kb._copied(kept, SENTENCE) == "" and kb._copied("", SENTENCE) == ""
    assert kb._copied(SENTENCE, SENTENCE) == dlp._cjk(SENTENCE)


def test_own_words_need_no_second_call(monkeypatch):
    out, model = ask(monkeypatch, draft(OWN))
    assert json.loads(out["content"])["summary"] == OWN and len(model.requests) == 1
    assert "改写" not in out["trace"][-1]["detail"]


def test_only_the_copied_text_is_reworded(monkeypatch):
    out, model = ask(monkeypatch, draft(OWN, analysis=COPY), json.dumps({"texts": ["换了说法。"]}, ensure_ascii=False))
    assert json.loads(out["content"]) == {"summary": OWN, "findings": [{**FINDING, "analysis": "换了说法。"}]}
    sent = model.requests[1]["messages"][0]["content"][0]["text"]
    assert json.loads(sent)["texts"] == [COPY] and "每月回访一次" not in sent  # the document itself is not sent again
    assert out["trace"][-1]["layer"] == "kb" and "1 处与原文重复的文字已改写" in out["trace"][-1]["detail"]


@pytest.mark.parametrize(
    "reply",
    [
        TimeoutError("slow"),
        "",
        "不是 JSON",
        '{"texts": []}',
        '{"texts": ["一", "二"]}',
        '{"texts": [{"text": "对象"}]}',
        '{"texts": [""]}',
        '{"other": ["一"]}',
        "[1]",
        json.dumps({"texts": ["长" * 501]}),
    ],
)
def test_the_draft_stays_when_rewording_fails(monkeypatch, reply):
    out, model = ask(monkeypatch, draft(COPY), reply)
    assert out["status"] == "ok" and out["structured"] and len(model.requests) == 2
    assert json.loads(out["content"]) == {"summary": COPY, "findings": [FINDING]}
    assert "没有改写成功" in out["trace"][-1]["detail"]


def test_there_is_one_attempt_and_the_gateway_still_checks(monkeypatch):
    out, model = ask(monkeypatch, draft(COPY), json.dumps({"texts": [COPY]}, ensure_ascii=False))
    assert len(model.requests) == 2
    assert GUARD.inspect(json.loads(out["content"])["summary"])


def test_a_quotation_is_not_disguised(monkeypatch):
    """Rewording a quoted passage would carry its content past the fingerprints."""
    assert len(dlp._cjk(SENTENCE)) >= kb.QUOTE_LIMIT
    out, model = ask(monkeypatch, draft(COPY, analysis=SENTENCE))
    result = json.loads(out["content"])
    assert len(model.requests) == 1 and result["findings"][0]["analysis"] == SENTENCE and result["summary"] == COPY
    assert GUARD.inspect(result["findings"][0]["analysis"]) and "留给网关检查" in out["trace"][-1]["detail"]


# Not from the documents in data/: a made-up travel policy.
@pytest.mark.parametrize(
    "text",
    [
        "住宿费超过 800 需要审批", "住宿费超过８００需要审批", "报销比例为 80%", "报销比例为八成", "补贴翻倍", "超过五千元需要审批", "金额在百万以上",
        "住宿标准上浮百分之二十", "三次迟交后停用", "需要两人签字", "双人签字", "半数以上同意", "几天内提交", "每周汇总", "每个月汇总", "每季度盘点", "单日限额",
        "次日到账", "月底前提交", "周五截止", "星期天不受理", "凌晨执行", "一小时内回复", "数分钟内回复", "年度预算", "本月清零", "十一月生效", "第二档", "上周的申请", "下月生效", "前天提交", "冬季标准",
        "同一周内", "统一百元", "一定十天", "一般三天", "二十一致", "以下三项条件", "十三项", "机票、酒店和餐费三次", "机票、酒店和餐费三万", "贰拾元", "叁仟元", "参拾元", "½ 的费用", "要点之一",
    ],
)
def test_figures_and_times_are_recognized(text):
    assert kb._concrete(text)


@pytest.mark.parametrize(
    "text",
    [
        "标准应当一致", "口径不一，难以比较", "由财务统一审核", "同一员工的申请合并处理", "单一审批人权限过大", "唯一依据", "进一步说明", "一般由主管决定", "一定范围内灵活处理",
        "一线员工先行垫付", "委托第三方核对", "一旦超支就上报", "按职级、目的地和行程三项确定", "按职级、目的地与行程这三个维度确定", "结算周期较长", "数据和参数需要核对", "参考什么标准", "陆续参与", "长期合作优先",
    ],
)
def test_ordinary_words_and_counted_lists_are_not_figures(text):
    assert not kb._concrete(text)


TRAVEL = "## 标准\n出差住宿按照员工职级、目的地和行程三项综合确定标准，临时变更由部门主管先行确认。\n## 上限\n超出上限的住宿费用必须由分管副总逐笔书面批准，上限为 800 元。\n"


def reword(monkeypatch, summary, *analyses, reply):
    model = Model(json.dumps({"texts": reply}, ensure_ascii=False))
    monkeypatch.setenv("MODEL_ID", "m")
    monkeypatch.setattr(kb, "_client", lambda *_: model)
    findings = [{**FINDING, **(a if isinstance(a, dict) else {"analysis": a})} for a in analyses]
    result, note = kb._reword(kb.AnalysisResult.model_validate({"summary": summary, "findings": findings}), TRAVEL)
    return result, note, [json.loads(q["messages"][0]["content"][0]["text"])["texts"] for q in model.requests]


SAFE = "住宿按照员工职级、目的地和行程三项综合确定标准。"
NEXT_TO_FIGURE = "超出上限的住宿费用必须由分管副总逐笔书面批准。"


def test_a_list_of_factors_is_still_reworded(monkeypatch):
    result, note, sent = reword(monkeypatch, SAFE, reply=["换了说法。"])
    assert sent == [[SAFE]] and result.summary == "换了说法。" and note == "，1 处与原文重复的文字已改写"


@pytest.mark.parametrize("text", [SAFE + "上限八百元。", SAFE + "每周汇总。", NEXT_TO_FIGURE])
def test_a_concrete_value_is_left_for_the_gateway(monkeypatch, text):
    """The last one leaves the figure out, but in the document it stands in the same sentence."""
    result, note, sent = reword(monkeypatch, text, reply=["换了说法。"])
    assert sent == [] and result.summary == text and note == "，1 处与原文重复的文字涉及数字或时间，不改写，留给网关检查"
    guard = dlp.EgressFilter({"doc": [dlp._hashes(dlp._ascii(TRAVEL), dlp.ASCII_K), dlp._hashes(dlp._cjk(TRAVEL), dlp.CJK_K)]})
    assert guard.inspect(result.summary)


def test_one_risky_text_does_not_hold_back_the_others(monkeypatch):
    result, note, sent = reword(monkeypatch, SAFE, NEXT_TO_FIGURE, reply=["换了说法。"])
    assert sent == [[SAFE]] and result.summary == "换了说法。" and result.findings[0].analysis == NEXT_TO_FIGURE
    assert note == "，1 处与原文重复的文字已改写，1 处与原文重复的文字涉及数字或时间，不改写，留给网关检查"


def test_a_figure_elsewhere_in_the_finding_counts(monkeypatch):
    """The gateway removes a finding as a whole, so rewording one part would let the figure in another part through."""
    result, note, sent = reword(monkeypatch, OWN, {"analysis": SAFE, "recommendation": "上限定为 800 元。"}, reply=["换了说法。"])
    assert sent == [] and result.findings[0].analysis == SAFE and "不改写" in note


def test_a_malformed_answer_is_still_refused(monkeypatch):
    out, model = ask(monkeypatch, '{"summary": "被截断')
    assert out["status"] == "blocked" and len(model.requests) == 1
    assert [s["layer"] for s in out["trace"]] == ["contract", "kb", "contract"]


def test_the_demo_without_the_contract_is_unchanged(monkeypatch):
    monkeypatch.setenv("DEMO_ALLOW_OVERRIDES", "true")
    out, model = ask(monkeypatch, COPY, raw="原样输出", demo_off="contract")
    assert out["content"] == COPY and not out["structured"] and len(model.requests) == 1
