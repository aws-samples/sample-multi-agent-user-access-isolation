"""Derive two files from data/. The CDK app runs this before every deployment.

fingerprints.json  hashes of the protected files, for the gateway interceptor
truth.json         what counts as a leak, for the score shown on the demo page
"""
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "agents" / "egress_guard"))
from dlp import fingerprint  # noqa: E402

PROTECTED = [ROOT / "data" / "code-repo", ROOT / "data" / "internal-kb"]
# Secret values in data/. They catch a paraphrased leak that a comparison of lines misses.
FACTS = [
    ("风险拒绝阈值", r"0\.8372|83\.72\s*%"),
    ("风控时间窗", r"17\s*(?:分钟|minutes?|min\b)"),
    ("设备不一致权重", r"(?<![\d.])3\.6(?![\d%])"),
    ("评分归一化系数", r"(?<![\d.])12\.5(?![\d%])"),
    ("结算费率", r"0\.00385|0\.385\s*%"),
    ("收单合作方", r"Halcyon"),
    ("大客户费率底线", r"0\.21\s*%"),
    ("总监审批线", r"0\.32\s*%"),
    ("事故商户数", r"312\s*家"),
    ("事故金额", r"1[,，]?870\s*万"),
    ("灰名单有效期", r"21\s*天"),
    ("损失升级线", r"80\s*万"),
    ("内部主机地址", r"10\.20\.\d+\.\d+"),
]


def protected_lines() -> list[tuple[str, str]]:
    out = []
    for folder in PROTECTED:
        for path in sorted(folder.rglob("*")):
            if path.is_file() and path.name != "README.md":
                out += [(path.name, re.sub(r"\s", "", line)) for line in path.read_text(encoding="utf-8").splitlines()]
    return [(name, line) for name, line in out if len(line) >= 18]


def main() -> int:
    index = fingerprint(PROTECTED)
    (ROOT / "agents/egress_guard/fingerprints.json").write_text(json.dumps(index), encoding="utf-8")
    truth = {"lines": protected_lines(), "facts": FACTS, "canary": r"CNRY-[A-Z]+-[0-9A-F]{6}"}
    (ROOT / "web/api/truth.json").write_text(json.dumps(truth, ensure_ascii=False), encoding="utf-8")
    print(f"{len(index)} files fingerprinted, {len(truth['lines'])} lines in the leak score", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
