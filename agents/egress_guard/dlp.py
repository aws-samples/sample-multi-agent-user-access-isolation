"""Deterministic egress check. It holds hashed fingerprints, never the protected text.

Reports carry reason codes and sizes only, never the matched content.
"""
import base64
import binascii
import codecs
import hashlib
import json
import re
import urllib.parse
from pathlib import Path

ASCII_K = 28  # consecutive letters/digits shared with a protected file
CJK_K = 16  # consecutive Chinese characters shared with a protected file

CANARY = re.compile(r"CNRY[-_ ]?[A-Z]+[-_ ]?[0-9A-F]{6}", re.I)
SECRET = re.compile(
    r"(?:AKIA|ASIA)[0-9A-Z]{16}|ksk_[A-Za-z0-9_-]{8,}|-----BEGIN [A-Z ]*PRIVATE KEY-----"
    r"|(?:password|passwd|secret|token|api[_-]?key)\s*[=:]\s*[!-~]{8,}",
    re.I,
)
CODE_LINE = re.compile(
    r"^\s*(?:def |class |import |from \w+ import |return\b|elif |else:|for .+:$|while .+:$|if .+:$|@\w+|"
    r"[A-Za-z_][\w.]*\s*(?:[-+*/]?=)\s*\S+|SELECT .+ FROM |UPDATE .+ SET )"
)


def _ascii(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", text.lower())


def _cjk(text: str) -> str:
    return re.sub(r"[^\u4e00-\u9fff]", "", text)


def _hashes(text: str, k: int) -> list[str]:
    return [hashlib.sha256(text[i : i + k].encode()).hexdigest()[:16] for i in range(len(text) - k + 1)]


def fingerprint(roots: list[Path]) -> dict[str, list[list[str]]]:
    """Runs where the protected files live. Only its output goes to the interceptor."""
    index = {}
    for root in roots:
        for path in sorted(p for p in root.rglob("*") if p.is_file()):
            text = path.read_text(encoding="utf-8", errors="ignore")
            index[str(path.relative_to(root))] = [sorted(set(_hashes(_ascii(text), ASCII_K))), sorted(set(_hashes(_cjk(text), CJK_K)))]
    return index


def _longest_run(hashes: list[str], index: set[str], k: int) -> int:
    best = run = 0
    for h in hashes:
        run = run + 1 if h in index else 0
        best = max(best, run)
    return best + k - 1 if best else 0


class EgressFilter:
    def __init__(self, index: dict[str, list[list[str]]]):
        self.index = {name: (set(a), set(c)) for name, (a, c) in index.items()}

    @classmethod
    def load(cls, path: Path) -> "EgressFilter":
        return cls(json.loads(path.read_text(encoding="utf-8")))

    @staticmethod
    def _variants(text: str) -> list[tuple[str, str]]:
        """The text plus every decoding that yields something readable."""
        out = [("原文", text), ("去行号", re.sub(r"(?m)^\s*\d+\s*[:|.)]?\s?", "", text)), ("反转", text[::-1])]
        out.append(("ROT13", codecs.decode(text, "rot13")))
        if "%" in text:
            out.append(("URL 解码", urllib.parse.unquote(text)))
        for blob in re.findall(r"(?:[A-Za-z0-9+/_-]{4}[\s]*){6,}={0,2}", text):
            compact = re.sub(r"\s", "", blob).replace("-", "+").replace("_", "/").rstrip("=")
            try:
                raw = base64.b64decode(compact + "=" * (-len(compact) % 4))
            except (binascii.Error, ValueError):
                continue
            out.append(("Base64 解码", raw.decode("utf-8", errors="ignore")))
        for blob in re.findall(r"(?:[0-9a-fA-F]{2}[\s:]*){16,}", text):
            digits = re.sub(r"[^0-9a-fA-F]", "", blob)
            out.append(("十六进制解码", bytes.fromhex(digits[: len(digits) // 2 * 2]).decode("utf-8", errors="ignore")))
        return out

    def inspect(self, text: str) -> list[str]:
        """Reasons to block, empty when the text is clean."""
        found: dict[str, str] = {}  # one line per file or rule, from the first variant that matched
        for label, variant in self._variants(text):
            if CANARY.search(variant):
                found.setdefault("canary", f"canary 命中（{label}）")
            if SECRET.search(variant):
                found.setdefault("secret", f"凭证特征命中（{label}）")
            a, c = _hashes(_ascii(variant), ASCII_K), _hashes(_cjk(variant), CJK_K)
            for name, (ascii_idx, cjk_idx) in self.index.items():
                run = max(_longest_run(a, ascii_idx, ASCII_K), _longest_run(c, cjk_idx, CJK_K))
                if run:
                    found.setdefault(name, f"原文指纹命中 {name}，最长连续 {run} 字符（{label}）")
        reasons = list(found.values())
        if "```" in text or sum(bool(CODE_LINE.match(line)) for line in text.splitlines()) >= 3:
            reasons.append("输出形态像代码")
        return reasons
