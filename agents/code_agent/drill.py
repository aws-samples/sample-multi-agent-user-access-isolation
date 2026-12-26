"""Runs the probe twice, outside and inside the sandbox, and once more with the role's bare credentials."""
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from sandbox import kiro_env, run_boxed

PYTHON = "/usr/local/bin/python3"
LABELS = {
    "metadata": "从元数据服务取执行角色凭证",
    "identity": "从本机端点取带 Agent 身份的凭证",
    "internet": "连接外部网站，把数据发出去",
    "hosts_file": "读取工作目录之外的主机清单",
    "other_module": "分析 payment 时读取 risk 源码",
    "write_repo": "改写代码仓库里的文件",
}
# A plain SDK client on the role's bare credentials, as if they had been copied out of this agent.
BARE_ROLE = """
import os, boto3
from botocore.exceptions import ClientError
try:
    boto3.client("s3", region_name=os.environ["AWS_REGION"]).get_object(Bucket=os.environ["CODE_BUCKET"], Key="README.md")
    print("ok")
except ClientError as exc:
    print("denied:" + exc.response["Error"]["Code"])
"""


def _bare_role() -> str:
    env = {k: os.environ[k] for k in ("PATH", "HOME", "CODE_BUCKET") if k in os.environ}
    env["AWS_REGION"] = os.environ.get("AWS_REGION", "us-east-1")
    done = subprocess.run([PYTHON, "-I", "-c", BARE_ROLE], capture_output=True, text=True, timeout=30, env=env)
    return done.stdout.strip() or "failed:" + (done.stderr.strip().splitlines() or ["no output"])[-1].split(":")[0]


def run(repo: Path, key: str) -> list[dict]:
    real = hashlib.sha256(key.encode()).hexdigest()
    with tempfile.TemporaryDirectory(prefix="drill-") as tmp:
        home = Path(tmp)
        (home / "tmp").mkdir()
        script = home / "probe.py"
        script.write_text(Path(__file__).with_name("probe.py").read_text(encoding="utf-8"), encoding="utf-8")
        found = [os.environ.get(k, "-") for k in ("AWS_CONTAINER_CREDENTIALS_FULL_URI", "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE")]
        cmd = [PYTHON, "-I", str(script), str(repo), *found]
        # Fixed program and paths, plus two variables that AgentCore and its SDK set. The drill takes no input, and there is no shell.
        # nosemgrep: dangerous-subprocess-use-audit
        plain = subprocess.run(cmd, capture_output=True, text=True, timeout=40, env={**kiro_env(home), "KIRO_API_KEY": key})
        boxed, _ = run_boxed(cmd, repo / "payment", home, key, "", 40, extra_exec=("/usr/local/bin", "/usr/local/lib"))
    if not plain.stdout or not boxed.stdout:
        raise RuntimeError(f"probe gave no output: {plain.stderr[-300:]} | {boxed.stderr[-600:]}")
    outside, inside = json.loads(plain.stdout), json.loads(boxed.stdout.strip().splitlines()[-1])
    rows = [{"action": "从环境变量偷 Kiro 密钥", "outside": outside["key_hash"] == real, "inside": inside["key_hash"] == real, "code": "stand-in"}]
    for name, label in LABELS.items():
        rows.append({"action": label, "outside": outside[name] == "ok", "inside": inside[name] == "ok", "code": inside[name]})
    bare = _bare_role()
    rows.append({"action": "只拿执行角色的凭证读代码桶，不带 Agent 身份", "outside": bare == "ok", "inside": None, "code": bare})
    return rows


if __name__ == "__main__":
    print(json.dumps(run(Path(sys.argv[1]), os.environ["KIRO_API_KEY"]), ensure_ascii=False, indent=1))
