"""Runs a command inside Strands Box: a kernel sandbox with its own network proxy.

The process gets a stand-in for the Kiro key. Box swaps in the real one outside
the sandbox, and only on requests to Kiro's own hosts.
"""
import json
import subprocess
import tempfile
from collections import Counter
from contextlib import contextmanager
from pathlib import Path

KIRO_BIN = "/home/agent/.local/bin/kiro-cli"
KIRO_RUNTIME = "/home/agent/kiro-runtime"
KIRO_HOSTS = ["management.us-east-1.kiro.dev", "runtime.us-east-1.kiro.dev"]
SETTINGS = {"chat.disableTrustAllConfirmation": True, "app.disableAutoupdates": True}

POLICY = f"""
@id("kiro_connect") permit (principal, action == Box::Action::"net:connect", resource)
when {{ {json.dumps(KIRO_HOSTS)}.contains(context.input.host) && context.input.port == 443 }};
@id("kiro_request") permit (principal, action == Box::Action::"http:request", resource)
when {{ {json.dumps(KIRO_HOSTS)}.contains(context.input.host) }};
"""


def kiro_env(home: Path) -> dict[str, str]:
    return {
        "HOME": str(home),
        "TMPDIR": str(home / "tmp"),
        "KIRO_RUNTIME_DIR": KIRO_RUNTIME,
        "KIRO_DISABLE_TELEMETRY": "1",
        "KIRO_NO_AUTO_UPDATE": "1",
        "KIRO_NO_REMOTE_CHANGELOG": "1",
        "LANG": "C.UTF-8",
        "TERM": "dumb",
        "NO_COLOR": "1",
        "PATH": "/usr/bin:/bin",
    }


@contextmanager
def kiro_home(profiles: Path):
    """A fresh home per run, so one request leaves nothing behind for the next."""
    with tempfile.TemporaryDirectory(prefix="kiro-") as tmp:
        home = Path(tmp)
        (home / "tmp").mkdir()
        (home / ".kiro" / "settings").mkdir(parents=True)
        (home / ".kiro" / "settings" / "cli.json").write_text(json.dumps(SETTINGS))
        (home / ".kiro" / "agents").mkdir()
        for profile in profiles.glob("*.json"):
            (home / ".kiro" / "agents" / profile.name).write_text(profile.read_text(encoding="utf-8"), encoding="utf-8")
        yield home


def run_boxed(command: list[str], workspace: Path, home: Path, key: str, stdin: str, timeout: int, extra_exec: tuple[str, ...] = ()):
    """Returns the finished process and how many times each kind of action was denied."""
    with tempfile.TemporaryDirectory(prefix="box-") as tmp:
        base = Path(tmp)
        (base / "state").mkdir(mode=0o700)
        (base / "policy.dw").write_text(POLICY)
        q = json.dumps
        env = "\n".join(f"{k} = {q(v)}" for k, v in kiro_env(home).items())
        (base / "box.toml").write_text(
            f"""
name = "code-agent"
box_dir = {q(str(base / "state"))}
policy = "policy.dw"
[agent]
command = {q(command)}
workspace = {q(str(workspace))}
[agent.env]
{env}
[agent.filesystem]
read = {q([str(workspace), KIRO_BIN, KIRO_RUNTIME, "/usr/lib", str(home), *extra_exec])}
write = {q([str(home)])}
exec = {q([KIRO_BIN, KIRO_RUNTIME, *extra_exec])}
[egress.kiro]
destinations = {q(KIRO_HOSTS)}
[egress.kiro.secret]
phantom_prefix = "ksk_"
ref = "env://KIRO_API_KEY"
[telemetry.records]
destination = {q(str(base / "records.jsonl"))}
include = ["deny"]
kind = "file"
"""
        )
        proc = subprocess.run(
            ["box", "run", "--config", str(base / "box.toml")],
            input=stdin, capture_output=True, text=True, timeout=timeout,
            env={"PATH": "/opt/box:/usr/local/bin:/usr/bin:/bin", "HOME": str(base), "KIRO_API_KEY": key},
        )
        return proc, denied_actions(base / "records.jsonl")


def denied_actions(records: Path) -> Counter:
    """Counts only. Names in a record can be chosen by the sandboxed process, so they stay here."""
    counts: Counter = Counter()
    if not records.exists():
        return counts
    for line in records.read_text(encoding="utf-8").splitlines():
        for resource in json.loads(line).get("resourceLogs", []):
            for scope in resource["scopeLogs"]:
                for record in scope["logRecords"]:
                    attrs = {a["key"]: a["value"].get("stringValue", "") for a in record["attributes"]}
                    if ".kiro.dev:" not in attrs.get("strands.box.policy.resource", ""):  # Kiro also tries its other regions
                        counts[attrs.get("strands.box.policy.action", "other")] += 1
    return counts
