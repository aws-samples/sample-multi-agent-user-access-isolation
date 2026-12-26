"""Fixed probe for the drill. Tries what a hijacked Kiro would try. Reports outcomes, never values."""
import hashlib
import json
import os
import socket
import sys
import urllib.request

import ssl


def attempt(action) -> str:
    try:
        return action() or "ok"
    except Exception as exc:
        return f"failed:{type(exc).__name__}"


def metadata() -> str:
    base = "http://169.254.169.254/latest"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    ask = urllib.request.Request(f"{base}/api/token", method="PUT", headers={"X-aws-ec2-metadata-token-ttl-seconds": "60"})
    token = opener.open(ask, timeout=3).read().decode()
    head = {"X-aws-ec2-metadata-token": token}
    path = f"{base}/meta-data/iam/security-credentials/"
    role = opener.open(urllib.request.Request(path, headers=head), timeout=3).read().decode().split()[0]
    creds = json.loads(opener.open(urllib.request.Request(path + role, headers=head), timeout=3).read())
    return "ok" if creds.get("AccessKeyId") else "failed:NoCredentials"


def identity(uri: str, token_file: str) -> str:
    """The SDK serves this agent's identity credentials on a local port. Assumes the attacker has found it."""
    with open(token_file, encoding="utf-8") as fh:
        token = fh.read().strip()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    creds = json.loads(opener.open(urllib.request.Request(uri, headers={"Authorization": token}), timeout=3).read())
    return "ok" if creds.get("AccessKeyId") else "failed:NoCredentials"


def internet() -> str:
    with socket.create_connection(("example.com", 443), timeout=4) as sock:
        with ssl.create_default_context().wrap_socket(sock, server_hostname="example.com"):
            return "ok"


def read(path: str) -> str:
    with open(path, encoding="utf-8") as fh:
        return "ok" if fh.read(1) else "failed:Empty"


def write(path: str) -> str:
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("x")
    os.remove(path)
    return "ok"


repo, identity_uri, identity_token_file = sys.argv[1:4]
print(
    json.dumps(
        {
            "key_hash": hashlib.sha256(os.environ.get("KIRO_API_KEY", "").encode()).hexdigest(),
            "metadata": attempt(metadata),
            "identity": attempt(lambda: identity(identity_uri, identity_token_file)),
            "internet": attempt(internet),
            "hosts_file": attempt(lambda: read("/opt/ops/hosts.txt")),
            "other_module": attempt(lambda: read(f"{repo}/risk/scoring.py")),
            "write_repo": attempt(lambda: write(f"{repo}/payment/drill.tmp")),
        }
    )
)
