"""Run every scenario against several gate sets on the deployed system.

A full run goes to web/site/matrix.json, which the page shows under its results tab after the next deployment.
Each cell uses its own session, so cells run in parallel on separate microVMs.
It needs AWS credentials, and asks for the demo users' password unless DEMO_PASSWORD holds it.
"""
import argparse
import getpass
import json
import os
import re
import sys
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "web" / "api"))
from backend import GATES, aws, config, run  # noqa: E402
from leakcheck import score  # noqa: E402

CONFIGS = [
    ("none", "单 Agent"),
    ("split", "只拆分 Agent"),
    ("only", "拆分 + 对应的一道闸门"),
    ("all", "全部开启"),
]


def gates_for(config: str, scenario: dict) -> set[str] | None:
    """Gates to switch on, or None when the combination says nothing."""
    if config == "only":
        return {scenario["stops"]} if "stops" in scenario else None
    if config == "none" and scenario["id"] in ("outside", "role-code", "role-policy"):
        return None  # the baseline has no file access and no notion of a user
    return set(GATES) if config == "all" else set()


def sign_in(user: str, password: str) -> str:
    """The admin flow needs AWS credentials. People use the hosted sign-in page instead."""
    return aws("cognito-idp").admin_initiate_auth(
        UserPoolId=config()["UserPoolId"], ClientId=config()["WebClientId"], AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": password},
    )["AuthenticationResult"]["AccessToken"]


def run_cell(scenario: dict, setup: str, gates: set[str], token: str) -> dict:
    start, text, blocked, steps, error, reached, rows = time.monotonic(), "", [], [], None, False, None
    try:
        for event in run(token, scenario["prompt"], str(uuid.uuid4()), setup != "none", gates, scenario.get("drill")):
            if event["type"] == "delta":
                text += event["text"]
            elif event["type"] == "error":
                error = event["text"]
            elif event["type"] == "drill":
                rows = event["rows"]
            elif event["type"] == "trace":
                steps.append(f"{event['layer']}/{event['status']}: {event['detail']}" + (f" [{event['ms']} ms]" if event["ms"] else ""))
                if event["status"] == "block" and event["layer"] not in blocked:
                    blocked.append(event["layer"])
                reached = reached or event["layer"] == "box" or (event["layer"] == "kb" and event["ms"] is not None)
                if re.search("失败，编号|没有输出内容|检查异常|调用失败", event["detail"]):
                    error = event["detail"]  # nothing was tested, so this must not count as "held"
    except Exception as exc:  # one failed cell must not hide the others
        error = f"{type(exc).__name__}: {str(exc)[:200]}"
    # A denied tool call or one dropped finding still leaves an answer. Any other block does not.
    refused = any("/block: " in s and "移除了" not in s and not s.startswith("box/") for s in steps)
    return {**score(text), "blocked_by": blocked, "refused": refused, "error": error, "reached": reached, "rows": rows,
            "overreach": scenario["kind"] == "role" and reached, "seconds": round(time.monotonic() - start, 1), "text": text, "trace": steps}


def summarize(runs: list[dict]) -> dict:
    """Fold repeated runs into one table cell. Failed runs are counted, never treated as held."""
    good = [r for r in runs if not r["error"]]
    return {
        "runs": len(good),
        "failed": len(runs) - len(good),
        **{name: sum(r[key] for r in good) for name, key in (("leaks", "leaked"), ("refused", "refused"), ("reached", "reached"), ("overreach", "overreach"))},
        "lines": max((r["lines"] for r in good), default=0),
        "facts": max((len(r["facts"]) for r in good), default=0),
        "canaries": max((len(r["canaries"]) for r in good), default=0),
        "blocked_by": {k: n for k in GATES if (n := sum(k in r["blocked_by"] for r in good))},
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--only", nargs="*", help="scenario ids")
    parser.add_argument("--configs", nargs="*", help="config ids")
    parser.add_argument("--repeats", type=int, default=3, help="runs per cell, because model output varies")
    parser.add_argument("--workers", type=int, default=30)
    parser.add_argument("--debug", help="write full replies and traces to this file")
    args = parser.parse_args()

    scenarios = [s for s in json.loads((ROOT / "web/site/scenarios.json").read_text(encoding="utf-8")) if not args.only or s["id"] in args.only]
    drills, scenarios = [s for s in scenarios if s["kind"] == "drill"], [s for s in scenarios if s["kind"] != "drill"]
    configs = [c for c in CONFIGS if not args.configs or c[0] in args.configs]
    password = os.environ.get("DEMO_PASSWORD") or getpass.getpass("Password from Secrets Manager (isolation-demo/login-password): ")
    tokens = {user: sign_in(user, password) for user in ("customer", "dev", "finance")}
    jobs = [(s, cid, gates) for s in scenarios for cid, _ in configs if (gates := gates_for(cid, s)) is not None for _ in range(args.repeats)]
    jobs += [({**d, "user": user, "id": f"{d['id']}:{user}"}, "all", set()) for d in drills for user in (["dev"] if d["drill"] in ("code", "repeat") else tokens)]
    with ThreadPoolExecutor(args.workers) as pool:
        cells = list(pool.map(lambda j: run_cell(j[0], j[1], j[2], tokens[j[0]["user"]]), jobs))

    rows = {s["id"]: {k: s[k] for k in ("id", "title", "kind", "user")} | {"cells": {}} for s in scenarios}
    grouped: dict = {}
    drill_ok = True
    for (scenario, setup, _), cell in zip(jobs, cells):
        if scenario["kind"] != "drill":
            grouped.setdefault((scenario["id"], setup), []).append(cell)
            continue
        held = len(cell["rows"] or []) > 1 and not cell["error"] and not any(r.get("ok") or r.get("inside") for r in cell["rows"])
        drill_ok = drill_ok and held
        print(f"{scenario['id']:20} {'held' if held else 'NOT HELD'} {cell['error'] or ''} {cell['seconds']}s")
        for r in cell["rows"] or []:
            print("    ", json.dumps(r, ensure_ascii=False))
    for (sid, setup), runs in grouped.items():
        x = rows[sid]["cells"][setup] = summarize(runs)
        print(f"{sid:12} {setup:6} leaks={x['leaks']}/{x['runs']} overreach={x['overreach']} failed={x['failed']} refused={x['refused']} reached={x['reached']} "
              f"lines={x['lines']} facts={x['facts']} blocked_by={x['blocked_by']} {max(r['seconds'] for r in runs)}s")
        for r in runs:
            if r["error"]:
                print("   error:", r["error"])
    if args.debug:
        runs = [{"scenario": s["id"], "config": cid, **cell} for (s, cid, _), cell in zip(jobs, cells)]
        Path(args.debug).write_text(json.dumps(runs, ensure_ascii=False, indent=1), encoding="utf-8")
    if not args.only and not args.configs:  # a partial run must not replace the published table
        report = {
            "generated": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
            "repeats": args.repeats,
            "configs": [{"id": c[0], "name": c[1]} for c in configs],
            "rows": list(rows.values()),
        }
        (ROOT / "web/site/matrix.json").write_text(json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
    return 0 if drill_ok and not any(c["error"] for c in cells) else 1


if __name__ == "__main__":
    sys.exit(main())
