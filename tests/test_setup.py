"""The deployment steps, with AWS replaced by stand-ins."""
import importlib.util
import string
from pathlib import Path
from types import SimpleNamespace

import pytest
from botocore.exceptions import ClientError

spec = importlib.util.spec_from_file_location("setup_handler", Path(__file__).resolve().parent.parent / "infra/setup/handler.py")
setup = importlib.util.module_from_spec(spec)
spec.loader.exec_module(setup)


def event(request, **props):
    return {"RequestType": request, "ResourceProperties": props}


def test_password_is_strong_and_reaches_both_places(monkeypatch):
    seen, stored = {}, []
    clients = {
        "secretsmanager": SimpleNamespace(put_secret_value=lambda SecretId, SecretString: stored.append(SecretString)),
        "cognito-idp": SimpleNamespace(admin_set_user_password=lambda **k: seen.update({k["Username"]: k["Password"]})),
    }
    monkeypatch.setattr(setup.boto3, "client", clients.__getitem__)
    props = {"Task": "password", "SecretArn": "s", "UserPoolId": "p", "Users": ["a", "b"]}
    assert setup.handler(event("Create", **props), None) == {}
    assert seen == {"a": stored[0], "b": stored[0]}
    assert len(stored[0]) == 20 and all(set(stored[0]) & set(kind) for kind in (string.ascii_lowercase, string.ascii_uppercase, string.digits, setup.SYMBOLS))
    setup.handler(event("Update", **props), None)
    setup.handler(event("Delete", **props), None)
    assert len(stored) == 1


@pytest.mark.parametrize(("status", "failed", "fine"), [("COMPLETE", 0, True), ("COMPLETE", 1, False), ("FAILED", 0, False)])
def test_ingestion_problems_stop_the_deployment(monkeypatch, status, failed, fine):
    job = {"ingestionJobId": "j", "status": status, "statistics": {"numberOfDocumentsFailed": failed}}
    bedrock = SimpleNamespace(
        start_ingestion_job=lambda **_: {"ingestionJob": {"ingestionJobId": "j", "status": "STARTING"}},
        get_ingestion_job=lambda **_: {"ingestionJob": job},
    )
    monkeypatch.setattr(setup.boto3, "client", lambda _: bedrock)
    monkeypatch.setattr(setup.time, "sleep", lambda _: None)
    call = event("Create", Task="ingest", KnowledgeBaseId="k", DataSourceId="d")
    if fine:
        setup.handler(call, None)
    else:
        with pytest.raises(RuntimeError):
            setup.handler(call, None)


def refusal(code):
    return ClientError({"Error": {"Code": code}}, "Call")


def test_pauses_grow_and_stay_within_the_limit():
    waits = list(setup.pauses(30))
    assert waits == [1, 2, 4, 8, 10, 5]
    assert setup.PERMISSION_WAIT_S + setup.INGESTION_WAIT_S < 14 * 60  # the function's timeout, in infra/lib/setup.ts


def test_an_endless_ingestion_fails_in_time(monkeypatch):
    job = {"ingestionJob": {"ingestionJobId": "j", "status": "IN_PROGRESS"}}
    waits = []
    monkeypatch.setattr(setup.boto3, "client", lambda _: SimpleNamespace(start_ingestion_job=lambda **_: job, get_ingestion_job=lambda **_: job))
    monkeypatch.setattr(setup.time, "sleep", waits.append)
    with pytest.raises(RuntimeError, match="IN_PROGRESS"):
        setup.ingest("k", "d")
    assert sum(waits) == setup.INGESTION_WAIT_S


def test_only_a_missing_permission_is_retried(monkeypatch):
    waits, answers = [], [refusal("AccessDeniedException"), refusal("AccessDeniedException"), "done"]
    monkeypatch.setattr(setup.time, "sleep", waits.append)

    def call(error=None):
        answer = error or answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer

    assert setup.patiently(call) == "done" and waits == [1, 2]
    with pytest.raises(ClientError):
        setup.patiently(call, error=refusal("ValidationException"))
    assert waits == [1, 2]
    with pytest.raises(ClientError):
        setup.patiently(call, error=refusal("AccessDeniedException"))
    assert sum(waits) == 3 + setup.PERMISSION_WAIT_S
