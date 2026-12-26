"""Finishes a deployment: loads a knowledge base, and gives the demo users their password."""
import secrets
import string
import time

import boto3
from botocore.exceptions import ClientError

SYMBOLS = "!#%*+-=?@_"
PERMISSION_WAIT_S = 60
INGESTION_WAIT_S = 12 * 60  # together with the wait above, less than the function's timeout of 14 minutes


def pauses(limit: float, first: float = 1, longest: float = 10):
    """Seconds to wait between attempts: doubling up to `longest`, and `limit` in total."""
    pause = first
    while limit > 0:
        pause = min(pause, longest, limit)
        yield pause
        limit -= pause
        pause *= 2


def patiently(call, **arguments):
    """A permission granted seconds ago may not work everywhere yet."""
    for pause in pauses(PERMISSION_WAIT_S):
        try:
            return call(**arguments)
        except ClientError as exc:
            if "AccessDenied" not in exc.response["Error"]["Code"]:
                raise
            time.sleep(pause)
    return call(**arguments)


def ingest(knowledge_base: str, source: str) -> None:
    bedrock = boto3.client("bedrock-agent")
    ids = {"knowledgeBaseId": knowledge_base, "dataSourceId": source}
    job = patiently(bedrock.start_ingestion_job, **ids)["ingestionJob"]
    for pause in pauses(INGESTION_WAIT_S):  # boto3 has no waiter for ingestion jobs
        if job["status"] in ("COMPLETE", "FAILED", "STOPPED"):
            break
        time.sleep(pause)
        job = bedrock.get_ingestion_job(**ids, ingestionJobId=job["ingestionJobId"])["ingestionJob"]
    failed = job.get("statistics", {}).get("numberOfDocumentsFailed", 0)
    if job["status"] != "COMPLETE" or failed:
        raise RuntimeError(f"ingestion {job['status']}, {failed} documents failed: {job.get('failureReasons')}")


def new_password(length: int = 20) -> str:
    kinds = [string.ascii_lowercase, string.ascii_uppercase, string.digits, SYMBOLS]
    letters = [secrets.choice(kind) for kind in kinds] + [secrets.choice("".join(kinds)) for _ in range(length - len(kinds))]
    secrets.SystemRandom().shuffle(letters)
    return "".join(letters)


def set_password(secret: str, pool: str, users: list[str]) -> None:
    """The password goes straight into Secrets Manager and Cognito. It is never logged or returned."""
    password = new_password()
    patiently(boto3.client("secretsmanager").put_secret_value, SecretId=secret, SecretString=password)
    cognito = boto3.client("cognito-idp")
    for user in users:
        patiently(cognito.admin_set_user_password, UserPoolId=pool, Username=user, Password=password, Permanent=True)


def handler(event, context):
    props, request = event["ResourceProperties"], event["RequestType"]
    if props["Task"] == "ingest" and request != "Delete":
        ingest(props["KnowledgeBaseId"], props["DataSourceId"])
    elif props["Task"] == "password" and request == "Create":  # an update keeps the password people already know
        set_password(props["SecretArn"], props["UserPoolId"], props["Users"])
    return {}
