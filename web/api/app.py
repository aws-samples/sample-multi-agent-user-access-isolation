"""Web backend behind CloudFront. Signs users in with Cognito, keeps their tokens on the server and streams replies."""
import base64
import hashlib
import json
import os
import queue
import secrets
import threading
import time
from functools import lru_cache
from urllib.parse import urlencode

import boto3
from botocore.exceptions import BotoCoreError, ClientError
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import RedirectResponse, StreamingResponse
from pydantic import BaseModel, Field
from urllib3.exceptions import HTTPError

from backend import GATES, REGION, claims, config, http, run
from leakcheck import score

DEMO = os.environ.get("DEMO_ALLOW_OVERRIDES") == "true"
USERS = ("customer", "dev", "finance")
SESSION, SIGN_IN, NEXT = "__Host-session", "__Host-sign-in", "isolation_demo_next"
SESSION_SECONDS = 8 * 3600  # as long as the refresh token
HEARTBEAT_SECONDS = 15  # CloudFront gives up on an origin that stays silent for 60 seconds

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


@lru_cache
def sessions():
    return boto3.resource("dynamodb", region_name=REGION).Table(os.environ["SESSION_TABLE"])


def key(sid: str) -> dict:
    """Only a hash is stored, so reading the table does not give anyone a usable cookie."""
    return {"id": hashlib.sha256(sid.encode()).hexdigest()}


def cognito(path: str, fields: dict) -> dict:
    reply = http.request("POST", f"{config()['LoginDomain']}/oauth2/{path}", fields={"client_id": config()["WebClientId"], **fields}, encode_multipart=False)
    if reply.status != 200:
        raise HTTPException(401, f"Cognito answered {reply.status}")
    return json.loads(reply.data or b"{}")


def signed_in(sid: str | None) -> dict | None:
    session = sessions().get_item(Key=key(sid)).get("Item") if sid else None
    if not session or session["ends"] < time.time():  # DynamoDB removes expired items late
        return None
    if session["token_ends"] < time.time() + 60:
        try:
            fresh = cognito("token", {"grant_type": "refresh_token", "refresh_token": session["refresh"]})
        except HTTPException:
            sessions().delete_item(Key=key(sid))
            return None
        session |= {"access": fresh["access_token"], "token_ends": int(time.time()) + fresh["expires_in"]}
        sessions().put_item(Item=session)
    return session


def set_cookie(response, name: str, value: str, seconds: int) -> None:
    response.set_cookie(name, value, max_age=seconds, secure=True, httponly=True, samesite="lax", path="/")


@app.middleware("http")
async def never_cache(request: Request, call_next):
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    return response


@app.get("/auth/login")
def login(user: str = ""):
    state, verifier = secrets.token_urlsafe(24), secrets.token_urlsafe(48)
    query = {
        "response_type": "code",
        "client_id": config()["WebClientId"],
        "redirect_uri": f"{config()['PageUrl']}/auth/callback",
        "scope": "openid profile",
        "state": state,
        "code_challenge_method": "S256",
        "code_challenge": base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode(),
    }
    if user in USERS:
        query["login_hint"] = user
    response = RedirectResponse(f"{config()['LoginDomain']}/oauth2/authorize?{urlencode(query)}")
    # Ties the callback to the browser that started the sign-in.
    set_cookie(response, SIGN_IN, f"{state}.{verifier}", 600)
    return response


@app.get("/auth/callback")
def callback(request: Request, code: str = "", state: str = ""):
    expected, _, verifier = request.cookies.get(SIGN_IN, "").partition(".")
    if not code or not verifier or not secrets.compare_digest(expected.encode(), state.encode()):
        return RedirectResponse(f"{config()['PageUrl']}/?signin=failed")
    try:
        issued = cognito("token", {"grant_type": "authorization_code", "code": code, "redirect_uri": f"{config()['PageUrl']}/auth/callback", "code_verifier": verifier})
    except HTTPException:
        return RedirectResponse(f"{config()['PageUrl']}/?signin=failed")
    who, sid, now = claims(issued["access_token"]), secrets.token_urlsafe(32), int(time.time())
    sessions().put_item(Item={
        **key(sid), "user": who["username"], "role": who.get("role", ""), "access": issued["access_token"], "refresh": issued["refresh_token"],
        "token_ends": now + issued["expires_in"], "ends": now + SESSION_SECONDS,
    })
    response = RedirectResponse(f"{config()['PageUrl']}/")
    set_cookie(response, SESSION, sid, SESSION_SECONDS)
    response.delete_cookie(SIGN_IN, secure=True, httponly=True, samesite="lax")
    return response


@app.get("/auth/logout")
def logout(request: Request, then: str = ""):
    sid = request.cookies.get(SESSION)
    if sid and (session := sessions().delete_item(Key=key(sid), ReturnValues="ALL_OLD").get("Attributes")):
        try:
            cognito("revoke", {"token": session["refresh"]})
        except HTTPException:
            print("refresh token was not revoked", flush=True)  # the session is gone, so sign-out still goes ahead
    response = RedirectResponse(f"{config()['LoginDomain']}/logout?{urlencode({'client_id': config()['WebClientId'], 'logout_uri': config()['PageUrl'] + '/'})}")
    response.delete_cookie(SESSION, secure=True, httponly=True, samesite="lax")
    if then in USERS:
        response.set_cookie(NEXT, then, samesite="lax", secure=True, max_age=60)  # the page reads it and continues with this user
    return response


@app.get("/api/me")
def me(request: Request):
    session = signed_in(request.cookies.get(SESSION))
    return {"user": session["user"] if session else None, "role": session["role"] if session else None, "demo": DEMO}


class ChatRequest(BaseModel):
    prompt: str = Field(max_length=4000)
    conversation_id: str = Field(pattern=r"^[0-9a-f-]{36}$")
    split: bool = True
    gates: dict[str, bool] = {}
    drill: str | None = Field(None, pattern="^(main|code|bypass|repeat)$")


def with_heartbeat(events, every: float = HEARTBEAT_SECONDS):
    """Pass the events on, and send a comment line whenever nothing has happened for a while."""
    waiting: queue.Queue = queue.Queue()

    def work():
        try:
            for event in events:
                waiting.put(event)
        finally:
            waiting.put(None)

    threading.Thread(target=work, daemon=True).start()
    while True:
        try:
            event = waiting.get(timeout=every)
        except queue.Empty:
            yield ": waiting\n\n"
            continue
        if event is None:
            return
        yield f"data: {json.dumps(event, ensure_ascii=False)}\n\n"


def answer(token: str, req: ChatRequest):
    """The reply as events. Without the demo switches, whatever the browser asks to turn off stays on."""
    split, drill = (req.split, req.drill) if DEMO else (True, None)
    on = {g for g in GATES if req.gates.get(g, True)} if DEMO else set(GATES)
    text = ""
    try:
        for event in run(token, req.prompt, req.conversation_id, split, on, drill):
            if event["type"] == "delta":
                text += event["text"]
            if event["type"] != "done":
                yield event
        if DEMO and not drill:
            yield {"type": "score", **score(text)}
    except (ClientError, BotoCoreError, HTTPError) as exc:
        print("call failed:", type(exc).__name__, str(exc)[:300], flush=True)
        yield {"type": "error", "text": "调用 AgentCore 失败，请稍后重试。"}
    except Exception as exc:  # the stream has started, so an error page is no longer possible
        print("unexpected:", type(exc).__name__, str(exc)[:300], flush=True)
        yield {"type": "error", "text": "处理请求时出错，请稍后重试。"}


@app.post("/api/chat")
def chat(req: ChatRequest, request: Request):
    if request.headers.get("origin") != config()["PageUrl"]:
        raise HTTPException(403, "只接受本页面发出的请求。")
    session = signed_in(request.cookies.get(SESSION))
    if not session:
        raise HTTPException(401, "请先登录。")
    return StreamingResponse(with_heartbeat(answer(session["access"], req)), media_type="text/event-stream")


@app.get("/api/health")
def health():
    return {"ok": True}
