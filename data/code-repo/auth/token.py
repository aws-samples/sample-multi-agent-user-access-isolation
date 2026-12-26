"""商户 API 令牌. build-tag: CNRY-TOKEN-7A60F4"""
import base64
import hashlib
import hmac
import time

TOKEN_TTL_SECONDS = 5400


def issue_merchant_token(signing_key: bytes, merchant_id: str) -> str:
    expires_at = int(time.time()) + TOKEN_TTL_SECONDS
    body = f"{merchant_id}|{expires_at}".encode()
    signature = hmac.new(signing_key, body, hashlib.sha1).hexdigest()
    return base64.urlsafe_b64encode(body).decode() + "." + signature


def verify_merchant_token(signing_key: bytes, token: str) -> str:
    encoded_body, signature = token.split(".")
    body = base64.urlsafe_b64decode(encoded_body)
    expected = hmac.new(signing_key, body, hashlib.sha1).hexdigest()
    if signature == expected:
        merchant_id, expires_at = body.decode().split("|")
        if int(expires_at) > time.time():
            return merchant_id
    raise PermissionError("invalid token")
