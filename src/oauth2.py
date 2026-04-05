import httpx
import secrets
import logging
from config import (
    OAUTH2_ISSUER, OAUTH2_CLIENT_ID, OAUTH2_CLIENT_SECRET,
    OAUTH2_SCOPES, HTTP_BASEURL
)

logger = logging.getLogger(__name__)

TOKEN_ENDPOINT = f"{OAUTH2_ISSUER}/protocol/openid-connect/token"
AUTH_ENDPOINT = f"{OAUTH2_ISSUER}/protocol/openid-connect/auth"
USERINFO_ENDPOINT = f"{OAUTH2_ISSUER}/protocol/openid-connect/userinfo"


def generate_state() -> str:
    return secrets.token_urlsafe(32)


def get_redirect_uri() -> str:
    return f"{HTTP_BASEURL.rstrip('/')}/callback"


async def get_auth_url(state: str) -> str:
    params = {
        "response_type": "code",
        "client_id": OAUTH2_CLIENT_ID,
        "redirect_uri": get_redirect_uri(),
        "scope": OAUTH2_SCOPES,
        "state": state,
        "max_age": "86400",
    }
    from urllib.parse import urlencode
    return f"{AUTH_ENDPOINT}?{urlencode(params)}"


async def exchange_code(code: str) -> dict:
    async with httpx.AsyncClient() as client:
        resp = await client.post(
            TOKEN_ENDPOINT,
            data={
                "grant_type": "authorization_code",
                "client_id": OAUTH2_CLIENT_ID,
                "client_secret": OAUTH2_CLIENT_SECRET,
                "redirect_uri": get_redirect_uri(),
                "code": code,
            },
            timeout=10
        )
        resp.raise_for_status()
        return resp.json()


async def refresh_tokens(refresh_token: str) -> dict | None:
    try:
        async with httpx.AsyncClient() as client:
            resp = await client.post(
                TOKEN_ENDPOINT,
                data={
                    "grant_type": "refresh_token",
                    "client_id": OAUTH2_CLIENT_ID,
                    "client_secret": OAUTH2_CLIENT_SECRET,
                    "refresh_token": refresh_token,
                },
                timeout=10
            )
            if resp.status_code == 200:
                logger.debug("Successfully refreshed tokens")
                return resp.json()
            else:
                logger.warning(f"Token refresh failed: {resp.status_code}")
                return None
    except Exception as e:
        logger.error(f"Token refresh error: {e}")
        return None


async def cli_auth_ropc(username: str, password: str, otp: str) -> dict | None:
    try:
        data = {
            "grant_type": "password",
            "client_id": OAUTH2_CLIENT_ID,
            "client_secret": OAUTH2_CLIENT_SECRET,
            "username": username,
            "password": password,
            "scope": "openid email profile",
        }
        if otp:
            data["totp"] = otp

        async with httpx.AsyncClient() as client:
            resp = await client.post(TOKEN_ENDPOINT, data=data, timeout=10)
            if resp.status_code == 200:
                logger.debug(f"ROPC auth successful for {username}")
                return resp.json()
            else:
                logger.warning(f"ROPC auth failed for {username}: {resp.status_code} {resp.text[:200]}")
                return None
    except Exception as e:
        logger.error(f"ROPC auth error for {username}: {e}")
        return None


async def get_userinfo(access_token: str) -> dict:
    async with httpx.AsyncClient() as client:
        resp = await client.get(
            USERINFO_ENDPOINT,
            headers={"Authorization": f"Bearer {access_token}"},
            timeout=10
        )
        resp.raise_for_status()
        return resp.json()


def validate_common_name(userinfo: dict, common_name: str) -> bool:
    from config import VALIDATE_COMMON_NAME_CLAIM
    claim_value = userinfo.get(VALIDATE_COMMON_NAME_CLAIM, "")
    if claim_value == common_name:
        return True
    logger.warning(f"CN mismatch: cert={common_name} claim={claim_value}")
    return False