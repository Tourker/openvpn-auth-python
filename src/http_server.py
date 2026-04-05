import logging
import ssl
import os
from aiohttp import web
from oauth2 import exchange_code, get_userinfo, validate_common_name
from storage import save_refresh_token
from config import TEMPLATES_DIR

logger = logging.getLogger(__name__)

pending_auths: dict = {}

CLOSE_HTML: str = ""
ERROR_HTML: str = ""


def load_templates():
    global CLOSE_HTML, ERROR_HTML

    success_path = os.path.join(TEMPLATES_DIR, "success.html")
    error_path = os.path.join(TEMPLATES_DIR, "error.html")

    for path in (success_path, error_path):
        if not os.path.exists(path):
            raise FileNotFoundError(f"Template not found: {path}")

    with open(success_path, "r", encoding="utf-8") as f:
        CLOSE_HTML = f.read()

    with open(error_path, "r", encoding="utf-8") as f:
        ERROR_HTML = f.read()

    logger.info(f"Templates loaded from {TEMPLATES_DIR}")


def render_error(message: str) -> str:
    return ERROR_HTML.replace("{error}", message)


async def handle_start(request: web.Request) -> web.Response:
    from oauth2 import get_auth_url
    state = request.query.get("s")
    if not state or state not in pending_auths:
        return web.Response(
            text=render_error("Session expired. Please reconnect VPN."),
            content_type="text/html",
            status=400
        )
    auth_url = await get_auth_url(state)
    raise web.HTTPFound(location=auth_url)


async def handle_callback(request: web.Request) -> web.Response:
    state = request.query.get("state")
    code = request.query.get("code")
    error = request.query.get("error")

    if error:
        logger.warning(f"OAuth2 error in callback: {error}")
        if state and state in pending_auths:
            pending_auths[state]["future"].set_result({"success": False, "error": error})
        return web.Response(
            text=render_error(error),
            content_type="text/html"
        )

    if not state or not code:
        return web.Response(
            text=render_error("Missing state or code"),
            content_type="text/html",
            status=400
        )

    if state not in pending_auths:
        logger.warning(f"Unknown state in callback: {state}")
        return web.Response(
            text=render_error("Session expired or unknown. Please reconnect VPN."),
            content_type="text/html",
            status=400
        )

    pending = pending_auths[state]
    common_name = pending["common_name"]
    device_id = pending.get("device_id", "")

    try:
        tokens = await exchange_code(code)
        userinfo = await get_userinfo(tokens["access_token"])

        if not validate_common_name(userinfo, common_name):
            logger.warning(f"Common name mismatch for {common_name}")
            pending["future"].set_result({"success": False, "error": "User mismatch"})
            return web.Response(
                text=render_error("User mismatch. Please use correct account."),
                content_type="text/html",
                status=403
            )

        refresh_token = tokens.get("refresh_token")
        if refresh_token:
            save_refresh_token(common_name, refresh_token, device_id=device_id)

        pending["future"].set_result({"success": True, "userinfo": userinfo})
        logger.info(f"Successful OAuth2 authorization for {common_name} device={device_id!r}")
        return web.Response(text=CLOSE_HTML, content_type="text/html")

    except Exception as e:
        logger.error(f"Error processing callback for {common_name}: {e}")
        if not pending["future"].done():
            pending["future"].set_result({"success": False, "error": str(e)})
        return web.Response(
            text=render_error("Internal error. Please try again."),
            content_type="text/html",
            status=500
        )
    finally:
        pending_auths.pop(state, None)


async def start_http_server(host: str, port: int):
    load_templates()

    app = web.Application()
    app.router.add_get("/start", handle_start)
    app.router.add_get("/callback", handle_callback)
    app.router.add_get("/health", lambda r: web.Response(text="ok"))

    runner = web.AppRunner(app)
    await runner.setup()

    ssl_context = None
    cert = os.getenv("HTTP_CERT", "")
    key = os.getenv("HTTP_KEY", "")
    if cert and key and os.path.exists(cert) and os.path.exists(key):
        ssl_context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        ssl_context.load_cert_chain(cert, key)
        logger.info(f"TLS enabled with cert: {cert}")
    else:
        logger.warning("TLS disabled - running HTTP (set HTTP_CERT and HTTP_KEY for HTTPS)")

    site = web.TCPSite(runner, host, port, ssl_context=ssl_context)
    await site.start()

    proto = "https" if ssl_context else "http"
    logger.info(f"HTTP server started on {proto}://{host}:{port}")
    return runner