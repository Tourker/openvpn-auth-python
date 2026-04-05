import asyncio
import logging
import base64
from oauth2 import refresh_tokens, get_userinfo, validate_common_name, generate_state, get_auth_url, cli_auth_ropc
from storage import get_refresh_token, save_refresh_token, delete_refresh_token
from http_server import pending_auths
from config import BYPASS_COMMON_NAMES, PENDING_AUTH_TIMEOUT, HTTP_BASEURL

logger = logging.getLogger(__name__)


def get_device_id(env: dict) -> str:
    return env.get("UV_UUID") or env.get("IV_HWADDR") or ""


class OpenVPNManagementV2:
    def __init__(self):
        self.reader = None
        self.writer = None
        self._send_lock = asyncio.Lock()
        self._sessions: dict[int, str] = {}
        self._current_block: dict | None = None
        self._current_env: dict = {}
        self._timeout_cooldown: dict[str, float] = {}  # cn -> время таймаута

    async def connect(self, addr: str):
        if addr.startswith("unix://"):
            path = addr[len("unix://"):]
            self.reader, self.writer = await asyncio.open_unix_connection(path)
        elif addr.startswith("tcp://"):
            host, port = addr[len("tcp://"):].rsplit(":", 1)
            self.reader, self.writer = await asyncio.open_connection(host, int(port))
        logger.info(f"Connected to OpenVPN management: {addr}")

    async def _send(self, cmd: str):
        async with self._send_lock:
            self.writer.write((cmd + "\n").encode())
            await self.writer.drain()
            logger.debug(f"→ {cmd[:200]}")

    async def client_auth(self, cid: int, kid: int, common_name: str):
        cn_b64 = base64.b64encode(common_name.encode()).decode()
        cmd = f"client-auth {cid} {kid}\r\npush \"auth-token-user {cn_b64}\"\r\nEND"
        await self._send(cmd)
        logger.info(f"✓ Accepted cid={cid} cn={common_name}")

    async def client_deny(self, cid: int, kid: int, reason: str = "Authorization failed"):
        safe_reason = reason.replace('"', '').replace('\n', ' ')[:80]
        await self._send(f'client-deny {cid} {kid} "{safe_reason}"')
        logger.warning(f"✗ Denied cid={cid} reason={reason[:100]}")

    async def _send_pending_auth(self, cid: int, kid: int, state: str):
        baseurl = HTTP_BASEURL.rstrip("/")
        short_url = f"{baseurl}/start?s={state}"
        cmd = f'client-pending-auth {cid} {kid} "WEB_AUTH::{short_url}" {PENDING_AUTH_TIMEOUT}'
        await self._send(cmd)

    async def _process_block(self, event_type: str, cid: int, kid: int, env: dict):
        common_name = env.get("common_name", "")
        if event_type == "CONNECT":
            await self.handle_connect(cid, kid, common_name, env)
        elif event_type == "ESTABLISHED":
            self._sessions[cid] = common_name
            logger.info(f"Client established: cid={cid} cn={common_name} ip={env.get('ifconfig_pool_remote_ip', '')}")
        elif event_type == "DISCONNECT":
            await self.handle_disconnect(cid, env)

    def _find_pending_state(self, common_name: str) -> str | None:
        """Найти state существующего browser flow для данного CN"""
        for state, data in pending_auths.items():
            if data["common_name"] == common_name:
                return state
        return None

    async def handle_connect(self, cid: int, kid: int, common_name: str, env: dict):
        logger.info(f"→ CONNECT cid={cid} cn={common_name}")
        logger.info(f"Platform info: IV_PLAT={env.get('IV_PLAT')} UV_UUID={env.get('UV_UUID')} IV_HWADDR={env.get('IV_HWADDR')}")
        self._sessions[cid] = common_name

        if common_name in BYPASS_COMMON_NAMES:
            logger.info(f"Bypass for {common_name}")
            await self.client_auth(cid, kid, common_name)
            return
        
        session_state = env.get("session_state", "")
        if session_state in {"AuthenticatedEmptyUser", "Authenticated"}:
            await self.client_auth(cid, kid, common_name)
            logger.info(f"✓ Token reauth accepted cid={cid} cn={common_name}")
            return

        username = env.get("username", "")
        password = env.get("password", "")

        # CLI flow — SCRV1:base64(password):base64(otp)
        if username and password.startswith("SCRV1:"):
            await self._cli_auth(cid, kid, common_name, username, password)
            return

        platform = env.get("IV_PLAT", "").lower()
        if platform in {"android", "ios"} or not platform:
            logger.info(f"Mobile/unknown client (IV_PLAT={platform!r}), forcing browser flow for {common_name}")
            device_id = get_device_id(env)
            await self._browser_flow_or_reuse(cid, kid, common_name, device_id)
            return

        device_id = get_device_id(env)
        logger.info(f"Desktop client, device_id={device_id!r}")

        refresh_token = get_refresh_token(common_name, device_id)

        if refresh_token:
            logger.info(f"Trying silent refresh for {common_name} device={device_id!r}")
            tokens = await refresh_tokens(refresh_token)

            if tokens:
                try:
                    userinfo = await get_userinfo(tokens["access_token"])
                    if validate_common_name(userinfo, common_name):
                        new_refresh = tokens.get("refresh_token")
                        if new_refresh:
                            save_refresh_token(common_name, new_refresh, device_id=device_id, update_expiry=False)
                        await self.client_auth(cid, kid, common_name)
                        logger.info(f"✓ Silent refresh OK for {common_name} device={device_id!r}")
                        return
                except Exception as e:
                    logger.error(f"Silent refresh error for {common_name}: {e}")

            logger.warning(f"Silent refresh failed for {common_name}, starting browser flow")
            delete_refresh_token(common_name, device_id)

        await self._browser_flow_or_reuse(cid, kid, common_name, device_id)

    async def _browser_flow_or_reuse(self, cid: int, kid: int, common_name: str, device_id: str):

        # Проверяем cooldown после таймаута — не открываем новое окно 5 минут
        cooldown_since = self._timeout_cooldown.get(common_name)
        if cooldown_since:
            elapsed = asyncio.get_event_loop().time() - cooldown_since
            if elapsed < 300:
                logger.info(f"Cooldown active for {common_name} ({int(300 - elapsed)}s left), denying without browser")
                await self.client_deny(cid, kid, "Please try again later")
                return
            self._timeout_cooldown.pop(common_name, None)

        existing_state = self._find_pending_state(common_name)

        if existing_state:
            logger.info(f"Reusing existing browser flow for {common_name}, updating cid={cid}")
            pending_auths[existing_state]["cid"] = cid
            pending_auths[existing_state]["kid"] = kid
            pending_auths[existing_state]["device_id"] = device_id
            await self._send_pending_auth(cid, kid, existing_state)
            return

        await self._start_browser_flow(cid, kid, common_name, device_id)

    async def _cli_auth(self, cid: int, kid: int, common_name: str, username: str, scrv1: str):
        try:
            parts = scrv1.split(":")
            if len(parts) != 3:
                raise ValueError("Invalid SCRV1 format")
            _, pwd_b64, otp_b64 = parts
            password = base64.b64decode(pwd_b64).decode()
            otp = base64.b64decode(otp_b64).decode()
        except Exception as e:
            logger.error(f"Failed to parse SCRV1 for {common_name}: {e}")
            await self.client_deny(cid, kid, "Invalid credentials format")
            return

        logger.info(f"CLI auth attempt for {common_name} (username={username})")
        tokens = await cli_auth_ropc(username, password, otp)

        if not tokens:
            logger.warning(f"CLI auth failed for {common_name}")
            await self.client_deny(cid, kid, "Invalid username, password or OTP")
            return

        try:
            userinfo = await get_userinfo(tokens["access_token"])
            if not validate_common_name(userinfo, common_name):
                logger.warning(f"CLI auth user mismatch for {common_name}")
                await self.client_deny(cid, kid, "User mismatch")
                return
        except Exception as e:
            logger.error(f"CLI auth userinfo error for {common_name}: {e}")
            await self.client_deny(cid, kid, "Auth error")
            return

        refresh_token = tokens.get("refresh_token")
        if refresh_token:
            save_refresh_token(common_name, refresh_token)

        await self.client_auth(cid, kid, common_name)
        logger.info(f"✓ CLI auth OK for {common_name}")

    async def _start_browser_flow(self, cid: int, kid: int, common_name: str, device_id: str):
        state = generate_state()
        loop = asyncio.get_event_loop()
        future = loop.create_future()
        pending_auths[state] = {
            "common_name": common_name,
            "device_id": device_id,
            "future": future,
            "cid": cid,
            "kid": kid,
        }
        await self._send_pending_auth(cid, kid, state)
        logger.info(f"Browser flow started for cid={cid} cn={common_name} device={device_id!r}")

        try:
            result = await asyncio.wait_for(future, timeout=PENDING_AUTH_TIMEOUT)

            current = pending_auths.pop(state, {})
            actual_cid = current.get("cid", cid)
            actual_kid = current.get("kid", kid)

            if result.get("success"):
                await self.client_auth(actual_cid, actual_kid, common_name)
            else:
                await self.client_deny(actual_cid, actual_kid, result.get("error", "Auth failed"))

        except asyncio.TimeoutError:
            logger.warning(f"Browser flow timeout for cn={common_name}")
            pending_auths.pop(state, None)
            self._timeout_cooldown[common_name] = asyncio.get_event_loop().time()
            await self.client_deny(cid, kid, "Authorization timeout")

    async def handle_disconnect(self, cid: int, env: dict):
        common_name = self._sessions.pop(cid, "unknown")
        logger.info(f"← DISCONNECT cid={cid} cn={common_name}")

    async def run(self, addr: str):
        await self.connect(addr)
        buffer = ""

        while True:
            try:
                data = await self.reader.read(8192)
                if not data:
                    logger.error("Management connection closed")
                    break
                buffer += data.decode("utf-8", errors="replace")
                while "\n" in buffer:
                    line, buffer = buffer.split("\n", 1)
                    line = line.rstrip("\r")
                    if line:
                        await self._handle_line(line)
            except asyncio.CancelledError:
                break
            except OSError as e:
                logger.error(f"Socket error: {e}")
                break
            except Exception as e:
                logger.error(f"Management error: {e}", exc_info=True)
                await asyncio.sleep(1)

    async def _handle_line(self, line: str):
        logger.debug(f"← {line[:120]}")

        if not line.startswith(">CLIENT:"):
            return

        content = line[len(">CLIENT:"):]

        if content.startswith("CONNECT,") or content.startswith("ESTABLISHED,") or \
           content.startswith("DISCONNECT,"):

            parts = content.split(",")
            event_type = parts[0]
            cid = int(parts[1]) if len(parts) > 1 else 0
            kid = int(parts[2]) if len(parts) > 2 else 1

            self._current_block = {"event_type": event_type, "cid": cid, "kid": kid}
            self._current_env = {}

        elif content.startswith("ENV,"):
            env_data = content[len("ENV,"):]

            if env_data == "END":
                if self._current_block:
                    block = self._current_block
                    env = self._current_env.copy()
                    self._current_block = None
                    self._current_env = {}
                    asyncio.ensure_future(
                        self._process_block(
                            block["event_type"],
                            block["cid"],
                            block["kid"],
                            env
                        )
                    )
            elif "=" in env_data:
                key, _, value = env_data.partition("=")
                self._current_env[key] = value