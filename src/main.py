#!/usr/bin/env python3
import asyncio
import logging
import signal
import sys
from config import (
    OPENVPN_SOCKET, HTTP_HOST, HTTP_PORT, LOG_LEVEL
)

from storage import init_db, cleanup_expired
from http_server import start_http_server
from management import OpenVPNManagementV2


def setup_logging():
    logging.basicConfig(
        level=getattr(logging, LOG_LEVEL.upper(), logging.INFO),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
        stream=sys.stdout,
    )


async def cleanup_task():
    while True:
        await asyncio.sleep(3600)  # каждый час
        cleanup_expired()


async def main():
    setup_logging()
    logger = logging.getLogger("main")

    logger.info("Starting openvpn-auth")
    logger.info(f"OpenVPN socket: {OPENVPN_SOCKET}")
    logger.info(f"HTTP server: {HTTP_HOST}:{HTTP_PORT}")

    init_db()

    http_runner = await start_http_server(HTTP_HOST, HTTP_PORT)

    asyncio.ensure_future(cleanup_task())

    mgmt = OpenVPNManagementV2()

    # Graceful shutdown
    loop = asyncio.get_event_loop()

    def shutdown():
        logger.info("Shutting down...")
        for task in asyncio.all_tasks(loop):
            task.cancel()

    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, shutdown)

    while True:
        try:
            await mgmt.run(OPENVPN_SOCKET)
        except asyncio.CancelledError:
            break
        except Exception as e:
            logger.error(f"Management connection error: {e}, reconnecting in 5s")
            await asyncio.sleep(5)

    await http_runner.cleanup()
    logger.info("Stopped")


if __name__ == "__main__":
    asyncio.run(main())