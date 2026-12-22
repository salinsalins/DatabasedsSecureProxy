import argparse
import asyncio
import logging
import os

from config import (
    CONTROL_ENABLED,
    CONTROL_HOST,
    CONTROL_PORT,
    PROXY_HOST,
    PROXY_PORT,
    PROXY_VERSION,
    STATS_WINDOW_SIZE,
    STATUS_FILE_PATH,
    TANGO_DEVICE_NAME,
    TANGO_NOTIFY_ENABLED,
)
from control import ControlServer
from journal import SyncJournal
from monitor import ProxyMonitor, TangoNotifier
from security import build_server_ssl_context
from session import ClientSession, RuntimeConfig
from stats import ProxyStats

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"
)
logger = logging.getLogger("TangoDualProxy")

TLS_ENABLED = os.getenv("TANGO_TLS_ENABLED", "1").lower() not in ("0", "false", "no")


async def main():
    tango_notifier = TangoNotifier(TANGO_DEVICE_NAME) if TANGO_NOTIFY_ENABLED else None
    monitor = ProxyMonitor(
        status_file=STATUS_FILE_PATH,
        tango_notifier=tango_notifier,
        proxy_version=PROXY_VERSION,
    )
    runtime_cfg = RuntimeConfig()
    stats = ProxyStats(window_size=STATS_WINDOW_SIZE)
    journal = SyncJournal()
    active_sessions: set[ClientSession] = set()
    shutdown_event = asyncio.Event()

    sync_task = asyncio.create_task(monitor.periodic_sync_loop())

    control_server = None
    if CONTROL_ENABLED:
        control_server = ControlServer(
            CONTROL_HOST,
            CONTROL_PORT,
            monitor,
            runtime_cfg,
            active_sessions,
            shutdown_event,
            stats,
            journal=journal,
        )
        await control_server.start()

    ssl_ctx = build_server_ssl_context() if TLS_ENABLED else None
    server = await asyncio.start_server(
        lambda r, w: ClientSession(
            r, w, monitor, runtime_cfg, active_sessions, stats, journal=journal
        ).run(),
        PROXY_HOST,
        PROXY_PORT,
        ssl=ssl_ctx,
        reuse_address=True,
    )
    mode = "mTLS" if ssl_ctx else "plaintext"
    logger.info(
        f"Secure proxy v{PROXY_VERSION} ({mode}) started on {PROXY_HOST} port {PROXY_PORT}"
    )

    try:
        async with server:
            await shutdown_event.wait()
    finally:
        sync_task.cancel()
        if control_server:
            await control_server.stop()
        logger.info(f"Secure proxy v{PROXY_VERSION} stopped.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Tango GIOP Secure Dual Proxy")
    parser.add_argument(
        "-v",
        "--version",
        action="version",
        version=f"TangoDualProxy {PROXY_VERSION}",
    )
    parser.parse_args()

    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        logger.info(f"Proxy v{PROXY_VERSION} stopped by keyboard interrupt.")
