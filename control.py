import asyncio
import json
import logging

from config import PROXY_VERSION
from journal import SyncJournal
from monitor import ProxyMonitor
from session import ClientSession, RuntimeConfig
from stats import ProxyStats

logger = logging.getLogger("TangoDualProxy")

CONTROL_MAX_HEADERS = 16 * 1024
CONTROL_MAX_BODY = 64 * 1024


class ControlServer:
    # Локальный HTTP/JSON сервер управления работающим прокси и чтения статистики
    def __init__(
        self,
        host: str,
        port: int,
        monitor: ProxyMonitor,
        runtime_cfg: RuntimeConfig,
        active_sessions: set[ClientSession],
        shutdown_event: asyncio.Event,
        stats: ProxyStats,
        journal: SyncJournal | None = None,
    ):
        self.host = host
        self.port = port
        self.monitor = monitor
        self.runtime_cfg = runtime_cfg
        self.active_sessions = active_sessions
        self.shutdown_event = shutdown_event
        self.stats = stats
        self.journal = journal
        self.server: asyncio.AbstractServer | None = None

    def _get_status_payload(self) -> dict:
        return {
            "ok": True,
            "proxy_version": PROXY_VERSION,
            "forced_db": self.runtime_cfg.forced_db,
            "active_sessions": len(self.active_sessions),
            "timeouts": {
                "t1_failover": self.runtime_cfg.t1_failover_timeout,
                "db1_max": self.runtime_cfg.db1_max_timeout,
                "db2_max": self.runtime_cfg.db2_max_timeout,
                "reconnect": self.runtime_cfg.reconnect_timeout,
            },
            "servers": self.monitor.state,
            "sync_journal": self.journal.get_status() if self.journal is not None else {},
            "latency_stats": self.stats.to_dict(),
        }

    def _get_stats_payload(self) -> dict:
        return {
            "ok": True,
            "proxy_version": PROXY_VERSION,
            "stats": self.stats.to_dict(),
        }

    async def _execute_command(self, payload: dict) -> tuple[int, dict]:
        cmd = str(payload.get("cmd", "")).strip().lower()

        if cmd == "status":
            return 200, self._get_status_payload()

        if cmd == "stats":
            return 200, self._get_stats_payload()

        if cmd == "reset_stats":
            target = str(payload.get("target", "ALL")).strip().upper()
            if target not in ("ALL", "DB1", "DB2"):
                return 400, {"ok": False, "error": "target must be ALL, DB1, or DB2"}
            self.stats.reset(target)
            logger.info(f"[CONTROL] Latency statistics reset for {target}")
            return 200, {"ok": True, "reset_target": target}

        if cmd == "clear_journal":
            if self.journal is None:
                return 400, {"ok": False, "error": "Sync journal is not enabled"}
            target = str(payload.get("target", "ALL")).strip().upper()
            if target not in ("ALL", "DB1", "DB2"):
                return 400, {"ok": False, "error": "target must be ALL, DB1, or DB2"}
            self.journal.clear(target)
            logger.info(f"[CONTROL] Sync journal cleared for {target}")
            return 200, {
                "ok": True,
                "cleared_target": target,
                "sync_journal": self.journal.get_status(),
            }

        if cmd == "version":
            return 200, {"ok": True, "proxy_version": PROXY_VERSION}

        if cmd == "force_db":
            target = str(payload.get("target", "")).strip().upper()
            if target not in ("AUTO", "DB1", "DB2"):
                return 400, {"ok": False, "error": "target must be AUTO, DB1, or DB2"}
            self.runtime_cfg.forced_db = target
            logger.warning(f"[CONTROL] Routing mode changed -> forced_db={target}")
            return 200, {"ok": True, "forced_db": target}

        if cmd == "reconnect":
            target = str(payload.get("target", "ALL")).strip().upper()
            if target not in ("ALL", "DB1", "DB2"):
                return 400, {"ok": False, "error": "target must be ALL, DB1, or DB2"}
            sessions = list(self.active_sessions)
            for s in sessions:
                await s.force_reconnect(target)
            logger.warning(f"[CONTROL] Forced reconnect triggered for {target} across {len(sessions)} session(s)")
            return 200, {"ok": True, "reconnected_target": target, "sessions_affected": len(sessions)}

        if cmd == "set_timeouts":
            updated = {}
            for key, attr in (
                ("t1", "t1_failover_timeout"),
                ("db1_max", "db1_max_timeout"),
                ("db2_max", "db2_max_timeout"),
                ("reconnect", "reconnect_timeout"),
            ):
                if key in payload:
                    val = float(payload[key])
                    if val <= 0:
                        return 400, {"ok": False, "error": f"{key} must be > 0"}
                    setattr(self.runtime_cfg, attr, val)
                    updated[key] = val
            logger.warning(f"[CONTROL] Timeouts updated: {updated}")
            return 200, {"ok": True, "updated": updated}

        if cmd == "sync_tango":
            await self.monitor.flush_to_tango()
            logger.info("[CONTROL] Manual Tango status sync executed")
            return 200, {"ok": True, "synced": True, "proxy_version": PROXY_VERSION}

        if cmd == "shutdown":
            logger.warning("[CONTROL] Shutdown command received. Stopping proxy...")
            self.shutdown_event.set()
            return 200, {"ok": True, "message": "Proxy shutting down"}

        return 400, {
            "ok": False,
            "error": f"Unknown command '{cmd}'",
            "supported": [
                "status",
                "stats",
                "reset_stats",
                "clear_journal",
                "version",
                "force_db",
                "reconnect",
                "set_timeouts",
                "sync_tango",
                "shutdown",
            ],
        }

    async def _send_http_json(self, writer: asyncio.StreamWriter, status_code: int, body_dict: dict):
        status_text = {200: "OK", 400: "Bad Request", 404: "Not Found", 500: "Internal Server Error"}.get(
            status_code, "OK"
        )
        raw_body = json.dumps(body_dict, ensure_ascii=False, indent=2).encode("utf-8")
        headers = (
            f"HTTP/1.1 {status_code} {status_text}\r\n"
            f"Content-Type: application/json; charset=utf-8\r\n"
            f"Content-Length: {len(raw_body)}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")
        writer.write(headers + raw_body)
        await writer.drain()

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        try:
            raw_headers = await asyncio.wait_for(
                reader.readuntil(b"\r\n\r\n"),
                timeout=2.0,
            )
            if len(raw_headers) > CONTROL_MAX_HEADERS:
                await self._send_http_json(writer, 413, {"ok": False, "error": "Headers too large"})
                return
            header_lines = raw_headers.decode("utf-8", errors="replace").split("\r\n")
            request_line = header_lines[0].split()
            if len(request_line) < 2:
                await self._send_http_json(writer, 400, {"ok": False, "error": "Malformed HTTP request"})
                return

            method, path = request_line[0].upper(), request_line[1]
            content_length = 0
            for line in header_lines[1:]:
                if line.lower().startswith("content-length:"):
                    try:
                        content_length = int(line.split(":", 1)[1].strip())
                    except (TypeError, ValueError):
                        await self._send_http_json(writer, 400, {"ok": False, "error": "Invalid Content-Length"})
                        return
                    if content_length < 0:
                        await self._send_http_json(writer, 400, {"ok": False, "error": "Invalid Content-Length"})
                        return
                    if content_length > CONTROL_MAX_BODY:
                        await self._send_http_json(writer, 413, {"ok": False, "error": "Request body too large"})
                        return

            body_bytes = b""
            if content_length > 0:
                body_bytes = await asyncio.wait_for(reader.readexactly(content_length), timeout=2.0)

            if method == "GET" and path in ("/", "/status"):
                await self._send_http_json(writer, 200, self._get_status_payload())
                return

            if method == "GET" and path == "/stats":
                await self._send_http_json(writer, 200, self._get_stats_payload())
                return

            if method == "GET" and path == "/version":
                await self._send_http_json(writer, 200, {"ok": True, "proxy_version": PROXY_VERSION})
                return

            if method == "POST" and path == "/command":
                try:
                    payload = json.loads(body_bytes.decode("utf-8")) if body_bytes else {}
                except json.JSONDecodeError as e:
                    await self._send_http_json(writer, 400, {"ok": False, "error": f"Invalid JSON: {e}"})
                    return

                code, resp = await self._execute_command(payload)
                await self._send_http_json(writer, code, resp)
                return

            await self._send_http_json(
                writer,
                404,
                {"ok": False, "error": "Use GET /status, GET /stats, GET /version or POST /command"},
            )
        except Exception as e:
            logger.error(f"[CONTROL] Request error: {e}")
            try:
                if not writer.is_closing():
                    await self._send_http_json(writer, 500, {"ok": False, "error": "Internal server error"})
            except Exception:
                pass
        finally:
            if not writer.is_closing():
                writer.close()
                await writer.wait_closed()

    async def start(self):
        self.server = await asyncio.start_server(
            self._handle_client, self.host, self.port, reuse_address=True
        )
        logger.info(f"Control API v{PROXY_VERSION} listening on http://{self.host}:{self.port}")

    async def stop(self):
        if self.server:
            self.server.close()
            await self.server.wait_closed()
