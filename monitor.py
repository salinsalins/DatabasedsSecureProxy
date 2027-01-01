import asyncio
import json
import logging
import os
import struct
import tempfile
import time

from config import (
    DB1_HOST,
    DB1_PORT,
    DB2_HOST,
    DB2_PORT,
    PROXY_VERSION,
    TANGO_CMD_UPGRADE_STATUS,
    TANGO_SYNC_INTERVAL,
)

try:
    import tango
    HAS_TANGO = True
except ImportError:
    tango = None
    HAS_TANGO = False

logger = logging.getLogger("TangoDualProxy")

GIOP_PROBE_INTERVAL = 2.0
GIOP_PROBE_TIMEOUT = 1.5
GIOP_HEADER_SIZE = 12
GIOP_MSG_REQUEST = 0
GIOP_MSG_REPLY = 1
GIOP_MSG_CLOSE_CONNECTION = 5
GIOP_MSG_MESSAGE_ERROR = 6
GIOP_REPLY_NO_EXCEPTION = 0
GIOP_MAX_MESSAGE_SIZE = 16 * 1024 * 1024


def _align4(offset: int) -> int:
    return (offset + 3) & ~3


def build_giop_ping_request(request_id: int, operation: bytes = b"info") -> bytes:
    object_key = b"database"
    body = bytearray()
    body += struct.pack(">I", request_id)
    body.append(0x03)
    body += b"\x00\x00\x00"
    body += struct.pack(">H", 0)
    body += b"\x00\x00"
    body += struct.pack(">I", len(object_key))
    body += object_key
    body += b"\x00" * ((-len(body)) % 4)
    op_bytes = operation + b"\x00"
    body += struct.pack(">I", len(op_bytes))
    body += op_bytes
    body += b"\x00" * ((-len(body)) % 4)
    body += struct.pack(">I", 0)
    return b"GIOP\x01\x02\x00\x00" + struct.pack(">I", len(body)) + bytes(body)


def parse_giop_reply_header(header: bytes, body: bytes) -> tuple[int, int]:
    if len(header) != GIOP_HEADER_SIZE or header[:4] != b"GIOP":
        raise ValueError("Invalid GIOP header magic or length")
    major, minor = header[4], header[5]
    flags = header[6]
    msg_type = header[7]
    endian = "<" if (flags & 0x01) else ">"

    if msg_type == GIOP_MSG_CLOSE_CONNECTION:
        raise ConnectionError("Server sent GIOP CloseConnection")
    if msg_type == GIOP_MSG_MESSAGE_ERROR:
        raise ValueError("Server sent GIOP MessageError")
    if msg_type != GIOP_MSG_REPLY:
        raise ValueError(f"Unexpected GIOP message type: {msg_type}")

    if (major, minor) >= (1, 2):
        if len(body) < 8:
            raise ValueError("Truncated GIOP 1.2+ Reply header")
        req_id, reply_status = struct.unpack_from(f"{endian}II", body, 0)
        return req_id, reply_status

    if len(body) < 4:
        raise ValueError("Truncated GIOP 1.0/1.1 ServiceContextList count")
    (ctx_count,) = struct.unpack_from(f"{endian}I", body, 0)
    pos = 4
    for _ in range(ctx_count):
        pos = _align4(pos)
        if pos + 8 > len(body):
            raise ValueError("Truncated GIOP 1.0/1.1 ServiceContext entry")
        _, data_len = struct.unpack_from(f"{endian}II", body, pos)
        pos += 8 + data_len
    pos = _align4(pos)
    if pos + 8 > len(body):
        raise ValueError("Truncated GIOP 1.0/1.1 Reply fields")
    req_id, reply_status = struct.unpack_from(f"{endian}II", body, pos)
    return req_id, reply_status


class TangoNotifier:
    # Синхронный клиент для вызова команды UpgradeStatus на Tango Device Server
    def __init__(self, device_name: str, cmd_name: str = TANGO_CMD_UPGRADE_STATUS):
        self.device_name = device_name
        self.cmd_name = cmd_name
        self.proxy = None

    def _ensure_proxy(self):
        if not HAS_TANGO:
            return None
        if self.proxy is None:
            dev = tango.DeviceProxy(self.device_name)
            dev.set_timeout_millis(2000)
            self.proxy = dev
        return self.proxy

    def trigger_upgrade_sync(self) -> bool:
        if not HAS_TANGO:
            logger.warning("PyTango is not installed; skipping Tango UpgradeStatus notification.")
            return False

        try:
            dev = self._ensure_proxy()
            dev.command_inout(self.cmd_name)
            logger.info(f"Executed {self.cmd_name}() on {self.device_name}")
            return True
        except Exception as e:
            self.proxy = None
            logger.warning(f"Failed to execute {self.cmd_name}() on {self.device_name}: {e}")
            return False


class ProxyMonitor:
    # Агрегирует подтверждённое GIOP-состояние DB1/DB2 и инициирует UpgradeStatus в Tango
    def __init__(
        self,
        status_file: str | None = None,
        tango_notifier: TangoNotifier | None = None,
        proxy_version: str = PROXY_VERSION,
    ):
        self.status_file = status_file
        self.tango_notifier = tango_notifier
        self.proxy_version = proxy_version
        self.dirty = True
        self._push_in_progress = False
        self._pending_push = False
        self._probe_seq = 0
        self.targets = {
            "DB1": (DB1_HOST, DB1_PORT),
            "DB2": (DB2_HOST, DB2_PORT),
        }
        now = time.time()
        self.state = {
            "DB1": {"alive": None, "reason": "Not verified", "updated_at": now},
            "DB2": {"alive": None, "reason": "Not verified", "updated_at": now},
        }
        self._last_down_mono = {"DB1": 0.0, "DB2": 0.0}
        self._write_status_file()

    def _write_status_file(self):
        if not self.status_file:
            return
        payload = {
            "proxy_version": self.proxy_version,
            "timestamp": time.time(),
            "both_dead": (self.state["DB1"]["alive"] is False and self.state["DB2"]["alive"] is False),
            "servers": self.state,
        }
        tmp_path = None
        try:
            fd, tmp_path = tempfile.mkstemp(
                prefix=".tango_dual_proxy_status.",
                suffix=".tmp",
                dir=os.path.dirname(self.status_file) or ".",
            )
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(payload, f, ensure_ascii=False, indent=2)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_path, self.status_file)
        except OSError as e:
            if tmp_path:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
            logger.error(f"Failed to write status file {self.status_file}: {e}")

    async def flush_to_tango(self):
        if not self.tango_notifier:
            return
        if self._push_in_progress:
            self._pending_push = True
            return
        self._push_in_progress = True
        try:
            loop = asyncio.get_running_loop()
            while True:
                self._pending_push = False
                ok = await loop.run_in_executor(None, self.tango_notifier.trigger_upgrade_sync)
                if ok:
                    self.dirty = False
                if not self._pending_push:
                    break
        finally:
            self._push_in_progress = False

    def _schedule_tango_sync(self):
        self.dirty = True
        if not self.tango_notifier:
            return
        try:
            loop = asyncio.get_running_loop()
            loop.create_task(self.flush_to_tango())
        except RuntimeError:
            pass

    async def _probe_giop(self, db_name: str, host: str, port: int):
        started_at = time.monotonic()
        self._probe_seq = (self._probe_seq + 1) & 0x7FFFFFFF
        req_id = self._probe_seq or 1
        writer = None
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port),
                timeout=GIOP_PROBE_TIMEOUT,
            )
            writer.write(build_giop_ping_request(req_id, b"info"))
            await asyncio.wait_for(writer.drain(), timeout=GIOP_PROBE_TIMEOUT)

            header = await asyncio.wait_for(
                reader.readexactly(GIOP_HEADER_SIZE),
                timeout=GIOP_PROBE_TIMEOUT,
            )
            if header[:4] != b"GIOP":
                self.report_down(db_name, "Non-GIOP response on database port")
                return

            endian = "<" if (header[6] & 0x01) else ">"
            (body_len,) = struct.unpack_from(f"{endian}I", header, 8)
            if body_len > GIOP_MAX_MESSAGE_SIZE:
                self.report_down(db_name, f"Invalid GIOP reply size: {body_len}")
                return

            body = await asyncio.wait_for(
                reader.readexactly(body_len),
                timeout=GIOP_PROBE_TIMEOUT,
            )
            reply_req_id, reply_status = parse_giop_reply_header(header, body)
            if reply_req_id != req_id:
                self.report_down(
                    db_name,
                    f"GIOP request_id mismatch (expected {req_id}, got {reply_req_id})",
                )
                return
            if reply_status != GIOP_REPLY_NO_EXCEPTION:
                self.report_down(
                    db_name,
                    f"GIOP reply exception (reply_status={reply_status})",
                )
                return

            self.report_up(db_name, req_started_at=started_at)
        except ConnectionRefusedError:
            self.report_down(db_name, "TCP connection refused (server process down or wrong port)")
        except asyncio.IncompleteReadError:
            self.report_down(db_name, "EOF while waiting for GIOP reply")
        except asyncio.TimeoutError:
            self.report_down(db_name, f"GIOP probe timeout ({GIOP_PROBE_TIMEOUT}s)")
        except Exception as e:
            self.report_down(db_name, f"GIOP probe failed: {e}")
        finally:
            if writer is not None:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass

    async def periodic_sync_loop(self):
        last_retry = 0.0
        probe_step = min(GIOP_PROBE_INTERVAL, float(TANGO_SYNC_INTERVAL))
        while True:
            for db_name, (host, port) in self.targets.items():
                await self._probe_giop(db_name, host, port)
            now = time.monotonic()
            if self.dirty and (now - last_retry >= float(TANGO_SYNC_INTERVAL)):
                last_retry = now
                await self.flush_to_tango()
            await asyncio.sleep(probe_step)

    def _notify_transition(self, db_name: str, alive: bool, reason: str):
        self.state[db_name] = {"alive": alive, "reason": reason, "updated_at": time.time()}
        self._write_status_file()
        self._schedule_tango_sync()

    def report_up(self, db_name: str, req_started_at: float | None = None):
        if req_started_at is not None and req_started_at < self._last_down_mono[db_name]:
            return
        if self.state[db_name]["alive"] is not True:
            self._notify_transition(db_name, True, "GIOP Reply OK")

    def report_down(self, db_name: str, reason: str):
        self._last_down_mono[db_name] = time.monotonic()
        if self.state[db_name]["alive"] is not False or self.state[db_name]["reason"] != reason:
            self._notify_transition(db_name, False, reason)
