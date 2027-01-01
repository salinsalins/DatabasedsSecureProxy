import asyncio
import json
import logging
import os
import random
import struct
import tempfile
import time

try:
    import tango
    HAS_TANGO = True
except ImportError:
    tango = None
    HAS_TANGO = False

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S"
)
logger = logging.getLogger("TangoDualProxy")

PROXY_HOST = "0.0.0.0"
PROXY_PORT = 10001

DB1_HOST = "127.0.0.1"
DB1_PORT = 10000

DB2_HOST = "127.0.0.1"
DB2_PORT = 10000

T1_FAILOVER_TIMEOUT = 1.0
DB1_MAX_TIMEOUT = 3.0
DB2_MAX_TIMEOUT = 3.0
RECONNECT_TIMEOUT = 5.0

# Настройки уведомлений в Tango
TANGO_NOTIFY_ENABLED = True
TANGO_DEVICE_NAME = "sys/dual_proxy/1"  # Имя устройства, куда пишутся атрибуты
TANGO_ATTR_DB1_ALIVE = "DB1_Alive"
TANGO_ATTR_DB2_ALIVE = "DB2_Alive"
TANGO_ATTR_STATUS_MSG = "ProxyStatusMessage"
TANGO_SYNC_INTERVAL = 10.0  # Период фоновой сверки/повтора записи в Tango (сек)

# Локальный статусный файл в RAM-диске (оставьте None, чтобы отключить)
STATUS_FILE_PATH = "/dev/shm/tango_dual_proxy_status.json"

GIOP_MSG_TYPES = {
    0: "Request",
    1: "Reply",
    2: "CancelRequest",
    3: "LocateRequest",
    4: "LocateReply",
    5: "CloseConnection",
    6: "MessageError",
    7: "Fragment",
}


class TangoNotifier:
    # Синхронный клиент для записи статуса БД в атрибуты Tango Device Server
    def __init__(self, device_name: str):
        self.device_name = device_name
        self.proxy = None

    def _ensure_proxy(self):
        if not HAS_TANGO:
            return None
        if self.proxy is None:
            dev = tango.DeviceProxy(self.device_name)
            dev.set_timeout_millis(2000)
            self.proxy = dev
        return self.proxy

    def push_status_sync(self, db1_alive: bool | None, db2_alive: bool | None, summary_msg: str) -> bool:
        if not HAS_TANGO:
            logger.warning("PyTango is not installed; skipping Tango attribute notification.")
            return False

        try:
            dev = self._ensure_proxy()
            attrs = []
            if db1_alive is not None:
                attrs.append((TANGO_ATTR_DB1_ALIVE, bool(db1_alive)))
            if db2_alive is not None:
                attrs.append((TANGO_ATTR_DB2_ALIVE, bool(db2_alive)))
            if TANGO_ATTR_STATUS_MSG:
                attrs.append((TANGO_ATTR_STATUS_MSG, summary_msg))

            if attrs:
                dev.write_attributes(attrs)
            logger.info(f"Updated Tango attributes on {self.device_name}: DB1={db1_alive}, DB2={db2_alive}")
            return True
        except Exception as e:
            # Сбрасываем кэш прокси при ошибке, чтобы при следующей попытке переподключиться заново
            self.proxy = None
            logger.warning(f"Failed to write Tango attributes to {self.device_name}: {e}")
            return False


class ProxyMonitor:
    # Агрегирует состояние DB1/DB2 по всем сессиям и синхронизирует статус с Tango и JSON-файлом
    def __init__(self, status_file: str | None = None, tango_notifier: TangoNotifier | None = None):
        self.status_file = status_file
        self.tango_notifier = tango_notifier
        self.dirty = False
        self._push_in_progress = False
        self.state = {
            "DB1": {"alive": None, "reason": "Not initialized", "updated_at": time.time()},
            "DB2": {"alive": None, "reason": "Not initialized", "updated_at": time.time()},
        }
        self._write_status_file()

    def _write_status_file(self):
        if not self.status_file:
            return
        payload = {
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

    def _build_summary(self) -> str:
        s1 = self.state["DB1"]
        s2 = self.state["DB2"]
        return f"DB1={s1['alive']} ({s1['reason']}); DB2={s2['alive']} ({s2['reason']})"

    async def flush_to_tango(self):
        if not self.tango_notifier or self._push_in_progress:
            return
        self._push_in_progress = True
        try:
            db1_alive = self.state["DB1"]["alive"]
            db2_alive = self.state["DB2"]["alive"]
            if db1_alive is None and db2_alive is None:
                return
            summary = self._build_summary()
            loop = asyncio.get_running_loop()
            ok = await loop.run_in_executor(
                None, self.tango_notifier.push_status_sync, db1_alive, db2_alive, summary
            )
            if ok:
                self.dirty = False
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

    async def periodic_sync_loop(self):
        # Фоновая задача: повторяет отправку статуса в Tango, если предыдущая попытка сорвалась
        while True:
            await asyncio.sleep(TANGO_SYNC_INTERVAL)
            if self.dirty:
                await self.flush_to_tango()

    def _notify_transition(self, db_name: str, alive: bool, reason: str):
        self.state[db_name] = {"alive": alive, "reason": reason, "updated_at": time.time()}
        self._write_status_file()
        self._schedule_tango_sync()

    def report_up(self, db_name: str):
        if self.state[db_name]["alive"] is not True:
            self._notify_transition(db_name, True, "Connected")

    def report_down(self, db_name: str, reason: str):
        if self.state[db_name]["alive"] is not False:
            self._notify_transition(db_name, False, reason)


class CDRReader:
    def __init__(self, data: bytes, is_little_endian: bool):
        self.data = data
        self.offset = 0
        self.endian = "<" if is_little_endian else ">"

    def align(self, boundary: int):
        rem = self.offset % boundary
        if rem != 0:
            self.offset += boundary - rem

    def read_ulong(self) -> int:
        self.align(4)
        if self.offset + 4 > len(self.data):
            raise ValueError(f"CDR buffer underflow at offset {self.offset} (len={len(self.data)})")
        val = struct.unpack_from(f"{self.endian}I", self.data, self.offset)[0]
        self.offset += 4
        return val

    def read_long(self) -> int:
        self.align(4)
        if self.offset + 4 > len(self.data):
            raise ValueError(f"CDR buffer underflow at offset {self.offset} (len={len(self.data)})")
        val = struct.unpack_from(f"{self.endian}i", self.data, self.offset)[0]
        self.offset += 4
        return val

    def read_string(self) -> str:
        length = self.read_ulong()
        if length == 0:
            return ""
        if self.offset + length > len(self.data):
            raise ValueError(f"CDR string underflow at offset {self.offset} (need {length}, len={len(self.data)})")
        raw = self.data[self.offset : self.offset + length - 1]
        self.offset += length
        return raw.decode("utf-8", errors="replace")

    def read_string_seq(self) -> list[str]:
        count = self.read_ulong()
        return [self.read_string() for _ in range(count)]

    def read_long_seq(self) -> list[int]:
        count = self.read_ulong()
        return [self.read_long() for _ in range(count)]


def _sanitize_strings(strings: list[str]) -> list[str]:
    return ["<IOR_MASKED>" if s.startswith("IOR:") else s for s in strings]


def extract_clean_tango_reply(giop_packet: bytes):
    msg_type = giop_packet[7]
    is_le = bool(giop_packet[6] & 0x01)
    endian = "<" if is_le else ">"

    if msg_type == 4:
        if len(giop_packet) >= 20:
            locate_status = struct.unpack_from(f"{endian}I", giop_packet, 16)[0]
            return ("LocateReply", locate_status)
        return ("LocateReply", giop_packet[12:])

    version_minor = giop_packet[5]
    reader = CDRReader(giop_packet, is_le)
    reader.offset = 12

    if version_minor in (0, 1):
        ctx_count = reader.read_ulong()
        for _ in range(ctx_count):
            _ctx_id = reader.read_ulong()
            data_len = reader.read_ulong()
            reader.offset += data_len
        _req_id = reader.read_ulong()
        reply_status = reader.read_ulong()
    else:
        _req_id = reader.read_ulong()
        reply_status = reader.read_ulong()
        ctx_count = reader.read_ulong()
        for _ in range(ctx_count):
            _ctx_id = reader.read_ulong()
            data_len = reader.read_ulong()
            reader.offset += data_len
        if reader.offset < len(giop_packet):
            reader.align(8)

    remaining_bytes = len(giop_packet) - reader.offset
    if remaining_bytes <= 0 or reply_status != 0:
        return (reply_status, giop_packet[reader.offset:])

    if remaining_bytes == 1:
        return (reply_status, bool(giop_packet[reader.offset]))

    if remaining_bytes >= 5:
        str_len = struct.unpack_from(f"{endian}I", giop_packet, reader.offset)[0]
        if 0 < str_len == (remaining_bytes - 4):
            return (reply_status, reader.read_string())

    if remaining_bytes >= 4:
        peek_tc = struct.unpack_from(f"{endian}I", giop_packet, reader.offset)[0]
        if peek_tc in (0, 1):
            reader.read_ulong()
            return (reply_status, None)
        if peek_tc in (15, 21) and remaining_bytes >= 12:
            tc_kind = reader.read_ulong()
            encap_len = reader.read_ulong()
            if reader.offset + encap_len <= len(giop_packet):
                reader.offset += encap_len
                if tc_kind == 21:
                    return (reply_status, _sanitize_strings(reader.read_string_seq()))
                elif tc_kind == 15:
                    longs = reader.read_long_seq()
                    strings = _sanitize_strings(reader.read_string_seq())
                    return (reply_status, (longs, strings))

    return (reply_status, giop_packet[reader.offset:])


async def read_giop_message(
    reader: asyncio.StreamReader,
    max_frame_size: int = 16 * 1024 * 1024,
) -> bytes:
    header = await reader.readexactly(12)
    if header[:4] != b"GIOP":
        raise ValueError(f"Invalid GIOP header: {header[:4]}")

    flags = header[6]
    endian_fmt = "<I" if (flags & 0x01) else ">I"
    body_len = struct.unpack(endian_fmt, header[8:12])[0]
    if body_len > max_frame_size:
        raise ValueError(f"GIOP frame too large: {body_len}")
    body = await reader.readexactly(body_len)
    return header + body


def extract_request_id(giop_packet: bytes) -> int:
    flags = giop_packet[6]
    endian_fmt = "<I" if (flags & 0x01) else ">I"
    version_minor = giop_packet[5]
    msg_type = giop_packet[7]

    if msg_type in (2, 3, 4) or version_minor >= 2:
        if len(giop_packet) < 16:
            raise ValueError(f"Packet too short for request_id: len={len(giop_packet)}")
        return struct.unpack_from(endian_fmt, giop_packet, 12)[0]

    offset = 12
    if offset + 4 > len(giop_packet):
        raise ValueError(f"Packet too short for ServiceContextList: len={len(giop_packet)}")
    seq_len = struct.unpack_from(endian_fmt, giop_packet, offset)[0]
    offset += 4
    for _ in range(seq_len):
        if offset + 8 > len(giop_packet):
            raise ValueError(f"Packet truncated inside ServiceContextList: len={len(giop_packet)}, offset={offset}")
        offset += 4
        data_len = struct.unpack_from(endian_fmt, giop_packet, offset)[0]
        offset += 4 + data_len
        if offset % 4 != 0:
            offset += 4 - (offset % 4)
    if offset + 4 > len(giop_packet):
        raise ValueError(f"Packet truncated before request_id: len={len(giop_packet)}, offset={offset}")
    return struct.unpack_from(endian_fmt, giop_packet, offset)[0]


class ServerChannel:
    # Состояние соединения и диагностика сбоев для DB1 или DB2
    def __init__(self, name: str, host: str, port: int, max_timeout: float):
        self.name = name
        self.host = host
        self.port = port
        self.max_timeout = max_timeout
        self.reader: asyncio.StreamReader | None = None
        self.writer: asyncio.StreamWriter | None = None
        self.alive: bool = False
        self.fail_reason: str = "Not initialized"

    def mark_dead(self, reason: str):
        self.alive = False
        self.fail_reason = reason
        if self.writer and not self.writer.is_closing():
            self.writer.close()

    def diagnose_timeout(self) -> str:
        if not self.alive:
            return f"Channel dead ({self.fail_reason})"
        if self.writer is None or self.writer.is_closing():
            return "Socket closed locally"
        return "TCP connection alive, server hung/slow (SQL lock, thread pool blocked, or high CPU)"


class RequestContext:
    def __init__(self, req_id: int):
        self.req_id = req_id
        self.db1_reply: bytes | None = None
        self.db2_reply: bytes | None = None
        self.sent_to_client: bool = False
        self.t1_expired: bool = False
        self.db1_done_event = asyncio.Event()
        self.both_done_event = asyncio.Event()


class ClientSession:
    def __init__(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        monitor: ProxyMonitor,
    ):
        self.client_reader = client_reader
        self.client_writer = client_writer
        self.client_addr = client_writer.get_extra_info("peername")
        self.monitor = monitor
        self.db1 = ServerChannel("DB1", DB1_HOST, DB1_PORT, DB1_MAX_TIMEOUT)
        self.db2 = ServerChannel("DB2", DB2_HOST, DB2_PORT, DB2_MAX_TIMEOUT)
        self.pending: dict[int, RequestContext] = {}
        self.lock = asyncio.Lock()
        self.bg_tasks: set[asyncio.Task] = set()
        self.closed = False

    async def _send_to_client(self, packet: bytes):
        if not self.client_writer.is_closing():
            self.client_writer.write(packet)
            await self.client_writer.drain()

    def _compare_replies(self, ctx: RequestContext):
        try:
            clean_p1 = extract_clean_tango_reply(ctx.db1_reply)
            clean_p2 = extract_clean_tango_reply(ctx.db2_reply)
        except Exception as e:
            logger.error(
                f"[{self.client_addr}] Parse error during compare [req_id={ctx.req_id}]: {e}\n"
                f"  DB1 hex: {ctx.db1_reply.hex()}\n"
                f"  DB2 hex: {ctx.db2_reply.hex()}"
            )
            return

        if clean_p1 != clean_p2:
            logger.error(
                f"[{self.client_addr}] REPLY MISMATCH [req_id={ctx.req_id}]!\n"
                f"  DB1: {clean_p1}\n"
                f"  DB2: {clean_p2}"
            )
        else:
            logger.info(f"[{self.client_addr}] OK [req_id={ctx.req_id}] - replies match")

    async def _handle_channel_death(self, ch: ServerChannel, reason: str):
        # Обновляет состояние канала, уведомляет монитор и переключает ожидающие запросы
        async with self.lock:
            if not ch.alive:
                return
            ch.mark_dead(reason)
            self.monitor.report_down(ch.name, reason)
            logger.error(
                f"[{self.client_addr}] {ch.name} DISCONNECTED! Reason: {reason}. "
                f"Will attempt reconnect every {RECONNECT_TIMEOUT}s."
            )

            for req_id, ctx in list(self.pending.items()):
                if ch is self.db1:
                    ctx.db1_done_event.set()
                    if not ctx.sent_to_client and ctx.db2_reply is not None:
                        ctx.sent_to_client = True
                        logger.warning(
                            f"[{self.client_addr}] Immediate failover to DB2 for [req_id={req_id}] due to DB1 disconnect."
                        )
                        await self._send_to_client(ctx.db2_reply)
                    if ctx.db2_reply is not None or not self.db2.alive:
                        self.pending.pop(req_id, None)
                        ctx.both_done_event.set()
                elif ch is self.db2:
                    if ctx.db1_reply is not None or not self.db1.alive:
                        self.pending.pop(req_id, None)
                        ctx.both_done_event.set()

            if not self.db1.alive and not self.db2.alive:
                logger.critical(
                    f"[{self.client_addr}] [MEGA-ERROR] BOTH DB1 AND DB2 ARE DEAD! "
                    f"DB1: {self.db1.fail_reason} | DB2: {self.db2.fail_reason}"
                )

    async def manage_request_lifecycle(self, ctx: RequestContext):
        if self.db1.alive:
            try:
                await asyncio.wait_for(ctx.db1_done_event.wait(), timeout=T1_FAILOVER_TIMEOUT)
            except asyncio.TimeoutError:
                pass

        async with self.lock:
            if ctx.db1_reply is None:
                ctx.t1_expired = True
                if not ctx.sent_to_client and ctx.db2_reply is not None:
                    ctx.sent_to_client = True
                    reason = self.db1.diagnose_timeout()
                    logger.warning(
                        f"[{self.client_addr}] DB1 unavailable/slow (> {T1_FAILOVER_TIMEOUT}s) for [req_id={ctx.req_id}] "
                        f"({reason}). Forwarding DB2 reply."
                    )
                    await self._send_to_client(ctx.db2_reply)

                if (not self.db1.alive and ctx.db2_reply is not None) or (not self.db2.alive and ctx.db1_reply is not None):
                    self.pending.pop(ctx.req_id, None)
                    ctx.both_done_event.set()
                    return

                if not self.db1.alive and not self.db2.alive:
                    self.pending.pop(ctx.req_id, None)
                    ctx.both_done_event.set()
                    logger.critical(
                        f"[{self.client_addr}] [MEGA-ERROR] Both servers dead for [req_id={ctx.req_id}]! "
                        f"DB1: {self.db1.fail_reason} | DB2: {self.db2.fail_reason}"
                    )
                    return

        max_wait = max(DB1_MAX_TIMEOUT, DB2_MAX_TIMEOUT)
        remaining = max(0.0, max_wait - T1_FAILOVER_TIMEOUT)

        try:
            await asyncio.wait_for(ctx.both_done_event.wait(), timeout=remaining)
            return
        except asyncio.TimeoutError:
            pass

        async with self.lock:
            if ctx.req_id not in self.pending:
                return
            self.pending.pop(ctx.req_id, None)

            has_db1 = ctx.db1_reply is not None
            has_db2 = ctx.db2_reply is not None
            db1_diag = self.db1.diagnose_timeout()
            db2_diag = self.db2.diagnose_timeout()

            if not has_db1 and not has_db2:
                logger.critical(
                    f"[{self.client_addr}] [MEGA-ERROR] BOTH SERVERS FAILED/TIMEOUT for [req_id={ctx.req_id}]! "
                    f"DB1: [{db1_diag}] | DB2: [{db2_diag}]"
                )
            elif not has_db1 and has_db2:
                logger.error(
                    f"[{self.client_addr}] DB1 HARD TIMEOUT for [req_id={ctx.req_id}]! "
                    f"Cause: [{db1_diag}]. DB2 reply used."
                )
                if not ctx.sent_to_client:
                    ctx.sent_to_client = True
                    await self._send_to_client(ctx.db2_reply)
            elif has_db1 and not has_db2:
                logger.error(
                    f"[{self.client_addr}] DB2 HARD TIMEOUT for [req_id={ctx.req_id}]! "
                    f"Cause: [{db2_diag}]. DB1 reply used."
                )

    async def handle_reply(self, ch: ServerChannel, packet: bytes):
        msg_type = packet[7]
        msg_name = GIOP_MSG_TYPES.get(msg_type, f"Unknown({msg_type})")

        if msg_type == 5:
            await self._handle_channel_death(ch, "Server sent GIOP CloseConnection (msg_type=5)")
            if ch is self.db1 and not self.db2.alive:
                await self._send_to_client(packet)
            return

        if msg_type == 6:
            logger.error(f"[{self.client_addr}] {ch.name} sent GIOP MessageError (msg_type=6)!")
            if ch is self.db1:
                await self._send_to_client(packet)
            return

        if msg_type not in (1, 4):
            logger.info(f"[{self.client_addr}] {ch.name} -> CLIENT control msg: {msg_name}")
            if ch is self.db1:
                await self._send_to_client(packet)
            return

        try:
            req_id = extract_request_id(packet)
        except Exception as e:
            logger.error(
                f"[{self.client_addr}] Failed to extract req_id from {ch.name} ({msg_name}, len={len(packet)}): {e} | hex={packet.hex()}"
            )
            if ch is self.db1:
                await self._send_to_client(packet)
            return

        async with self.lock:
            ctx = self.pending.get(req_id)
            if ctx is None:
                logger.warning(
                    f"[{self.client_addr}] Late {msg_name} from {ch.name} for [req_id={req_id}]"
                )
                return

            if ch is self.db1:
                ctx.db1_reply = packet
                ctx.db1_done_event.set()
                if not ctx.sent_to_client:
                    ctx.sent_to_client = True
                    await self._send_to_client(packet)
                elif ctx.t1_expired:
                    logger.info(f"[{self.client_addr}] DB1 late reply arrived for [req_id={req_id}], comparing.")

            elif ch is self.db2:
                ctx.db2_reply = packet
                if (ctx.t1_expired or not self.db1.alive) and not ctx.sent_to_client:
                    ctx.sent_to_client = True
                    logger.warning(
                        f"[{self.client_addr}] Forwarding DB2 reply for [req_id={req_id}] "
                        f"(DB1 status: {self.db1.diagnose_timeout()})."
                    )
                    await self._send_to_client(packet)

            both_replied = (ctx.db1_reply is not None and ctx.db2_reply is not None)
            single_alive_done = (
                (ctx.db1_reply is not None and not self.db2.alive) or
                (ctx.db2_reply is not None and not self.db1.alive)
            )

            if both_replied:
                self.pending.pop(req_id, None)
                ctx.both_done_event.set()
                self._compare_replies(ctx)
            elif single_alive_done:
                self.pending.pop(req_id, None)
                ctx.both_done_event.set()
                dead_ch = self.db2 if not self.db2.alive else self.db1
                logger.info(
                    f"[{self.client_addr}] [req_id={req_id}] served by {ch.name}; "
                    f"{dead_ch.name} skipped ({dead_ch.fail_reason})"
                )

    async def pipe_client_to_dbs(self):
        try:
            while True:
                packet = await read_giop_message(self.client_reader)
                msg_type = packet[7]
                msg_name = GIOP_MSG_TYPES.get(msg_type, f"Unknown({msg_type})")

                if msg_type in (0, 3):
                    try:
                        req_id = extract_request_id(packet)
                        ctx = RequestContext(req_id)

                        async with self.lock:
                            self.pending[req_id] = ctx

                        task = asyncio.create_task(self.manage_request_lifecycle(ctx))
                        self.bg_tasks.add(task)
                        task.add_done_callback(self.bg_tasks.discard)
                    except Exception as e:
                        logger.error(
                            f"[{self.client_addr}] Client {msg_name} req_id parse error (len={len(packet)}): {e} | hex={packet.hex()}"
                        )
                else:
                    logger.info(f"[{self.client_addr}] CLIENT -> DBs control msg: {msg_name}")

                if self.db1.alive and self.db1.writer and not self.db1.writer.is_closing():
                    try:
                        self.db1.writer.write(packet)
                        await self.db1.writer.drain()
                    except (ConnectionResetError, BrokenPipeError, OSError) as e:
                        await self._handle_channel_death(self.db1, f"Write error ({type(e).__name__}: {e})")

                if DB1_HOST == DB2_HOST and DB1_PORT == DB2_PORT:
                    await asyncio.sleep(0.01)

                if self.db2.alive and self.db2.writer and not self.db2.writer.is_closing():
                    try:
                        self.db2.writer.write(packet)
                        await self.db2.writer.drain()
                    except (ConnectionResetError, BrokenPipeError, OSError) as e:
                        await self._handle_channel_death(self.db2, f"Write error ({type(e).__name__}: {e})")

        except (asyncio.IncompleteReadError, ConnectionResetError):
            pass

    async def pipe_db_to_proxy(self, ch: ServerChannel):
        # Читает ответы от БД; при обрыве переходит в цикл реконнекта через RECONNECT_TIMEOUT
        while not self.closed:
            if not ch.alive:
                delay = RECONNECT_TIMEOUT + random.uniform(0.0, 0.5)
                await asyncio.sleep(delay)
                if self.closed:
                    break
                await self._connect_channel(ch, ch.max_timeout, is_reconnect=True)
                if not ch.alive:
                    continue

            try:
                while ch.alive and not self.closed:
                    packet = await read_giop_message(ch.reader)
                    try:
                        await self.handle_reply(ch, packet)
                    except Exception as e:
                        logger.error(
                            f"[{self.client_addr}] Non-fatal error handling packet from {ch.name} (len={len(packet)}): {e} | hex={packet.hex()}"
                        )
            except asyncio.CancelledError:
                if self.closed:
                    break
            except asyncio.IncompleteReadError:
                await self._handle_channel_death(ch, "Connection closed by server (EOF - process crashed or exited)")
            except ConnectionResetError as e:
                await self._handle_channel_death(ch, f"Connection reset by peer (TCP RST: {e})")
            except Exception as e:
                if not self.closed:
                    await self._handle_channel_death(ch, f"Reader fatal error ({type(e).__name__}: {e})")

    async def _connect_channel(self, ch: ServerChannel, timeout: float, is_reconnect: bool = False):
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(ch.host, ch.port), timeout=timeout
            )
            async with self.lock:
                ch.reader = reader
                ch.writer = writer
                ch.alive = True
                ch.fail_reason = "Connected"
                self.monitor.report_up(ch.name)
            if is_reconnect:
                logger.warning(f"[{self.client_addr}] [RECOVERY] Reconnected to {ch.name} ({ch.host}:{ch.port})")
            else:
                logger.info(f"[{self.client_addr}] Connected to {ch.name} ({ch.host}:{ch.port})")
        except asyncio.TimeoutError:
            reason = f"TCP connect timeout (> {timeout}s - host unreachable or firewall drop)"
            ch.mark_dead(reason)
            self.monitor.report_down(ch.name, reason)
            logger.error(f"[{self.client_addr}] {'Reconnect' if is_reconnect else 'Connect'} failed for {ch.name}: {reason}")
        except ConnectionRefusedError:
            reason = "TCP connection refused (server process down or wrong port)"
            ch.mark_dead(reason)
            self.monitor.report_down(ch.name, reason)
            logger.error(f"[{self.client_addr}] {'Reconnect' if is_reconnect else 'Connect'} failed for {ch.name}: {reason}")
        except OSError as e:
            reason = f"Network/OS error ({e.strerror or e})"
            ch.mark_dead(reason)
            self.monitor.report_down(ch.name, reason)
            logger.error(f"[{self.client_addr}] {'Reconnect' if is_reconnect else 'Connect'} failed for {ch.name}: {reason}")

    async def run(self):
        logger.info(f"New connection from {self.client_addr}")

        await asyncio.gather(
            self._connect_channel(self.db1, DB1_MAX_TIMEOUT),
            self._connect_channel(self.db2, DB2_MAX_TIMEOUT),
        )

        if not self.db1.alive and not self.db2.alive:
            logger.critical(
                f"[{self.client_addr}] [MEGA-ERROR] Both DB servers unreachable! "
                f"DB1: [{self.db1.fail_reason}] | DB2: [{self.db2.fail_reason}]"
            )
            self.client_writer.close()
            return

        client_task = asyncio.create_task(self.pipe_client_to_dbs())
        db1_task = asyncio.create_task(self.pipe_db_to_proxy(self.db1))
        db2_task = asyncio.create_task(self.pipe_db_to_proxy(self.db2))

        await client_task
        self.closed = True

        for task in (db1_task, db2_task, *self.bg_tasks):
            task.cancel()

        for w in (self.db1.writer, self.db2.writer, self.client_writer):
            if w and not w.is_closing():
                w.close()

        logger.info(f"Connection from {self.client_addr} closed")


async def main():
    tango_notifier = TangoNotifier(TANGO_DEVICE_NAME) if TANGO_NOTIFY_ENABLED else None
    monitor = ProxyMonitor(status_file=STATUS_FILE_PATH, tango_notifier=tango_notifier)

    sync_task = asyncio.create_task(monitor.periodic_sync_loop())

    server = await asyncio.start_server(
        lambda r, w: ClientSession(r, w, monitor).run(),
        PROXY_HOST,
        PROXY_PORT,
        reuse_address=True
    )
    logger.info(f"Dual proxy started on {PROXY_HOST}:{PROXY_PORT}")
    try:
        async with server:
            await server.serve_forever()
    finally:
        sync_task.cancel()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        logger.info("Proxy stopped.")
