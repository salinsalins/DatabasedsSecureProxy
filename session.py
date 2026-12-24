import asyncio
import logging
import random
import struct
import time

from cdr_parser import (
    extract_clean_tango_reply,
    extract_request_id,
    extract_tango_request_command,
    read_giop_message,
)
from config import (
    DB1_HOST,
    DB1_MAX_TIMEOUT,
    DB1_PORT,
    DB2_ENABLED,
    DB2_HOST,
    DB2_MAX_TIMEOUT,
    DB2_PORT,
    GIOP_MSG_TYPES,
    READ_ONLY_DB_COMMANDS,
    RECONNECT_TIMEOUT,
    T1_FAILOVER_TIMEOUT,
)
from journal import SyncJournal
from monitor import ProxyMonitor
from security import (
    ADMIN_CNS,
    READONLY_CNS,
    extract_peer_cn,
    is_command_allowed,
)
from stats import ProxyStats


logger = logging.getLogger("TangoDualProxy")

ALLOWED_CNS = ADMIN_CNS | READONLY_CNS | frozenset({"ds-registrar"}) | frozenset({"ds-registrar"}) | frozenset({"ds-registrar"})


def _pack_cdr_string(value: str, endian: str) -> bytes:
    raw = value.encode("ascii") + b"\x00"
    pad = (4 - (len(raw) % 4)) % 4
    return struct.pack(f"{endian}I", len(raw)) + raw + (b"\x00" * pad)


def build_giop_no_permission_reply(request_packet: bytes, req_id: int) -> bytes:
    version_major = request_packet[4]
    version_minor = request_packet[5]
    is_le = bool(request_packet[6] & 0x01)
    flags = 0x01 if is_le else 0x00
    endian = "<" if is_le else ">"

    if version_minor in (0, 1):
        reply_header = struct.pack(f"{endian}III", 0, req_id, 2)
    else:
        reply_header = struct.pack(f"{endian}III", req_id, 2, 0)
        if len(reply_header) % 8 != 0:
            reply_header += b"\x00" * (8 - (len(reply_header) % 8))

    exception_id = _pack_cdr_string("IDL:omg.org/CORBA/NO_PERMISSION:1.0", endian)
    exception_tail = struct.pack(f"{endian}II", 0, 1)
    body = reply_header + exception_id + exception_tail
    giop_header = b"GIOP" + bytes((version_major, version_minor, flags, 1)) + struct.pack(
        f"{endian}I", len(body)
    )
    return giop_header + body


class RuntimeConfig:
    def __init__(self):
        self.t1_failover_timeout: float = T1_FAILOVER_TIMEOUT
        self.db1_max_timeout: float = DB1_MAX_TIMEOUT
        self.db2_max_timeout: float = DB2_MAX_TIMEOUT
        self.reconnect_timeout: float = RECONNECT_TIMEOUT
        self.forced_db: str = "AUTO"


class ServerChannel:
    def __init__(self, name: str, host: str, port: int):
        self.name = name
        self.host = host
        self.port = port
        self.reader: asyncio.StreamReader | None = None
        self.writer: asyncio.StreamWriter | None = None
        self.alive: bool = False
        self.idle_closed: bool = False
        self.fail_reason: str = "Not initialized"
        self.connect_lock = asyncio.Lock()

    def mark_dead(self, reason: str):
        self.alive = False
        self.idle_closed = False
        self.fail_reason = reason
        if self.writer and not self.writer.is_closing():
            self.writer.close()

    def mark_idle_closed(self, reason: str):
        self.alive = False
        self.idle_closed = True
        self.fail_reason = reason
        if self.writer and not self.writer.is_closing():
            self.writer.close()

    def diagnose_timeout(self) -> str:
        if self.idle_closed:
            return f"Channel in idle-closed standby ({self.fail_reason})"
        if not self.alive:
            return f"Channel dead ({self.fail_reason})"
        if self.writer is None or self.writer.is_closing():
            return "Socket closed locally"
        return "TCP connection alive, server hung/slow (SQL lock, thread pool blocked, or high CPU)"


class RequestContext:
    def __init__(self, req_id: int):
        self.req_id = req_id
        self.db1_sent_at: float | None = None
        self.db2_sent_at: float | None = None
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
        runtime_cfg: RuntimeConfig,
        active_sessions: set["ClientSession"],
        stats: ProxyStats,
        journal: SyncJournal | None = None,
    ):
        self.client_reader = client_reader
        self.client_writer = client_writer
        self.client_addr = client_writer.get_extra_info("peername")
        self.ssl_object = client_writer.get_extra_info("ssl_object")
        self.tls_active = self.ssl_object is not None
        self.client_cn: str | None = (
            extract_peer_cn(self.ssl_object.getpeercert()) if self.tls_active else None
        )
        self.monitor = monitor
        self.runtime_cfg = runtime_cfg
        self.active_sessions = active_sessions
        self.stats = stats
        self.journal = journal
        self.db1 = ServerChannel("DB1", DB1_HOST, DB1_PORT)
        self.db2 = ServerChannel("DB2", DB2_HOST, DB2_PORT)
        self.pending: dict[int, RequestContext] = {}
        self.lock = asyncio.Lock()
        self.bg_tasks: set[asyncio.Task] = set()
        self.closed = False
        self._skip_reconnect_sleep: set[str] = set()

    def _is_session_authorized(self) -> bool:
        if not self.tls_active:
            return True
        return bool(self.client_cn and self.client_cn in ALLOWED_CNS)

    def _is_request_packet_allowed(self, packet: bytes) -> tuple[bool, str]:
        if not self.tls_active:
            return (True, "plaintext")
        try:
            op_name, tango_cmd = extract_tango_request_command(packet)
        except Exception as e:
            return (False, f"parse_error:{e}")
        effective_cmd = tango_cmd if tango_cmd is not None else op_name
        allowed = is_command_allowed(self.client_cn, effective_cmd, READ_ONLY_DB_COMMANDS)
        return (allowed, effective_cmd)

    async def force_reconnect(self, target: str):
        available = ("DB1", "DB2") if DB2_ENABLED else ("DB1",)
        targets = available if target == "ALL" else tuple(t for t in (target,) if t in available)
        for name in targets:
            ch = self.db1 if name == "DB1" else self.db2
            self._skip_reconnect_sleep.add(name)
            await self._handle_channel_death(ch, "Forced reconnect requested via control command")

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

    def _has_active_pending_for(self, ch: ServerChannel) -> bool:
        for ctx in self.pending.values():
            if ch is self.db1 and ctx.db1_reply is None:
                return True
            if ch is self.db2 and ctx.db2_reply is None:
                return True
        return False

    async def _handle_idle_close(self, ch: ServerChannel, reason: str):
        async with self.lock:
            if not ch.alive:
                return
            ch.mark_idle_closed(reason)
            self._skip_reconnect_sleep.add(ch.name)
            logger.info(
                f"[{self.client_addr}] {ch.name} closed idle connection ({reason}). "
                f"No alarm raised; will reconnect transparently."
            )

    async def _handle_channel_death(self, ch: ServerChannel, reason: str):
        async with self.lock:
            if not ch.alive and not ch.idle_closed:
                return
            ch.mark_dead(reason)
            self.monitor.report_down(ch.name, reason)
            logger.error(
                f"[{self.client_addr}] {ch.name} DISCONNECTED! Reason: {reason}. "
                f"Will attempt reconnect every {self.runtime_cfg.reconnect_timeout}s."
            )

            for req_id, ctx in list(self.pending.items()):
                if ch is self.db1:
                    if ctx.db1_sent_at is not None and ctx.db1_reply is None:
                        self.stats.db1.record_error()
                    ctx.db1_done_event.set()
                    if DB2_ENABLED and not ctx.sent_to_client and ctx.db2_reply is not None:
                        ctx.sent_to_client = True
                        logger.warning(
                            f"[{self.client_addr}] Immediate failover to DB2 for [req_id={req_id}] due to DB1 disconnect."
                        )
                        await self._send_to_client(ctx.db2_reply)
                    if not DB2_ENABLED or ctx.db2_reply is not None or not self.db2.alive:
                        self.pending.pop(req_id, None)
                        ctx.both_done_event.set()
                elif ch is self.db2:
                    if ctx.db2_sent_at is not None and ctx.db2_reply is None:
                        self.stats.db2.record_error()
                    if ctx.db1_reply is not None or not self.db1.alive:
                        self.pending.pop(req_id, None)
                        ctx.both_done_event.set()

            if DB2_ENABLED and (
                (not self.db1.alive and not self.db1.idle_closed)
                and (not self.db2.alive and not self.db2.idle_closed)
            ):
                logger.critical(
                    f"[{self.client_addr}] [MEGA-ERROR] BOTH DB1 AND DB2 ARE DEAD! "
                    f"DB1: {self.db1.fail_reason} | DB2: {self.db2.fail_reason}"
                )

    async def _ensure_channel_ready(self, ch: ServerChannel) -> bool:
        if ch.alive and ch.writer and not ch.writer.is_closing():
            return True
        if not ch.idle_closed:
            return False

        max_to = (
            self.runtime_cfg.db1_max_timeout
            if ch is self.db1
            else self.runtime_cfg.db2_max_timeout
        )
        await self._connect_channel(ch, max_to, is_reconnect=True, from_idle=True)
        return ch.alive

    async def manage_request_lifecycle(self, ctx: RequestContext):
        t1_timeout = self.runtime_cfg.t1_failover_timeout
        forced = self.runtime_cfg.forced_db

        if DB2_ENABLED and forced == "DB2" and (self.db2.alive or self.db2.idle_closed):
            async with self.lock:
                ctx.t1_expired = True
                if not ctx.sent_to_client and ctx.db2_reply is not None:
                    ctx.sent_to_client = True
                    await self._send_to_client(ctx.db2_reply)
        elif self.db1.alive or self.db1.idle_closed:
            try:
                await asyncio.wait_for(ctx.db1_done_event.wait(), timeout=t1_timeout)
            except asyncio.TimeoutError:
                pass

        async with self.lock:
            if ctx.db1_reply is None:
                ctx.t1_expired = True
                if DB2_ENABLED and not ctx.sent_to_client and ctx.db2_reply is not None:
                    ctx.sent_to_client = True
                    reason = self.db1.diagnose_timeout()
                    logger.warning(
                        f"[{self.client_addr}] DB1 unavailable/slow (> {t1_timeout}s) for [req_id={ctx.req_id}] "
                        f"({reason}). Forwarding DB2 reply."
                    )
                    await self._send_to_client(ctx.db2_reply)

            db1_unavailable = not self.db1.alive and not self.db1.idle_closed
            db2_unavailable = (not DB2_ENABLED) or (
                not self.db2.alive and not self.db2.idle_closed
            )

            if (db1_unavailable and ctx.db2_reply is not None) or (
                db2_unavailable and ctx.db1_reply is not None
            ):
                self.pending.pop(ctx.req_id, None)
                ctx.both_done_event.set()
                return

            if db1_unavailable and db2_unavailable:
                self.pending.pop(ctx.req_id, None)
                ctx.both_done_event.set()
                logger.error(
                    f"[{self.client_addr}] DB1 dead for [req_id={ctx.req_id}]: {self.db1.fail_reason}"
                )
                return

        max_wait = (
            max(self.runtime_cfg.db1_max_timeout, self.runtime_cfg.db2_max_timeout)
            if DB2_ENABLED
            else self.runtime_cfg.db1_max_timeout
        )
        remaining = max(0.0, max_wait - t1_timeout)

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

            if not has_db1 and ctx.db1_sent_at is not None:
                self.stats.db1.record_timeout()
            if DB2_ENABLED and not has_db2 and ctx.db2_sent_at is not None:
                self.stats.db2.record_timeout()

            if not DB2_ENABLED:
                if not has_db1:
                    logger.error(
                        f"[{self.client_addr}] DB1 HARD TIMEOUT for [req_id={ctx.req_id}]! "
                        f"Cause: [{db1_diag}]."
                    )
                return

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
        now = time.perf_counter()
        msg_type = packet[7]
        msg_name = GIOP_MSG_TYPES.get(msg_type, f"Unknown({msg_type})")

        if msg_type == 5:
            async with self.lock:
                has_pending = self._has_active_pending_for(ch)

            if not has_pending:
                await self._handle_idle_close(
                    ch, "Server sent GIOP CloseConnection (msg_type=5) while idle"
                )
            else:
                await self._handle_channel_death(
                    ch, "Server sent GIOP CloseConnection (msg_type=5) with active requests"
                )
            if ch is self.db1 and (
                not DB2_ENABLED or (not self.db2.alive and not self.db2.idle_closed)
            ):
                await self._send_to_client(packet)
            return

        if msg_type == 6:
            self.stats.get_server(ch.name).record_error()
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
            self.stats.get_server(ch.name).record_error()
            logger.error(
                f"[{self.client_addr}] Failed to extract req_id from {ch.name} ({msg_name}, len={len(packet)}): "
                f"{e} | hex={packet.hex()}"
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

            forced = self.runtime_cfg.forced_db

            if ch is self.db1:
                if ctx.db1_sent_at is not None and ctx.db1_reply is None:
                    self.stats.db1.record_reply((now - ctx.db1_sent_at) * 1000.0)
                ctx.db1_reply = packet
                ctx.db1_done_event.set()
                can_send_db1 = (
                    (not DB2_ENABLED)
                    or (forced != "DB2")
                    or (not self.db2.alive and not self.db2.idle_closed)
                )
                if not ctx.sent_to_client and can_send_db1:
                    ctx.sent_to_client = True
                    await self._send_to_client(packet)
                elif ctx.t1_expired:
                    logger.info(
                        f"[{self.client_addr}] DB1 late reply arrived for [req_id={req_id}], comparing."
                    )

            elif ch is self.db2:
                if ctx.db2_sent_at is not None and ctx.db2_reply is None:
                    self.stats.db2.record_reply((now - ctx.db2_sent_at) * 1000.0)
                ctx.db2_reply = packet
                can_send_db2 = (
                    (forced == "DB2")
                    or ctx.t1_expired
                    or (not self.db1.alive and not self.db1.idle_closed)
                )
                if can_send_db2 and not ctx.sent_to_client:
                    ctx.sent_to_client = True
                    if forced != "DB2":
                        logger.warning(
                            f"[{self.client_addr}] Forwarding DB2 reply for [req_id={req_id}] "
                            f"(DB1 status: {self.db1.diagnose_timeout()})."
                        )
                    await self._send_to_client(packet)

            if not DB2_ENABLED:
                if ctx.db1_reply is not None:
                    self.pending.pop(req_id, None)
                    ctx.both_done_event.set()
                return

            both_replied = ctx.db1_reply is not None and ctx.db2_reply is not None
            db2_dead = not self.db2.alive and not self.db2.idle_closed
            db1_dead = not self.db1.alive and not self.db1.idle_closed
            single_alive_done = (ctx.db1_reply is not None and db2_dead) or (
                ctx.db2_reply is not None and db1_dead
            )

            if both_replied:
                self.pending.pop(req_id, None)
                ctx.both_done_event.set()
                self._compare_replies(ctx)
            elif single_alive_done:
                self.pending.pop(req_id, None)
                ctx.both_done_event.set()
                dead_ch = self.db2 if db2_dead else self.db1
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
                ctx: RequestContext | None = None

                if msg_type == 0:
                    allowed, cmd_label = self._is_request_packet_allowed(packet)
                    if not allowed:
                        logger.warning(
                            f"[{self.client_addr}] DENIED cmd='{cmd_label}' for CN='{self.client_cn}'"
                        )
                        try:
                            req_id = extract_request_id(packet)
                            deny_reply = build_giop_no_permission_reply(packet, req_id)
                            await self._send_to_client(deny_reply)
                        except Exception as e:
                            logger.error(
                                f"[{self.client_addr}] Failed to build NO_PERMISSION reply: {e}"
                            )
                        continue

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
                            f"[{self.client_addr}] Client {msg_name} req_id parse error "
                            f"(len={len(packet)}): {e} | hex={packet.hex()}"
                        )
                else:
                    logger.info(f"[{self.client_addr}] CLIENT -> DB control msg: {msg_name}")

                if DB2_ENABLED:
                    await asyncio.gather(
                        self._ensure_channel_ready(self.db1),
                        self._ensure_channel_ready(self.db2),
                    )
                else:
                    await self._ensure_channel_ready(self.db1)

                db1_sent = False
                if self.db1.alive and self.db1.writer and not self.db1.writer.is_closing():
                    try:
                        if ctx is not None:
                            ctx.db1_sent_at = time.perf_counter()
                        self.stats.db1.record_request()
                        self.db1.writer.write(packet)
                        await self.db1.writer.drain()
                        db1_sent = True
                    except (ConnectionResetError, BrokenPipeError, OSError) as e:
                        await self._handle_channel_death(
                            self.db1, f"Write error ({type(e).__name__}: {e})"
                        )

                if not db1_sent and self.journal is not None:
                    self.journal.record_missed_request("DB1", packet, self.client_addr)

                if not DB2_ENABLED:
                    continue

                if DB1_HOST == DB2_HOST and DB1_PORT == DB2_PORT:
                    await asyncio.sleep(0.01)

                db2_sent = False
                if self.db2.alive and self.db2.writer and not self.db2.writer.is_closing():
                    try:
                        if ctx is not None:
                            ctx.db2_sent_at = time.perf_counter()
                        self.stats.db2.record_request()
                        self.db2.writer.write(packet)
                        await self.db2.writer.drain()
                        db2_sent = True
                    except (ConnectionResetError, BrokenPipeError, OSError) as e:
                        await self._handle_channel_death(
                            self.db2, f"Write error ({type(e).__name__}: {e})"
                        )

                if not db2_sent and self.journal is not None:
                    self.journal.record_missed_request("DB2", packet, self.client_addr)

        except (asyncio.IncompleteReadError, ConnectionResetError):
            pass

    async def pipe_db_to_proxy(self, ch: ServerChannel):
        while not self.closed:
            if not ch.alive:
                was_idle = ch.idle_closed
                if ch.name in self._skip_reconnect_sleep or was_idle:
                    self._skip_reconnect_sleep.discard(ch.name)
                    await asyncio.sleep(0.05)
                else:
                    delay = self.runtime_cfg.reconnect_timeout + random.uniform(0.0, 0.5)
                    await asyncio.sleep(delay)

                if self.closed:
                    break
                max_to = (
                    self.runtime_cfg.db1_max_timeout
                    if ch is self.db1
                    else self.runtime_cfg.db2_max_timeout
                )
                await self._connect_channel(ch, max_to, is_reconnect=True, from_idle=was_idle)
                if not ch.alive:
                    continue

            try:
                while ch.alive and not self.closed:
                    packet = await read_giop_message(ch.reader)
                    try:
                        await self.handle_reply(ch, packet)
                    except Exception as e:
                        logger.error(
                            f"[{self.client_addr}] Non-fatal error handling packet from {ch.name} "
                            f"(len={len(packet)}): {e} | hex={packet.hex()}"
                        )
            except asyncio.CancelledError:
                if self.closed:
                    break
            except asyncio.IncompleteReadError:
                async with self.lock:
                    has_pending = self._has_active_pending_for(ch)
                if not has_pending:
                    await self._handle_idle_close(ch, "Connection closed by server at idle (EOF)")
                else:
                    await self._handle_channel_death(
                        ch,
                        "Connection closed by server (EOF - process crashed or exited with pending requests)",
                    )
            except ConnectionResetError as e:
                await self._handle_channel_death(ch, f"Connection reset by peer (TCP RST: {e})")
            except Exception as e:
                if not self.closed:
                    await self._handle_channel_death(
                        ch, f"Reader fatal error ({type(e).__name__}: {e})"
                    )

    async def _connect_channel(
        self,
        ch: ServerChannel,
        timeout: float,
        is_reconnect: bool = False,
        from_idle: bool = False,
    ):
        async with ch.connect_lock:
            if ch.alive and ch.writer and not ch.writer.is_closing():
                return

            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(ch.host, ch.port), timeout=timeout
                )
                async with self.lock:
                    ch.reader = reader
                    ch.writer = writer
                    ch.alive = True
                    ch.idle_closed = False
                    ch.fail_reason = "Connected"
                    self.monitor.report_up(ch.name)

                if from_idle:
                    logger.info(
                        f"[{self.client_addr}] Re-established idle connection to {ch.name} ({ch.host} port {ch.port})"
                    )
                elif is_reconnect:
                    logger.warning(
                        f"[{self.client_addr}] [RECOVERY] Reconnected to {ch.name} ({ch.host} port {ch.port})"
                    )
                else:
                    logger.info(
                        f"[{self.client_addr}] Connected to {ch.name} ({ch.host} port {ch.port})"
                    )
            except asyncio.TimeoutError:
                reason = f"TCP connect timeout (> {timeout}s - host unreachable or firewall drop)"
                ch.mark_dead(reason)
                self.monitor.report_down(ch.name, reason)
                logger.error(
                    f"[{self.client_addr}] {'Reconnect' if is_reconnect else 'Connect'} failed for {ch.name}: {reason}"
                )
            except ConnectionRefusedError:
                reason = "TCP connection refused (server process down or wrong port)"
                ch.mark_dead(reason)
                self.monitor.report_down(ch.name, reason)
                logger.error(
                    f"[{self.client_addr}] {'Reconnect' if is_reconnect else 'Connect'} failed for {ch.name}: {reason}"
                )
            except OSError as e:
                reason = f"Network/OS error ({e.strerror or e})"
                ch.mark_dead(reason)
                self.monitor.report_down(ch.name, reason)
                logger.error(
                    f"[{self.client_addr}] {'Reconnect' if is_reconnect else 'Connect'} failed for {ch.name}: {reason}"
                )

    async def run(self):
        if not self._is_session_authorized():
            logger.warning(
                f"[{self.client_addr}] UNAUTHORIZED mTLS peer CN='{self.client_cn}'. Closing before DB connect."
            )
            self.client_writer.close()
            try:
                await self.client_writer.wait_closed()
            except Exception:
                pass
            return

        self.active_sessions.add(self)
        logger.info(
            f"New connection from {self.client_addr} CN='{self.client_cn}' (active={len(self.active_sessions)})"
        )

        try:
            if DB2_ENABLED:
                await asyncio.gather(
                    self._connect_channel(self.db1, self.runtime_cfg.db1_max_timeout),
                    self._connect_channel(self.db2, self.runtime_cfg.db2_max_timeout),
                )
                both_down = not self.db1.alive and not self.db2.alive
            else:
                await self._connect_channel(self.db1, self.runtime_cfg.db1_max_timeout)
                both_down = not self.db1.alive

            if both_down:
                logger.error(
                    f"[{self.client_addr}] DB1 unreachable: [{self.db1.fail_reason}]"
                )
                self.client_writer.close()
                return

            client_task = asyncio.create_task(self.pipe_client_to_dbs())
            db_tasks = [asyncio.create_task(self.pipe_db_to_proxy(self.db1))]
            if DB2_ENABLED:
                db_tasks.append(asyncio.create_task(self.pipe_db_to_proxy(self.db2)))

            await client_task
            self.closed = True

            for task in (*db_tasks, *self.bg_tasks):
                task.cancel()

            writers = (
                (self.db1.writer, self.db2.writer, self.client_writer)
                if DB2_ENABLED
                else (self.db1.writer, self.client_writer)
            )
            for w in writers:
                if w and not w.is_closing():
                    w.close()
        finally:
            self.active_sessions.discard(self)
            logger.info(
                f"Connection from {self.client_addr} CN='{self.client_cn}' closed (active={len(self.active_sessions)})"
            )
