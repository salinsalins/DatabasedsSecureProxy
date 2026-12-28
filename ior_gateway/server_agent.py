from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import ssl
import struct
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ior_gateway import giop_ior_rewriter, ior_codec

LOG = logging.getLogger("ior_gateway.server_agent")

GIOP_MAGIC = b"GIOP"
GIOP_HEADER_SIZE = 12
GIOP_MSG_REQUEST = 0
GIOP_MSG_FRAGMENT = 7
GIOP_FLAG_LITTLE_ENDIAN = 0x01
GIOP_FLAG_MORE_FRAGMENTS = 0x02

TARGET_KEY_ADDR = 0
TARGET_PROFILE_ADDR = 1
TARGET_REFERENCE_ADDR = 2
TAG_INTERNET_IOP = 0

DB_READ_OPS = frozenset(
    {
        "DbImportDevice",
        "DbGetDeviceList",
        "DbGetDeviceProperty",
        "DbGetClassProperty",
        "DbGetProperty",
        "DbGetDeviceDomainList",
        "DbGetDeviceFamilyList",
        "DbGetDeviceMemberList",
        "DbInfo",
    }
)

DS_REGISTRAR_OPS = DB_READ_OPS | frozenset(
    {
        "DbExportDevice",
        "DbUnExportDevice",
        "DbUnExportServer",
        "DbPutDeviceAttributeProperty2",
        "DbDeleteDeviceAttributeProperty",
    }
)

DS_READ_OPS = frozenset(
    {
        "read_attributes",
        "read_attributes_2",
        "read_attributes_3",
        "read_attributes_4",
        "read_attributes_5",
        "get_attribute_config",
        "get_attribute_config_2",
        "get_attribute_config_3",
        "state",
        "status",
        "ping",
        "info",
        "info_3",
        "black_box",
        "description",
        "name",
        "adm_name",
    }
)

DEFAULT_ADMIN_CNS = frozenset({"tango-admin", "readwrite"})
DEFAULT_READONLY_CNS = frozenset({"jive-readonly", "readonly"})
DEFAULT_REGISTRAR_CNS = frozenset({"ds-registrar"})


def _align(offset: int, boundary: int) -> int:
    rem = offset % boundary
    return offset if rem == 0 else offset + (boundary - rem)


class CdrReader:
    def __init__(self, data: bytes, little_endian: bool, start: int = 0) -> None:
        self.data = data
        self.endian = "<" if little_endian else ">"
        self.pos = start

    def align(self, boundary: int) -> None:
        self.pos = _align(self.pos, boundary)
        if self.pos > len(self.data):
            raise ValueError("CDR buffer truncated on alignment")

    def read_bytes(self, count: int) -> bytes:
        end = self.pos + count
        if end > len(self.data):
            raise ValueError("CDR buffer truncated on bytes read")
        chunk = self.data[self.pos : end]
        self.pos = end
        return chunk

    def read_u8(self) -> int:
        return self.read_bytes(1)[0]

    def read_u16(self) -> int:
        self.align(2)
        return struct.unpack(f"{self.endian}H", self.read_bytes(2))[0]

    def read_u32(self) -> int:
        self.align(4)
        return struct.unpack(f"{self.endian}I", self.read_bytes(4))[0]

    def read_octet_seq(self) -> bytes:
        length = self.read_u32()
        return self.read_bytes(length)

    def read_string(self) -> str:
        raw = self.read_octet_seq()
        if raw.endswith(b"\x00"):
            raw = raw[:-1]
        return raw.decode("utf-8", errors="replace")

    def skip_service_context_list(self) -> None:
        count = self.read_u32()
        for _ in range(count):
            _ctx_id = self.read_u32()
            _ctx_data = self.read_octet_seq()


@dataclass(frozen=True)
class GiopFrame:
    major: int
    minor: int
    flags: int
    msg_type: int
    body: bytes

    @property
    def little_endian(self) -> bool:
        return bool(self.flags & GIOP_FLAG_LITTLE_ENDIAN)

    @property
    def more_fragments(self) -> bool:
        return bool(self.flags & GIOP_FLAG_MORE_FRAGMENTS)

    def raw_bytes(self) -> bytes:
        endian = "<" if self.little_endian else ">"
        header = GIOP_MAGIC + struct.pack(
            f"{endian}BBBBI",
            self.major,
            self.minor,
            self.flags,
            self.msg_type,
            len(self.body),
        )
        return header + self.body


async def read_giop_frame(
    reader: asyncio.StreamReader,
    max_frame_size: int = 16 * 1024 * 1024,
) -> GiopFrame | None:
    try:
        header = await reader.readexactly(GIOP_HEADER_SIZE)
    except asyncio.IncompleteReadError as exc:
        if not exc.partial:
            return None
        raise ValueError("Truncated GIOP header") from exc

    if header[:4] != GIOP_MAGIC:
        raise ValueError(f"Invalid GIOP magic: {header[:4]!r}")

    major = header[4]
    minor = header[5]
    flags = header[6]
    msg_type = header[7]
    endian = "<" if (flags & GIOP_FLAG_LITTLE_ENDIAN) else ">"
    msg_size = struct.unpack(f"{endian}I", header[8:12])[0]
    if msg_size > max_frame_size:
        raise ValueError(f"GIOP frame too large: {msg_size}")

    body = await reader.readexactly(msg_size)
    return GiopFrame(
        major=major,
        minor=minor,
        flags=flags,
        msg_type=msg_type,
        body=body,
    )


def _extract_object_key_from_iiop_profile(profile_data: bytes) -> bytes:
    if not profile_data:
        raise ValueError("Empty IIOP profile encapsulation")
    encap_le = bool(profile_data[0] & 1)
    cdr = CdrReader(profile_data, little_endian=encap_le, start=1)
    _iiop_major = cdr.read_u8()
    _iiop_minor = cdr.read_u8()
    _host = cdr.read_string()
    _port = cdr.read_u16()
    return cdr.read_octet_seq()


def _extract_object_key_from_ior_profiles(cdr: CdrReader) -> bytes:
    _type_id = cdr.read_string()
    profile_count = cdr.read_u32()
    for _ in range(profile_count):
        tag = cdr.read_u32()
        profile_data = cdr.read_octet_seq()
        if tag == TAG_INTERNET_IOP:
            return _extract_object_key_from_iiop_profile(profile_data)
    raise ValueError("No TAG_INTERNET_IOP profile found in TargetAddress")


def parse_request_header(frame: GiopFrame) -> tuple[bytes, str, CdrReader]:
    if frame.msg_type != GIOP_MSG_REQUEST:
        raise ValueError(f"Expected GIOP Request (0), got {frame.msg_type}")

    cdr = CdrReader(frame.body, little_endian=frame.little_endian, start=0)

    if frame.major == 1 and frame.minor in (0, 1):
        cdr.skip_service_context_list()
        _request_id = cdr.read_u32()
        _response_expected = cdr.read_u8()
        if frame.minor == 1:
            cdr.read_bytes(3)
        object_key = cdr.read_octet_seq()
        operation = cdr.read_string()
        _principal = cdr.read_octet_seq()
        return object_key, operation, cdr

    if frame.major == 1 and frame.minor == 2:
        _request_id = cdr.read_u32()
        _response_flags = cdr.read_u8()
        cdr.read_bytes(3)
        target_disc = cdr.read_u16()
        if target_disc == TARGET_KEY_ADDR:
            object_key = cdr.read_octet_seq()
        elif target_disc == TARGET_PROFILE_ADDR:
            tag = cdr.read_u32()
            profile_data = cdr.read_octet_seq()
            if tag != TAG_INTERNET_IOP:
                raise ValueError(f"Unsupported TargetAddress profile tag: {tag}")
            object_key = _extract_object_key_from_iiop_profile(profile_data)
        elif target_disc == TARGET_REFERENCE_ADDR:
            _selected_idx = cdr.read_u32()
            object_key = _extract_object_key_from_ior_profiles(cdr)
        else:
            raise ValueError(
                f"Unknown GIOP 1.2 TargetAddress discriminator: {target_disc}"
            )

        operation = cdr.read_string()
        cdr.skip_service_context_list()
        cdr.align(8)
        return object_key, operation, cdr

    raise ValueError(f"Unsupported GIOP version: {frame.major}.{frame.minor}")


def extract_object_key(frame: GiopFrame) -> bytes:
    object_key, _operation, _cdr = parse_request_header(frame)
    return object_key


def _extract_peer_cn(writer: asyncio.StreamWriter) -> str | None:
    ssl_obj = writer.get_extra_info("ssl_object")
    if ssl_obj is None:
        return None
    cert = ssl_obj.getpeercert() or {}
    for rdn in cert.get("subject", ()):
        for key, value in rdn:
            if key == "commonName":
                return str(value)
    return None


@dataclass(frozen=True)
class CertPolicy:
    admin_cns: frozenset[str] = DEFAULT_ADMIN_CNS
    readonly_cns: frozenset[str] = DEFAULT_READONLY_CNS
    registrar_cns: frozenset[str] = DEFAULT_REGISTRAR_CNS

    def classify_cn(self, cn: str | None) -> str | None:
        if not cn:
            return None
        if cn in self.admin_cns:
            return "admin"
        if cn in self.registrar_cns or cn.startswith("ds-registrar-"):
            return "registrar"
        if cn in self.readonly_cns:
            return "readonly"
        return None

    def is_db_operation_allowed(self, cn: str | None, operation: str) -> bool:
        role = self.classify_cn(cn)
        if role == "admin":
            return True
        if role == "registrar":
            return operation in DS_REGISTRAR_OPS
        if role == "readonly":
            return operation in DB_READ_OPS
        return False

    def is_ds_operation_allowed(self, cn: str | None, operation: str) -> bool:
        role = self.classify_cn(cn)
        if role == "admin":
            return True
        if role == "readonly":
            return operation in DS_READ_OPS
        return False


def _extract_endpoint_from_ior(ior_str: str) -> tuple[bytes, str, int] | None:
    if not ior_str.startswith("IOR:"):
        return None

    for fn_name in ("parse_ior", "decode_ior", "unpack_ior"):
        fn = getattr(ior_codec, fn_name, None)
        if callable(fn):
            parsed: Any = fn(ior_str)
            object_key, host, port = _normalize_parsed_ior(parsed)
            if object_key is not None and host and port:
                return object_key, host, port

    raw = bytes.fromhex(ior_str[4:].strip())
    if not raw:
        return None
    cdr = CdrReader(raw, little_endian=bool(raw[0] & 1), start=1)
    _type_id = cdr.read_string()
    profile_count = cdr.read_u32()
    for _ in range(profile_count):
        tag = cdr.read_u32()
        profile_data = cdr.read_octet_seq()
        if tag == TAG_INTERNET_IOP and profile_data:
            pcdr = CdrReader(
                profile_data, little_endian=bool(profile_data[0] & 1), start=1
            )
            _iiop_major = pcdr.read_u8()
            _iiop_minor = pcdr.read_u8()
            host = pcdr.read_string()
            port = pcdr.read_u16()
            object_key = pcdr.read_octet_seq()
            return object_key, host, port
    return None


def _normalize_parsed_ior(
    parsed: Any,
) -> tuple[bytes | None, str | None, int | None]:
    if isinstance(parsed, dict):
        profiles = parsed.get("profiles") or [parsed]
        for prof in profiles:
            if not isinstance(prof, dict):
                continue
            key = prof.get("object_key")
            host = prof.get("host")
            port = prof.get("port")
            if isinstance(key, str):
                key = bytes.fromhex(key)
            if isinstance(key, (bytes, bytearray)) and host and port:
                return bytes(key), str(host), int(port)
        return None, None, None

    profiles = getattr(parsed, "profiles", None)
    items = profiles if profiles is not None else [parsed]
    for item in items:
        key = getattr(item, "object_key", None)
        host = getattr(item, "host", None)
        port = getattr(item, "port", None)
        if isinstance(key, str):
            key = bytes.fromhex(key)
        if isinstance(key, (bytes, bytearray)) and host and port:
            return bytes(key), str(host), int(port)
    return None, None, None


def extract_db_export_device_route(
    frame: GiopFrame,
) -> tuple[bytes, str, int, str] | None:
    if frame.msg_type != GIOP_MSG_REQUEST:
        return None
    if b"DbExportDevice" not in frame.body or b"IOR:" not in frame.body:
        return None
    m = __import__("re").search(rb"IOR:[0-9a-fA-F]+", frame.body)
    ep = _extract_endpoint_from_ior(m.group(0).decode()) if m else None
    if not ep or not ep[0]:
        return None
    dev_name = "DbExportDevice"
    ior_pos = m.start()
    if ior_pos >= 8:
        import struct
        endian = "<" if frame.little_endian else ">"
        for back in range(8, min(ior_pos, 260), 4):
            pos = ior_pos - back
            slen = struct.unpack_from(endian + "I", frame.body, pos - 4)[0]
            if 3 <= slen <= 128 and pos + slen <= ior_pos - 4:
                raw = frame.body[pos : pos + slen - 1]
                if frame.body[pos + slen - 1 : pos + slen] == b"\x00" and raw.count(b"/") >= 2:
                    try:
                        cand = raw.decode("ascii")
                        if all(33 <= ord(c) <= 126 for c in cand):
                            dev_name = cand
                            break
                    except UnicodeDecodeError:
                        pass
    return ep[0], ep[1], ep[2], dev_name


def _rewrite_export_giop_bytes(
    raw_msg: bytes,
    public_host: str,
    public_port: int,
) -> bytes:
    for fn_name in (
        "rewrite_giop_ior_strings",
        "rewrite_giop_message",
        "rewrite_giop_ior",
        "rewrite_message_iors",
        "rewrite_iors_in_giop",
    ):
        fn = getattr(giop_ior_rewriter, fn_name, None)
        if not callable(fn):
            continue
        for call in (
            lambda f=fn: f(raw_msg, public_host, public_port),
            lambda f=fn: f(raw_msg, new_host=public_host, new_port=public_port),
            lambda f=fn: f(raw_msg, host=public_host, port=public_port),
            lambda f=fn: f(
                raw_msg,
                lambda _h, _p: (public_host, public_port),
            ),
        ):
            try:
                result = call()
            except TypeError:
                continue
            if isinstance(result, tuple):
                result = result[0]
            if isinstance(result, (bytes, bytearray)):
                return bytes(result)
    return raw_msg


class RouteTable:
    def __init__(self, json_path: Path) -> None:
        self.json_path = json_path
        self._routes: dict[bytes, tuple[str, int]] = {}
        self._dev_keys: dict[str, bytes] = {}
        self._dev_keys_path = json_path.with_name(f"{json_path.stem}.devices.json")
        self._lock = asyncio.Lock()
        self.load()

    def load(self) -> None:
        if not self.json_path.exists():
            return
        try:
            payload = json.loads(self.json_path.read_text(encoding="utf-8"))
        except Exception:
            LOG.exception("Failed to read route table from %s", self.json_path)
            return

        loaded: dict[bytes, tuple[str, int]] = {}
        for key_hex, target in payload.items():
            try:
                key_bytes = bytes.fromhex(key_hex)
                if isinstance(target, list) and len(target) == 2:
                    host, port = str(target[0]), int(target[1])
                elif isinstance(target, dict):
                    host, port = str(target["host"]), int(target["port"])
                else:
                    continue
                loaded[key_bytes] = (host, port)
            except (TypeError, ValueError, KeyError):
                continue

        self._routes = loaded
        if self._dev_keys_path.exists():
            try:
                raw_dk = json.loads(self._dev_keys_path.read_text(encoding="utf-8"))
                self._dev_keys = {
                    str(k): bytes.fromhex(v)
                    for k, v in raw_dk.items()
                    if bytes.fromhex(v) in self._routes
                }
            except Exception:
                LOG.exception("Failed to read device key index from %s", self._dev_keys_path)
        LOG.info("Loaded %d routes from %s", len(self._routes), self.json_path)

    def lookup(self, object_key: bytes) -> tuple[str, int] | None:
        return self._routes.get(object_key)

    async def upsert(
        self,
        object_key: bytes,
        host: str,
        port: int,
        dev_name: str = "",
    ) -> None:
        async with self._lock:
            new_target = (host, port)
            norm_dev = dev_name.strip().lower()
            if norm_dev == "dbexportdevice":
                norm_dev = ""
            prev_key = self._dev_keys.get(norm_dev) if norm_dev else None
            stale_removed = False
            if prev_key is not None and prev_key != object_key:
                stale_removed = self._routes.pop(prev_key, None) is not None
            if not stale_removed and self._routes.get(object_key) == new_target:
                if norm_dev:
                    self._dev_keys[norm_dev] = object_key
                return
            self._routes[object_key] = new_target
            if norm_dev:
                self._dev_keys[norm_dev] = object_key
            self._save_atomic()
        LOG.info(
            "Registered route dev=%s object_key=%s -> %s:%d",
            dev_name or "-",
            object_key.hex(),
            host,
            port,
        )

    def _save_atomic(self) -> None:
        self.json_path.parent.mkdir(parents=True, exist_ok=True)
        serializable = {
            key.hex(): [host, port]
            for key, (host, port) in sorted(self._routes.items())
        }
        encoded = json.dumps(serializable, indent=2, sort_keys=True) + "\n"
        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{self.json_path.name}.",
            suffix=".tmp",
            dir=str(self.json_path.parent),
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(encoded)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_name, self.json_path)
            dk_encoded = json.dumps({k: v.hex() for k, v in sorted(self._dev_keys.items())}, indent=2, sort_keys=True) + "\n"
            self._dev_keys_path.write_text(dk_encoded, encoding="utf-8")
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise


async def _pipe(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
) -> None:
    try:
        while True:
            chunk = await reader.read(65536)
            if not chunk:
                break
            writer.write(chunk)
            await writer.drain()
    except (ConnectionResetError, BrokenPipeError, asyncio.CancelledError):
        pass
    finally:
        if not writer.is_closing():
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass


async def _read_request_with_fragments(
    reader: asyncio.StreamReader,
) -> tuple[GiopFrame, list[GiopFrame]] | None:
    first = await read_giop_frame(reader)
    if first is None:
        return None

    extra_frames: list[GiopFrame] = []
    combined_body = first.body
    more = first.more_fragments

    while more:
        frag = await read_giop_frame(reader)
        if frag is None:
            raise ValueError("EOF while reading GIOP Fragment")
        if frag.msg_type != GIOP_MSG_FRAGMENT:
            raise ValueError(f"Expected GIOP Fragment (7), got {frag.msg_type}")
        extra_frames.append(frag)
        if frag.major == 1 and frag.minor == 2:
            if len(frag.body) < 4:
                raise ValueError("Short GIOP 1.2 Fragment body")
            combined_body += frag.body[4:]
        else:
            combined_body += frag.body
        more = frag.more_fragments

    assembled = GiopFrame(
        major=first.major,
        minor=first.minor,
        flags=first.flags & ~GIOP_FLAG_MORE_FRAGMENTS,
        msg_type=first.msg_type,
        body=combined_body,
    )
    return assembled, [first, *extra_frames]


class NodeServerAgent:
    def __init__(
        self,
        listen_host: str,
        listen_port: int,
        db_listen_host: str,
        db_listen_port: int,
        db_upstream_host: str,
        db_upstream_port: int,
        route_table: RouteTable,
        server_ssl: ssl.SSLContext | None,
        db_client_ssl: ssl.SSLContext | None,
        cert_policy: CertPolicy,
        local_bind_host: str = "127.0.0.1",
        public_host: str | None = None,
        db_tls_hostname: str | None = None,
        db_object_keys: frozenset[bytes] = frozenset({b"database"}),
    ) -> None:
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.db_listen_host = db_listen_host
        self.db_listen_port = db_listen_port
        self.db_upstream_host = db_upstream_host
        self.db_upstream_port = db_upstream_port
        self.route_table = route_table
        self.server_ssl = server_ssl
        self.db_client_ssl = db_client_ssl
        self.cert_policy = cert_policy
        self.local_bind_host = local_bind_host
        self.public_host = public_host
        self.db_tls_hostname = db_tls_hostname or db_upstream_host
        self.db_object_keys = db_object_keys

    def _is_db_target(self, object_key: bytes, operation: str) -> bool:
        return object_key in self.db_object_keys or operation.startswith("Db")

    def _check_mtls_operation(
        self,
        peer_cn: str | None,
        is_db: bool,
        operation: str,
        peer: Any,
    ) -> bool:
        if self.server_ssl is None:
            return True
        allowed = (
            self.cert_policy.is_db_operation_allowed(peer_cn, operation)
            if is_db
            else self.cert_policy.is_ds_operation_allowed(peer_cn, operation)
        )
        if not allowed:
            LOG.warning(
                "Blocked GIOP op=%s target=%s for cert CN=%r from %s",
                operation,
                "db" if is_db else "ds",
                peer_cn,
                peer,
            )
        return allowed

    async def handle_mtls_client(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        peer = client_writer.get_extra_info("peername")
        peer_cn = _extract_peer_cn(client_writer)
        backend_writer: asyncio.StreamWriter | None = None
        try:
            initial = await asyncio.wait_for(
                _read_request_with_fragments(client_reader),
                timeout=10.0,
            )
            if initial is None:
                return

            assembled, raw_frames = initial
            object_key, operation, _cdr = parse_request_header(assembled)
            is_db = self._is_db_target(object_key, operation)

            if not self._check_mtls_operation(peer_cn, is_db, operation, peer):
                return

            if is_db:
                connect_host = self.db_upstream_host
                target_port = self.db_upstream_port
            else:
                target = self.route_table.lookup(object_key)
                if target is None:
                    LOG.warning(
                        "Unknown object_key=%s from %s (CN=%r)",
                        object_key.hex(),
                        peer,
                        peer_cn,
                    )
                    return
                target_host, target_port = target
                connect_host = (
                    self.local_bind_host
                    if target_host in ("0.0.0.0", "::", "")
                    else target_host
                )

            backends: dict[
                tuple[str, int],
                tuple[asyncio.StreamReader, asyncio.StreamWriter],
            ] = {}
            pump_tasks: list[asyncio.Task[None]] = []
            client_write_lock = asyncio.Lock()

            async def pump_backend(
                b_reader: asyncio.StreamReader,
            ) -> None:
                try:
                    while True:
                        chunk = await b_reader.read(65536)
                        if not chunk:
                            break
                        async with client_write_lock:
                            if client_writer.is_closing():
                                break
                            client_writer.write(chunk)
                            await client_writer.drain()
                except (
                    ConnectionResetError,
                    BrokenPipeError,
                    asyncio.CancelledError,
                ):
                    pass

            async def get_backend(
                b_host: str,
                b_port: int,
            ) -> asyncio.StreamWriter:
                ep = (b_host, b_port)
                existing = backends.get(ep)
                if existing is not None and not existing[1].is_closing():
                    return existing[1]
                b_reader, b_writer = await asyncio.wait_for(
                    asyncio.open_connection(b_host, b_port),
                    timeout=5.0,
                )
                backends[ep] = (b_reader, b_writer)
                pump_tasks.append(asyncio.create_task(pump_backend(b_reader)))
                return b_writer

            active_writer = await get_backend(connect_host, target_port)
            for frame in raw_frames:
                active_writer.write(frame.raw_bytes())
            await active_writer.drain()

            try:
                while True:
                    next_msg = await _read_request_with_fragments(
                        client_reader
                    )
                    if next_msg is None:
                        break
                    next_assembled, next_frames = next_msg
                    if next_assembled.msg_type == GIOP_MSG_REQUEST:
                        next_key, next_op, _ = parse_request_header(
                            next_assembled
                        )
                        next_is_db = self._is_db_target(next_key, next_op)
                        if not self._check_mtls_operation(
                            peer_cn, next_is_db, next_op, peer
                        ):
                            break
                        if next_is_db:
                            n_host = self.db_upstream_host
                            n_port = self.db_upstream_port
                        else:
                            n_target = self.route_table.lookup(next_key)
                            if n_target is None:
                                LOG.warning(
                                    "Unknown object_key=%s from %s (CN=%r)",
                                    next_key.hex(),
                                    peer,
                                    peer_cn,
                                )
                                break
                            nt_host, n_port = n_target
                            n_host = (
                                self.local_bind_host
                                if nt_host in ("0.0.0.0", "::", "")
                                else nt_host
                            )
                        active_writer = await get_backend(n_host, n_port)
                    for frame in next_frames:
                        active_writer.write(frame.raw_bytes())
                    await active_writer.drain()
            except (
                ConnectionResetError,
                BrokenPipeError,
                asyncio.CancelledError,
            ):
                pass
            except ValueError as exc:
                LOG.warning(
                    "mTLS GIOP parse error from %s (CN=%r): %s",
                    peer,
                    peer_cn,
                    exc,
                )
            finally:
                for task in pump_tasks:
                    task.cancel()
                if pump_tasks:
                    await asyncio.gather(*pump_tasks, return_exceptions=True)
                for _br, bw in backends.values():
                    if not bw.is_closing():
                        bw.close()
                        try:
                            await bw.wait_closed()
                        except Exception:
                            pass
        except Exception as exc:
            LOG.warning(
                "mTLS session error from %s (CN=%r): %s",
                peer,
                peer_cn,
                exc,
            )
        finally:
            for writer in (backend_writer, client_writer):
                if writer is not None and not writer.is_closing():
                    writer.close()
                    try:
                        await writer.wait_closed()
                    except Exception:
                        pass

    async def handle_db_relay_client(
        self,
        ds_reader: asyncio.StreamReader,
        ds_writer: asyncio.StreamWriter,
    ) -> None:
        peer = ds_writer.get_extra_info("peername")
        db_writer: asyncio.StreamWriter | None = None
        try:
            db_reader, db_writer = await asyncio.wait_for(
                asyncio.open_connection(
                    self.db_upstream_host,
                    self.db_upstream_port,
                    ssl=self.db_client_ssl,
                    server_hostname=(
                        self.db_tls_hostname if self.db_client_ssl else None
                    ),
                ),
                timeout=5.0,
            )

            async def forward_ds_to_db() -> None:
                try:
                    while True:
                        msg = await _read_request_with_fragments(ds_reader)
                        if msg is None:
                            break
                        assembled, raw_frames = msg
                        exported = extract_db_export_device_route(assembled)
                        if exported is not None:
                            obj_key, host, port, dev_name = exported
                            await self.route_table.upsert(
                                obj_key,
                                host,
                                port,
                                dev_name=dev_name,
                            )
                            if self.public_host:
                                rewritten = _rewrite_export_giop_bytes(
                                    assembled.raw_bytes(),
                                    self.public_host,
                                    self.listen_port,
                                )
                                db_writer.write(rewritten)
                                await db_writer.drain()
                                continue
                        for frame in raw_frames:
                            db_writer.write(frame.raw_bytes())
                        await db_writer.drain()
                except (
                    ConnectionResetError,
                    BrokenPipeError,
                    asyncio.CancelledError,
                ):
                    pass
                except ValueError as exc:
                    LOG.warning("DB relay GIOP parse error from %s: %s", peer, exc)
                finally:
                    if not db_writer.is_closing():
                        db_writer.close()
                        try:
                            await db_writer.wait_closed()
                        except Exception:
                            pass

            await asyncio.gather(
                forward_ds_to_db(),
                self._db2ds(db_reader, ds_writer),
            )
        except Exception as exc:
            LOG.warning("DB relay session error from %s: %s", peer, exc)
        finally:
            for writer in (db_writer, ds_writer):
                if writer is not None and not writer.is_closing():
                    writer.close()
                    try:
                        await writer.wait_closed()
                    except Exception:
                        pass

    async def _db2ds(self, db_reader: asyncio.StreamReader, ds_writer: asyncio.StreamWriter) -> None:
        from ior_gateway.giop_ior_rewriter import rewrite_giop_ior_strings
        try:
            while (frame := await read_giop_frame(db_reader)) is not None:
                raw, _ = rewrite_giop_ior_strings(frame.raw_bytes(), lambda _h, _p: (self.db_listen_host, self.db_listen_port))
                ds_writer.write(raw)
                await ds_writer.drain()
        except (ConnectionResetError, BrokenPipeError, asyncio.CancelledError):
            pass

    async def serve(self) -> None:
        mtls_server = await asyncio.start_server(
            self.handle_mtls_client,
            host=self.listen_host,
            port=self.listen_port,
            ssl=self.server_ssl,
        )
        db_relay_server = await asyncio.start_server(
            self.handle_db_relay_client,
            host=self.db_listen_host,
            port=self.db_listen_port,
        )
        LOG.info(
            "Node server_agent listening: mTLS=%s:%d (public=%s:%d), "
            "db_relay=%s:%d -> %s:%d (sni=%s), routes=%s",
            self.listen_host,
            self.listen_port,
            self.public_host or "-",
            self.listen_port,
            self.db_listen_host,
            self.db_listen_port,
            self.db_upstream_host,
            self.db_upstream_port,
            self.db_tls_hostname,
            self.route_table.json_path,
        )
        async with mtls_server, db_relay_server:
            await asyncio.gather(
                mtls_server.serve_forever(),
                db_relay_server.serve_forever(),
            )


def _build_server_ssl(
    certfile: str | None,
    keyfile: str | None,
    cafile: str | None,
) -> ssl.SSLContext | None:
    if not (certfile and keyfile and cafile):
        return None
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH, cafile=cafile)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    if hasattr(ssl, "VERIFY_X509_STRICT"):
        ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT
    ctx.load_cert_chain(certfile=certfile, keyfile=keyfile)
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def _build_client_ssl(
    certfile: str | None,
    keyfile: str | None,
    cafile: str | None,
) -> ssl.SSLContext | None:
    if not (certfile and keyfile and cafile):
        return None
    ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=cafile)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    if hasattr(ssl, "VERIFY_X509_STRICT"):
        ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT
    ctx.load_cert_chain(certfile=certfile, keyfile=keyfile)
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def _parse_cn_set(raw: str | None, fallback: frozenset[str]) -> frozenset[str]:
    if not raw:
        return fallback
    items = {part.strip() for part in raw.split(",") if part.strip()}
    return frozenset(items) if items else fallback


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Unified node mTLS gateway routing GIOP requests by object_key "
            "with certificate CN operation filtering"
        )
    )
    parser.add_argument(
        "--listen-host",
        default=os.environ.get("DS_GATEWAY_BIND", "0.0.0.0"),
    )
    parser.add_argument(
        "--listen-port",
        type=int,
        default=int(os.environ.get("DS_GATEWAY_PORT", "12000")),
    )
    parser.add_argument(
        "--public-host",
        default=os.environ.get("DS_PUBLIC_HOST"),
    )
    parser.add_argument("--db-listen-host", default="127.0.0.1")
    parser.add_argument(
        "--db-listen-port",
        type=int,
        default=int(os.environ.get("DS_DB_PORT", "11003")),
    )
    parser.add_argument(
        "--db-upstream-host",
        default=os.environ.get("PROXY_HOST", "127.0.0.1"),
    )
    parser.add_argument(
        "--db-upstream-port",
        type=int,
        default=int(os.environ.get("PROXY_PORT", "10000")),
    )
    parser.add_argument(
        "--db-tls-hostname",
        default=os.environ.get("PROXY_TLS_HOSTNAME"),
    )
    parser.add_argument(
        "--routes-file",
        default=os.environ.get(
            "DS_ROUTES_FILE", "/var/lib/tango-ds-gateway/routes.json"
        ),
    )
    parser.add_argument("--local-bind-host", default="127.0.0.1")
    parser.add_argument(
        "--cert",
        default=os.environ.get("TANGO_TLS_CERT_FILE"),
    )
    parser.add_argument(
        "--key",
        default=os.environ.get("TANGO_TLS_KEY_FILE"),
    )
    parser.add_argument(
        "--ca",
        default=os.environ.get("TANGO_TLS_CA_FILE"),
    )
    parser.add_argument("--db-tls", action="store_true")
    parser.add_argument(
        "--db-cert",
        default=os.environ.get("TANGO_DS_CERT"),
    )
    parser.add_argument(
        "--db-key",
        default=os.environ.get("TANGO_DS_KEY"),
    )
    parser.add_argument(
        "--admin-cns",
        default=",".join(sorted(DEFAULT_ADMIN_CNS)),
    )
    parser.add_argument(
        "--readonly-cns",
        default=",".join(sorted(DEFAULT_READONLY_CNS)),
    )
    parser.add_argument(
        "--registrar-cns",
        default=",".join(sorted(DEFAULT_REGISTRAR_CNS)),
    )
    parser.add_argument("--log-level", default="INFO")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    logging.basicConfig(
        level=getattr(logging, args.log_level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    route_table = RouteTable(Path(args.routes_file))
    server_ssl = _build_server_ssl(args.cert, args.key, args.ca)
    db_cert = args.db_cert or args.cert
    db_key = args.db_key or args.key
    db_client_ssl = (
        _build_client_ssl(db_cert, db_key, args.ca) if args.db_tls else None
    )
    cert_policy = CertPolicy(
        admin_cns=_parse_cn_set(args.admin_cns, DEFAULT_ADMIN_CNS),
        readonly_cns=_parse_cn_set(args.readonly_cns, DEFAULT_READONLY_CNS),
        registrar_cns=_parse_cn_set(args.registrar_cns, DEFAULT_REGISTRAR_CNS),
    )
    agent = NodeServerAgent(
        listen_host=args.listen_host,
        listen_port=args.listen_port,
        db_listen_host=args.db_listen_host,
        db_listen_port=args.db_listen_port,
        db_upstream_host=args.db_upstream_host,
        db_upstream_port=args.db_upstream_port,
        route_table=route_table,
        server_ssl=server_ssl,
        db_client_ssl=db_client_ssl,
        cert_policy=cert_policy,
        local_bind_host=args.local_bind_host,
        public_host=args.public_host,
        db_tls_hostname=args.db_tls_hostname,
    )
    asyncio.run(agent.serve())


if __name__ == "__main__":
    main()
