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

from ior_gateway import ior_codec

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
                profile_data,
                little_endian=bool(profile_data[0] & 1),
                start=1,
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
    try:
        _req_key, operation, cdr = parse_request_header(frame)
    except ValueError:
        return None

    if operation != "DbExportDevice":
        return None

    try:
        argc = cdr.read_u32()
        if argc < 2 or argc > 64:
            return None
        args = [cdr.read_string() for _ in range(argc)]
    except ValueError:
        return None

    dev_name = args[0]
    ior_str = args[1]
    arg_host = args[2] if len(args) >= 3 and args[2] else None

    endpoint = _extract_endpoint_from_ior(ior_str)
    if endpoint is None:
        return None

    object_key, ior_host, port = endpoint
    if not ior_host or not (1 <= port <= 65535):
        return None
    host = ior_host
    if arg_host:
        LOG.debug("Ignoring caller-provided route host=%s; using IOR host=%s", arg_host, ior_host)
    return object_key, host, port, dev_name


class RouteTable:
    def __init__(self, json_path: Path) -> None:
        self.json_path = json_path
        self._routes: dict[bytes, tuple[str, int]] = {}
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
                if not host or not (1 <= port <= 65535):
                    continue
                loaded[key_bytes] = (host, port)
            except (TypeError, ValueError, KeyError):
                continue

        self._routes = loaded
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
        if not host or not isinstance(port, int) or not (1 <= port <= 65535):
            raise ValueError(f"Invalid route endpoint: {host}:{port}")
        async with self._lock:
            new_target = (host, port)
            if self._routes.get(object_key) == new_target:
                return
            self._routes[object_key] = new_target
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


async def _read_initial_request_with_fragments(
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
        flags=first.flags,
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
        local_bind_host: str = "127.0.0.1",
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
        self.local_bind_host = local_bind_host

    async def handle_mtls_client(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        peer = client_writer.get_extra_info("peername")
        backend_writer: asyncio.StreamWriter | None = None
        try:
            initial = await asyncio.wait_for(
                _read_initial_request_with_fragments(client_reader),
                timeout=10.0,
            )
            if initial is None:
                return

            assembled, raw_frames = initial
            object_key = extract_object_key(assembled)
            target = self.route_table.lookup(object_key)
            if target is None:
                LOG.warning(
                    "Unknown object_key=%s from %s",
                    object_key.hex(),
                    peer,
                )
                return

            target_host, target_port = target
            connect_host = (
                self.local_bind_host
                if target_host in ("0.0.0.0", "::", "")
                else target_host
            )
            backend_reader, backend_writer = await asyncio.wait_for(
                asyncio.open_connection(connect_host, target_port),
                timeout=5.0,
            )

            for frame in raw_frames:
                backend_writer.write(frame.raw_bytes())
            await backend_writer.drain()

            pipes = (
                asyncio.create_task(_pipe(client_reader, backend_writer)),
                asyncio.create_task(_pipe(backend_reader, client_writer)),
            )
            try:
                done, pending = await asyncio.wait(
                    pipes,
                    return_when=asyncio.FIRST_COMPLETED,
                )
                for task in pending:
                    task.cancel()
                await asyncio.gather(*pending, return_exceptions=True)
            finally:
                for task in pipes:
                    if not task.done():
                        task.cancel()
                await asyncio.gather(*pipes, return_exceptions=True)
        except Exception as exc:
            LOG.warning("mTLS session error from %s: %s", peer, exc)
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
                        self.db_upstream_host if self.db_client_ssl else None
                    ),
                ),
                timeout=5.0,
            )

            async def forward_ds_to_db() -> None:
                try:
                    while True:
                        frame = await read_giop_frame(ds_reader)
                        if frame is None:
                            break
                        exported = extract_db_export_device_route(frame)
                        if exported is not None:
                            obj_key, host, port, dev_name = exported
                            await self.route_table.upsert(
                                obj_key,
                                host,
                                port,
                                dev_name=dev_name,
                            )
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

            relay_pipes = (
                asyncio.create_task(forward_ds_to_db()),
                asyncio.create_task(_pipe(db_reader, ds_writer)),
            )
            try:
                done, pending = await asyncio.wait(
                    relay_pipes,
                    return_when=asyncio.FIRST_COMPLETED,
                )
                for task in pending:
                    task.cancel()
                await asyncio.gather(*pending, return_exceptions=True)
            finally:
                for task in relay_pipes:
                    if not task.done():
                        task.cancel()
                await asyncio.gather(*relay_pipes, return_exceptions=True)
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
            "Node server_agent listening: mTLS=%s:%d, db_relay=%s:%d -> %s:%d, routes=%s",
            self.listen_host,
            self.listen_port,
            self.db_listen_host,
            self.db_listen_port,
            self.db_upstream_host,
            self.db_upstream_port,
            self.route_table.json_path,
        )
        try:
            async with mtls_server, db_relay_server:
                await asyncio.gather(
                    mtls_server.serve_forever(),
                    db_relay_server.serve_forever(),
                )
        finally:
            mtls_server.close()
            db_relay_server.close()
            await asyncio.gather(
                mtls_server.wait_closed(),
                db_relay_server.wait_closed(),
                return_exceptions=True,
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
    ctx.load_cert_chain(certfile=certfile, keyfile=keyfile)
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Unified node mTLS gateway routing GIOP requests by object_key"
    )
    parser.add_argument("--listen-host", default="0.0.0.0")
    parser.add_argument("--listen-port", type=int, required=True)
    parser.add_argument("--db-listen-host", default="127.0.0.1")
    parser.add_argument("--db-listen-port", type=int, required=True)
    parser.add_argument("--db-upstream-host", default="127.0.0.1")
    parser.add_argument("--db-upstream-port", type=int, default=10001)
    parser.add_argument(
        "--routes-file",
        default="/var/lib/tango-ds-gateway/routes.json",
    )
    parser.add_argument("--local-bind-host", default="127.0.0.1")
    parser.add_argument("--cert")
    parser.add_argument("--key")
    parser.add_argument("--ca")
    parser.add_argument("--db-tls", action="store_true")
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
    db_client_ssl = (
        _build_client_ssl(args.cert, args.key, args.ca)
        if args.db_tls
        else None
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
        local_bind_host=args.local_bind_host,
    )
    asyncio.run(agent.serve())


if __name__ == "__main__":
    main()
