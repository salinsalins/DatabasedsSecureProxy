import asyncio
import struct


class CDRReader:
    # Читает примитивы и последовательности из GIOP CDR-потока с учетом выравнивания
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


def extract_tango_request_command(giop_packet: bytes) -> tuple[str, str | None]:
    # Извлекает (corba_operation, tango_db_command) из GIOP Request (msg_type == 0)
    if len(giop_packet) < 16 or giop_packet[7] != 0:
        return ("non_request", None)

    is_le = bool(giop_packet[6] & 0x01)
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
        _resp_expected = reader.read_ulong()
        obj_key_len = reader.read_ulong()
        reader.offset += obj_key_len
        op_name = reader.read_string()
        cred_len = reader.read_ulong()
        reader.offset += cred_len
    else:
        _req_id = reader.read_ulong()
        reader.offset += 1  # response_flags
        reader.offset += 3  # reserved
        target_disc = struct.unpack_from(f"{reader.endian}h", giop_packet, reader.offset)[0]
        reader.offset += 2
        if target_disc == 0:
            key_len = reader.read_ulong()
            reader.offset += key_len
        elif target_disc == 1:
            _tag = reader.read_ulong()
            prof_len = reader.read_ulong()
            reader.offset += prof_len
        elif target_disc == 2:
            _idx = reader.read_ulong()
            _ior_type = reader.read_string()
            prof_count = reader.read_ulong()
            for _ in range(prof_count):
                _tag = reader.read_ulong()
                prof_len = reader.read_ulong()
                reader.offset += prof_len
        op_name = reader.read_string()
        ctx_count = reader.read_ulong()
        for _ in range(ctx_count):
            _ctx_id = reader.read_ulong()
            data_len = reader.read_ulong()
            reader.offset += data_len
        if reader.offset < len(giop_packet):
            reader.align(8)

    if op_name.startswith("command_inout") and reader.offset + 4 <= len(giop_packet):
        tango_cmd = reader.read_string()
        return (op_name, tango_cmd)

    return (op_name, None)


def extract_clean_tango_reply(giop_packet: bytes):
    # Декодирует полезную нагрузку GIOP Reply/LocateReply и маскирует IOR-ссылки для сверки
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
        raise ValueError(f"Invalid GIOP header: {header[:4]!r}")

    flags = header[6]
    endian_fmt = "<I" if (flags & 0x01) else ">I"
    body_len = struct.unpack(endian_fmt, header[8:12])[0]
    if body_len > max_frame_size:
        raise ValueError(f"GIOP frame too large: {body_len}")
    body = await reader.readexactly(body_len)
    return header + body


async def read_giop_reply_chain(
    reader: asyncio.StreamReader,
    max_assembled_size: int = 16 * 1024 * 1024,
) -> bytes:
    """Read one Reply chain and return a single unfragmented GIOP Reply frame."""
    first = await read_giop_message(reader, max_frame_size=max_assembled_size)
    if len(first) < 12 or first[7] != 1:
        return first

    more = bool(first[6] & 0x02)
    if not more:
        return first

    major = first[4]
    minor = first[5]
    flags = first[6]
    little_endian = bool(flags & 0x01)
    endian = "<" if little_endian else ">"
    combined = bytearray(first[12:])

    reply_request_id: bytes | None = None
    if major == 1 and minor == 2:
        if len(combined) < 4:
            raise ValueError("Short GIOP 1.2 Reply header")
        reply_request_id = bytes(combined[:4])

    if len(combined) > max_assembled_size:
        raise ValueError("GIOP Reply too large")

    while more:
        fragment = await read_giop_message(reader, max_frame_size=max_assembled_size)
        if len(fragment) < 12:
            raise ValueError("Truncated GIOP Fragment")
        if fragment[7] != 7:
            raise ValueError(f"Expected GIOP Fragment (7), got {fragment[7]}")
        if fragment[4:6] != bytes((major, minor)):
            raise ValueError("GIOP Fragment version differs from Reply")
        if bool(fragment[6] & 0x01) != little_endian:
            raise ValueError("GIOP Fragment byte order differs from Reply")

        fragment_body = fragment[12:]
        if major == 1 and minor == 2:
            if len(fragment_body) < 4:
                raise ValueError("Short GIOP 1.2 Fragment header")
            if reply_request_id is not None and fragment_body[:4] != reply_request_id:
                raise ValueError("GIOP Fragment request ID differs from Reply")
            fragment_body = fragment_body[4:]

        if len(combined) + len(fragment_body) > max_assembled_size:
            raise ValueError("GIOP Reply too large")
        combined.extend(fragment_body)
        more = bool(fragment[6] & 0x02)

    assembled = bytearray(first[:12])
    assembled[6] &= ~0x02
    struct.pack_into(f"{endian}I", assembled, 8, len(combined))
    assembled.extend(combined)
    return bytes(assembled)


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
