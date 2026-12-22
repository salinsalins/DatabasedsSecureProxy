from dataclasses import dataclass
import struct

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


@dataclass
class GiopHeaderInfo:
    # Разобранный 12-байтовый заголовок GIOP-пакета
    version_major: int
    version_minor: int
    flags: int
    is_little_endian: bool
    is_fragment: bool
    msg_type: int
    msg_type_name: str
    body_len: int


class CDRReader:
    # Читатель примитивных и составных типов CORBA CDR с учётом выравнивания и порядка байт
    def __init__(self, data: bytes, is_little_endian: bool, offset: int = 0):
        self.data = data
        self.offset = offset
        self.endian = "<" if is_little_endian else ">"

    @property
    def remaining(self) -> int:
        return max(0, len(self.data) - self.offset)

    def align(self, boundary: int):
        rem = self.offset % boundary
        if rem != 0:
            self.offset += boundary - rem

    def read_octet(self) -> int:
        if self.offset + 1 > len(self.data):
            raise ValueError(f"CDR buffer underflow at offset {self.offset} (len={len(self.data)})")
        val = self.data[self.offset]
        self.offset += 1
        return val

    def read_boolean(self) -> bool:
        return bool(self.read_octet())

    def read_short(self) -> int:
        self.align(2)
        if self.offset + 2 > len(self.data):
            raise ValueError(f"CDR buffer underflow at offset {self.offset} (len={len(self.data)})")
        val = struct.unpack_from(f"{self.endian}h", self.data, self.offset)[0]
        self.offset += 2
        return val

    def read_ushort(self) -> int:
        self.align(2)
        if self.offset + 2 > len(self.data):
            raise ValueError(f"CDR buffer underflow at offset {self.offset} (len={len(self.data)})")
        val = struct.unpack_from(f"{self.endian}H", self.data, self.offset)[0]
        self.offset += 2
        return val

    def read_long(self) -> int:
        self.align(4)
        if self.offset + 4 > len(self.data):
            raise ValueError(f"CDR buffer underflow at offset {self.offset} (len={len(self.data)})")
        val = struct.unpack_from(f"{self.endian}i", self.data, self.offset)[0]
        self.offset += 4
        return val

    def read_ulong(self) -> int:
        self.align(4)
        if self.offset + 4 > len(self.data):
            raise ValueError(f"CDR buffer underflow at offset {self.offset} (len={len(self.data)})")
        val = struct.unpack_from(f"{self.endian}I", self.data, self.offset)[0]
        self.offset += 4
        return val

    def read_double(self) -> float:
        self.align(8)
        if self.offset + 8 > len(self.data):
            raise ValueError(f"CDR buffer underflow at offset {self.offset} (len={len(self.data)})")
        val = struct.unpack_from(f"{self.endian}d", self.data, self.offset)[0]
        self.offset += 8
        return val

    def read_octet_seq(self) -> bytes:
        length = self.read_ulong()
        if self.offset + length > len(self.data):
            raise ValueError(f"CDR octet seq underflow at offset {self.offset} (need {length}, len={len(self.data)})")
        raw = self.data[self.offset : self.offset + length]
        self.offset += length
        return raw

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

    def skip_service_contexts(self) -> list[tuple[int, bytes]]:
        ctx_count = self.read_ulong()
        contexts: list[tuple[int, bytes]] = []
        for _ in range(ctx_count):
            ctx_id = self.read_ulong()
            ctx_data = self.read_octet_seq()
            contexts.append((ctx_id, ctx_data))
        return contexts


class GiopFrameParser:
    # Общий парсер заголовков и служебных полей GIOP 1.0 / 1.1 / 1.2
    @staticmethod
    def parse_header(giop_packet: bytes) -> GiopHeaderInfo:
        if len(giop_packet) < 12:
            raise ValueError(f"GIOP packet too short for header: len={len(giop_packet)}")
        if giop_packet[:4] != b"GIOP":
            raise ValueError(f"Invalid GIOP magic: {giop_packet[:4]!r}")

        version_major = giop_packet[4]
        version_minor = giop_packet[5]
        flags = giop_packet[6]
        is_le = bool(flags & 0x01)
        is_fragment = bool(flags & 0x02)
        msg_type = giop_packet[7]
        endian = "<" if is_le else ">"
        body_len = struct.unpack_from(f"{endian}I", giop_packet, 8)[0]

        return GiopHeaderInfo(
            version_major=version_major,
            version_minor=version_minor,
            flags=flags,
            is_little_endian=is_le,
            is_fragment=is_fragment,
            msg_type=msg_type,
            msg_type_name=GIOP_MSG_TYPES.get(msg_type, f"Unknown({msg_type})"),
            body_len=body_len,
        )

    @staticmethod
    def extract_request_id(giop_packet: bytes) -> int:
        hdr = GiopFrameParser.parse_header(giop_packet)
        reader = CDRReader(giop_packet, hdr.is_little_endian, offset=12)

        if hdr.msg_type in (2, 3, 4) or hdr.version_minor >= 2:
            return reader.read_ulong()

        reader.skip_service_contexts()
        return reader.read_ulong()
