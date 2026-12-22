from dataclasses import dataclass, field
import struct
from typing import Any

from cdr_reader import CDRReader, GiopFrameParser, GiopHeaderInfo

REPLY_STATUS_NAMES = {
    0: "NO_EXCEPTION",
    1: "USER_EXCEPTION",
    2: "SYSTEM_EXCEPTION",
    3: "LOCATION_FORWARD",
    4: "LOCATION_FORWARD_PERM",
    5: "NEEDS_ADDRESSING_MODE",
}

LOCATE_STATUS_NAMES = {
    0: "UNKNOWN_OBJECT",
    1: "OBJECT_HERE",
    2: "OBJECT_FORWARD",
    3: "OBJECT_FORWARD_PERM",
    4: "LOC_SYSTEM_EXCEPTION",
    5: "LOC_NEEDS_ADDRESSING_MODE",
}


@dataclass
class ParsedTangoReply:
    # Результат синтаксического разбора GIOP-ответа (Reply / LocateReply) от Tango DataBaseds
    header: GiopHeaderInfo
    request_id: int
    reply_status: int
    reply_status_name: str
    value_type: str
    longs: list[int] = field(default_factory=list)
    strings: list[str] = field(default_factory=list)
    decoded_value: Any = None
    formatted_body: str = ""
    service_contexts: list[tuple[int, bytes]] = field(default_factory=list)
    raw_payload: bytes = b""

    def normalized_tuple(self) -> tuple[Any, Any]:
        # Каноническое представление ответа для сравнения DB1 и DB2 (с маскированием IOR)
        if self.header.msg_type == 4:
            return ("LocateReply", self.decoded_value)
        return (self.reply_status, self.decoded_value)

    def summary(self) -> str:
        return (
            f"GIOP {self.header.version_major}.{self.header.version_minor} "
            f"{self.header.msg_type_name} [id={self.request_id}] "
            f"status={self.reply_status_name}{self.formatted_body}"
        )


class TangoReplyAnalyzer:
    # Анализатор GIOP-ответов (DevVarStringArray, DevVarLongStringArray, DevString, исключения)
    def __init__(self, mask_ior_for_compare: bool = True, truncate_ior_in_logs: bool = True):
        self.mask_ior_for_compare = mask_ior_for_compare
        self.truncate_ior_in_logs = truncate_ior_in_logs

    @staticmethod
    def _align(offset: int, boundary: int) -> int:
        return (offset + boundary - 1) & ~(boundary - 1)

    @staticmethod
    def _read_cdr_string(buf: bytes, offset: int, endian: str) -> tuple[str, int]:
        offset = TangoReplyAnalyzer._align(offset, 4)
        if offset + 4 > len(buf):
            raise ValueError("Out of bounds reading string length")
        str_len = struct.unpack_from(f"{endian}I", buf, offset)[0]
        offset += 4
        if str_len == 0:
            return "", offset
        if offset + str_len > len(buf):
            raise ValueError("Out of bounds reading string bytes")
        raw = buf[offset : offset + str_len].rstrip(b"\x00")
        return raw.decode("utf-8", errors="replace"), offset + str_len

    def _mask_ior(self, val: str) -> str:
        if self.mask_ior_for_compare and val.startswith("IOR:"):
            return "<IOR_MASKED>"
        return val

    def _format_log_str(self, val: str) -> str:
        if self.truncate_ior_in_logs and val.startswith("IOR:") and len(val) > 24:
            return f"{val[:16]}...({len(val)}B)"
        return val

    def _parse_reply_body(self, body: bytes, offset: int, endian: str) -> tuple[str, list[int], list[str], Any, str]:
        try:
            offset = self._align(offset, 4)
            if offset + 4 > len(body):
                return "empty", [], [], None, ""

            tk_kind = struct.unpack_from(f"{endian}I", body, offset)[0]
            offset += 4

            # tk_null (0) / tk_void (1) -> пустой ответ (например, на DbPutDeviceProperty)
            if tk_kind in (0, 1):
                return "void", [], [], None, ""

            # tk_string (18) -> одиночная строка
            if tk_kind == 18:
                val, _ = self._read_cdr_string(body, offset, endian)
                masked = self._mask_ior(val)
                log_val = self._format_log_str(val)
                return "string", [], [val], masked, f' -> "{log_val}"'

            # tk_struct (15) / tk_sequence (19) / tk_alias (21) -> DevVarStringArray или DevVarLongStringArray
            if tk_kind in (15, 19, 21):
                offset = self._align(offset, 4)
                encap_len = struct.unpack_from(f"{endian}I", body, offset)[0]
                encap_bytes = b""
                if encap_len <= len(body) - offset:
                    encap_bytes = body[offset + 4 : offset + 4 + encap_len]
                    offset = self._align(offset + 4 + encap_len, 4)

                # DevVarLongStringArray (например, DbGetDeviceInfo)
                if b"LongStringArray" in encap_bytes and offset + 4 <= len(body):
                    l_count = struct.unpack_from(f"{endian}I", body, offset)[0]
                    offset += 4
                    longs = list(struct.unpack_from(f"{endian}{l_count}i", body, offset))
                    offset += l_count * 4

                    s_count = struct.unpack_from(f"{endian}I", body, offset)[0]
                    offset += 4
                    raw_strings: list[str] = []
                    masked_strings: list[str] = []
                    log_strings: list[str] = []

                    for i in range(s_count):
                        val, offset = self._read_cdr_string(body, offset, endian)
                        raw_strings.append(val)
                        masked_strings.append(self._mask_ior(val))
                        if i < 10:
                            log_strings.append(f'"{self._format_log_str(val)}"')

                    suffix = f", ... (+{s_count - 10})" if s_count > 10 else ""
                    fmt = f" -> longs={longs}, strings=[{', '.join(log_strings)}{suffix}]"
                    return "DevVarLongStringArray", longs, raw_strings, (longs, masked_strings), fmt

                # Обычный DevVarStringArray
                raw_items: list[str] = []
                masked_items: list[str] = []
                log_items: list[str] = []
                scan = offset
                while scan + 4 <= len(body):
                    slen = struct.unpack_from(f"{endian}I", body, scan)[0]
                    if 2 <= slen <= 512 and scan + 4 + slen <= len(body):
                        raw = body[scan + 4 : scan + 4 + slen]
                        if raw.endswith(b"\x00") and b"\x00" not in raw[:-1]:
                            raw_str = raw[:-1]
                            try:
                                text = raw_str.decode("utf-8")
                            except UnicodeDecodeError:
                                text = raw_str.decode("cp1251", errors="replace")

                            if text.isprintable():
                                raw_items.append(text)
                                masked_items.append(self._mask_ior(text))
                                if len(log_items) < 10:
                                    log_items.append(f'"{self._format_log_str(text)}"')
                                scan = self._align(scan + 4 + slen, 4)
                                continue
                    scan += 4

                if raw_items:
                    suffix = f", ... (+{len(raw_items) - 10})" if len(raw_items) > 10 else ""
                    fmt = f" -> [{', '.join(log_items)}{suffix}]"
                    return "DevVarStringArray", [], raw_items, masked_items, fmt

        except Exception:
            pass

        tail = body[offset:]
        return "raw", [], [], tail, ""

    def _decode_exception(self, reader: CDRReader, is_user_exc: bool) -> tuple[str, dict[str, Any], str]:
        try:
            repo_id = reader.read_string()
            if is_user_exc:
                errors = []
                if reader.remaining >= 4:
                    err_count = reader.read_ulong()
                    for _ in range(min(err_count, 16)):
                        reason = reader.read_string()
                        desc = reader.read_string()
                        origin = reader.read_string()
                        severity = reader.read_ulong()
                        errors.append({
                            "reason": reason,
                            "desc": desc,
                            "origin": origin,
                            "severity": severity,
                        })
                first_reason = errors[0]["reason"] if errors else repo_id
                return "UserException", {"repo_id": repo_id, "errors": errors}, f" ({first_reason})"
            else:
                minor_code = reader.read_ulong()
                completion_status = reader.read_ulong()
                return (
                    "SystemException",
                    {"repo_id": repo_id, "minor_code": minor_code, "completion_status": completion_status},
                    f" ({repo_id}, minor={minor_code})",
                )
        except Exception:
            raw = reader.data[reader.offset :]
            return "ExceptionRaw", {"raw_hex": raw.hex()}, ""

    def parse(self, giop_packet: bytes) -> ParsedTangoReply:
        hdr = GiopFrameParser.parse_header(giop_packet)
        endian = "<" if hdr.is_little_endian else ">"
        body = giop_packet[12:]

        if hdr.msg_type == 4:
            reader = CDRReader(giop_packet, hdr.is_little_endian, offset=12)
            req_id = reader.read_ulong()
            locate_status = reader.read_ulong() if reader.remaining >= 4 else -1
            status_name = LOCATE_STATUS_NAMES.get(locate_status, f"LOCATE_{locate_status}")
            return ParsedTangoReply(
                header=hdr,
                request_id=req_id,
                reply_status=locate_status,
                reply_status_name=status_name,
                value_type="LocateReply",
                decoded_value=locate_status,
                raw_payload=giop_packet[reader.offset :],
            )

        if hdr.msg_type != 1:
            raise ValueError(f"Expected GIOP Reply (1) or LocateReply (4), got {hdr.msg_type_name}")

        contexts: list[tuple[int, bytes]] = []
        if (hdr.version_major, hdr.version_minor) >= (1, 2):
            req_id, reply_status = struct.unpack_from(f"{endian}II", body, 0)
            offset = 8
            sc_count = struct.unpack_from(f"{endian}I", body, offset)[0]
            offset += 4
            for _ in range(sc_count):
                offset = self._align(offset, 4)
                ctx_id = struct.unpack_from(f"{endian}I", body, offset)[0]
                offset += 4
                sc_len = struct.unpack_from(f"{endian}I", body, offset)[0]
                contexts.append((ctx_id, body[offset + 4 : offset + 4 + sc_len]))
                offset = self._align(offset + 4 + sc_len, 4)

            rem = (offset + 12) % 8
            if rem != 0:
                offset += 8 - rem
        else:
            sc_count = struct.unpack_from(f"{endian}I", body, 0)[0]
            offset = 4
            for _ in range(sc_count):
                offset = self._align(offset, 4)
                ctx_id = struct.unpack_from(f"{endian}I", body, offset)[0]
                offset += 4
                sc_len = struct.unpack_from(f"{endian}I", body, offset)[0]
                contexts.append((ctx_id, body[offset + 4 : offset + 4 + sc_len]))
                offset = self._align(offset + 4 + sc_len, 4)

            offset = self._align(offset, 4)
            req_id, reply_status = struct.unpack_from(f"{endian}II", body, offset)
            offset += 8

        status_name = REPLY_STATUS_NAMES.get(reply_status, f"STATUS_{reply_status}")
        raw_payload = body[offset:]

        if reply_status == 0:
            val_type, longs, strings, decoded_val, fmt_body = self._parse_reply_body(body, offset, endian)
        elif reply_status in (1, 2):
            reader = CDRReader(body, hdr.is_little_endian, offset=offset)
            val_type, decoded_val, fmt_body = self._decode_exception(reader, is_user_exc=(reply_status == 1))
            longs, strings = [], []
        else:
            val_type, longs, strings, decoded_val, fmt_body = status_name, [], [], raw_payload, ""

        return ParsedTangoReply(
            header=hdr,
            request_id=req_id,
            reply_status=reply_status,
            reply_status_name=status_name,
            value_type=val_type,
            longs=longs,
            strings=strings,
            decoded_value=decoded_val,
            formatted_body=fmt_body,
            service_contexts=contexts,
            raw_payload=raw_payload,
        )

    def compare_packets(self, packet_db1: bytes, packet_db2: bytes) -> tuple[bool, ParsedTangoReply, ParsedTangoReply]:
        rep1 = self.parse(packet_db1)
        rep2 = self.parse(packet_db2)
        return (rep1.normalized_tuple() == rep2.normalized_tuple()), rep1, rep2
