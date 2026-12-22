from dataclasses import dataclass, field
import struct
from typing import Any

from cdr_reader import CDRReader, GiopFrameParser, GiopHeaderInfo

SINGLE_STRING_CMDS = {
    "DbImportDevice",
    "DbUnExportDevice",
    "DbDeleteDevice",
    "DbGetDeviceInfo",
    "DbGetDeviceDomain",
    "DbGetDeviceFamily",
    "DbGetDeviceMember",
    "DbGetDeviceExported",
    "DbGetDeviceList",
    "DbGetDeviceWideList",
    "DbGetServerInfo",
    "DbUnExportServer",
    "DbDeleteServer",
    "DbGetServerNameList",
    "DbGetInstanceNameList",
    "DbGetHostServerList",
    "DbGetHostList",
    "DbGetClassList",
    "DbGetClassPropertyList",
    "DbGetDevicePropertyList",
    "DbGetDeviceAttributeList",
    "DbInfo",
    "DbGetDataForServerCache",
}

STRING_ARRAY_CMDS = {
    "DbAddDevice",
    "DbAddServer",
    "DbExportDevice",
    "DbGetDeviceProperty",
    "DbPutDeviceProperty",
    "DbDeleteDeviceProperty",
    "DbGetDeviceAttributeProperty",
    "DbGetDeviceAttributeProperty2",
    "DbPutDeviceAttributeProperty",
    "DbPutDeviceAttributeProperty2",
    "DbDeleteDeviceAttributeProperty",
    "DbGetClassProperty",
    "DbPutClassProperty",
    "DbDeleteClassProperty",
    "DbGetClassAttributeProperty",
    "DbGetClassAttributeProperty2",
    "DbPutClassAttributeProperty",
    "DbPutClassAttributeProperty2",
    "DbGetProperty",
    "DbPutProperty",
    "DbDeleteProperty",
    "DbMySqlSelect",
}

WRITE_CMD_PREFIXES = (
    "DbPut",
    "DbAdd",
    "DbDelete",
    "DbExport",
    "DbUnExport",
    "DbImport",
    "DbRename",
    "DbSet",
    "DbRegister",
    "DbUnregister",
)

READ_CMD_PREFIXES = (
    "DbGet",
    "DbInfo",
    "DbMySqlSelect",
)


@dataclass
class ParsedTangoRequest:
    # Результат синтаксического разбора GIOP-запроса (Request / LocateRequest / CancelRequest)
    header: GiopHeaderInfo
    request_id: int
    operation: str
    db_command: str | None
    command_tag: str
    response_expected: bool
    object_key: str
    object_key_raw: bytes
    arguments: list[Any] = field(default_factory=list)
    args_formatted: str = ""
    service_contexts: list[tuple[int, bytes]] = field(default_factory=list)
    parse_warning: str | None = None

    def summary(self) -> str:
        tag_prefix = f"[{self.command_tag}] " if self.command_tag else ""
        if self.db_command:
            desc = f"{tag_prefix}{self.operation}({self.args_formatted})"
        else:
            desc = f"{tag_prefix}{self.operation}({self.args_formatted})"
        return (
            f"GIOP {self.header.version_major}.{self.header.version_minor} "
            f"{self.header.msg_type_name} [id={self.request_id}] -> {desc}"
        )


class TangoRequestAnalyzer:
    # Анализатор входящих GIOP-запросов к Tango DataBaseds (включая разбор command_inout / Any)
    @staticmethod
    def classify_db_command(cmd_name: str) -> str:
        if cmd_name.startswith(WRITE_CMD_PREFIXES):
            return "WRITE"
        if cmd_name.startswith(READ_CMD_PREFIXES):
            return "READ"
        return "OTHER"

    @staticmethod
    def _align(offset: int, boundary: int) -> int:
        return (offset + boundary - 1) & ~(boundary - 1)

    @staticmethod
    def _read_cdr_string(buf: bytes, offset: int, endian: str) -> tuple[str, int]:
        offset = TangoRequestAnalyzer._align(offset, 4)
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

    @staticmethod
    def _decode_object_key(raw_key: bytes) -> str:
        printable = "".join(chr(b) if 32 <= b < 127 else "." for b in raw_key)
        cleaned = printable.strip(".")
        return cleaned if cleaned else raw_key.hex()

    def _parse_command_inout(self, body: bytes, offset: int, endian: str) -> tuple[str, str | None, list[Any], str]:
        # Разбор вызова command_inout / command_inout_2 / command_inout_4 с извлечением Db*-команды и аргументов Any
        try:
            op_idx = body.find(b"command_inout")
            if op_idx != -1:
                op_len = struct.unpack_from(f"{endian}I", body, op_idx - 4)[0]
                after_op = self._align(op_idx + op_len, 4)
                for delta in (4, 8):
                    cand = after_op + delta
                    if cand + 4 <= len(body):
                        clen = struct.unpack_from(f"{endian}I", body, cand)[0]
                        if 3 <= clen <= 64 and cand + 4 + clen <= len(body):
                            raw_cmd = body[cand + 4 : cand + 4 + clen]
                            if raw_cmd.startswith(b"Db") and raw_cmd.endswith(b"\x00"):
                                offset = cand
                                break

            offset = self._align(offset, 4)
            cmd_name, offset = self._read_cdr_string(body, offset, endian)
            if not cmd_name:
                return "RAW", None, [], ""

            tag = self.classify_db_command(cmd_name)

            offset = self._align(offset, 4)
            if offset + 4 > len(body):
                return tag, cmd_name, [], f"{cmd_name}()"

            tk_kind = struct.unpack_from(f"{endian}I", body, offset)[0]
            offset += 4

            # tk_null (0) / tk_void (1) -> команда без аргументов (например, DbInfo)
            if tk_kind in (0, 1):
                return tag, cmd_name, [], f"{cmd_name}()"

            # tk_string (18) -> одиночная строка
            if tk_kind == 18:
                val, _ = self._read_cdr_string(body, offset, endian)
                return tag, cmd_name, [val], f'{cmd_name}("{val}")'

            # tk_alias (21) / tk_sequence (19) -> пропускаем TypeCode и читаем строки аргументов до ClntIdent
            if tk_kind in (19, 21):
                offset = self._align(offset, 4)
                encap_len = struct.unpack_from(f"{endian}I", body, offset)[0]
                if encap_len <= len(body) - offset:
                    offset = self._align(offset + 4 + encap_len, 4)

                end_limit = len(body)
                for marker in (b"jive", b"cpp", b"python"):
                    m_idx = body.find(marker, offset)
                    if m_idx != -1:
                        end_limit = min(end_limit, m_idx - 12)

                raw_items: list[str] = []
                formatted_items: list[str] = []
                scan = offset
                while scan + 4 <= end_limit and len(raw_items) < 50:
                    slen = struct.unpack_from(f"{endian}I", body, scan)[0]
                    if 2 <= slen <= 512 and scan + 4 + slen <= end_limit:
                        raw = body[scan + 4 : scan + 4 + slen]
                        if raw.endswith(b"\x00") and b"\x00" not in raw[:-1]:
                            raw_str = raw[:-1]
                            try:
                                text = raw_str.decode("utf-8")
                            except UnicodeDecodeError:
                                text = raw_str.decode("cp1251", errors="replace")

                            if text.isprintable():
                                raw_items.append(text)
                                if len(formatted_items) < 10:
                                    formatted_items.append(f'"{text}"')
                                scan = self._align(scan + 4 + slen, 4)
                                continue
                    scan += 4

                if raw_items:
                    suffix = f", ... (+{len(raw_items) - 10})" if len(raw_items) > 10 else ""
                    return tag, cmd_name, raw_items, f"{cmd_name}([{', '.join(formatted_items)}{suffix}])"
                return tag, cmd_name, [], f"{cmd_name}([])"

            return tag, cmd_name, [], f"{cmd_name}(tk={tk_kind})"
        except Exception as exc:
            return "ERR", None, [], f"parse_err: {exc}"

    def _extract_command_args(self, operation: str, body: bytes, offset: int, endian: str) -> tuple[str, str | None, list[Any], str]:
        try:
            if offset >= len(body):
                return self.classify_db_command(operation), None, [], ""

            if operation in ("command_inout", "command_inout_2", "command_inout_4"):
                return self._parse_command_inout(body, offset, endian)

            tag = self.classify_db_command(operation)

            if operation in SINGLE_STRING_CMDS:
                val, _ = self._read_cdr_string(body, offset, endian)
                return tag, operation, [val], f'"{val}"'

            if operation in STRING_ARRAY_CMDS:
                offset = self._align(offset, 4)
                count = struct.unpack_from(f"{endian}I", body, offset)[0]
                offset += 4
                if count > 1000:
                    return tag, operation, [], f"[{count} items]"
                raw_items = []
                formatted_items = []
                for i in range(count):
                    val, offset = self._read_cdr_string(body, offset, endian)
                    raw_items.append(val)
                    if i < 5:
                        formatted_items.append(f'"{val}"')
                suffix = f", ... (+{count - 5})" if count > 5 else ""
                return tag, operation, raw_items, f"[{', '.join(formatted_items)}{suffix}]"

            if offset + 8 <= len(body):
                possible_len = struct.unpack_from(f"{endian}I", body, offset)[0]
                if 2 <= possible_len <= 128 and offset + 4 + possible_len <= len(body):
                    raw = body[offset + 4 : offset + 4 + possible_len]
                    if raw.endswith(b"\x00") and all(32 <= b < 127 for b in raw[:-1]):
                        val = raw[:-1].decode("ascii")
                        return tag, None, [val], f'"{val}"'

        except Exception:
            pass
        return "", None, [], ""

    def parse(self, giop_packet: bytes) -> ParsedTangoRequest:
        hdr = GiopFrameParser.parse_header(giop_packet)
        endian = "<" if hdr.is_little_endian else ">"
        body = giop_packet[12:]

        if hdr.msg_type == 2 and len(body) >= 4:
            req_id = struct.unpack_from(f"{endian}I", body, 0)[0]
            return ParsedTangoRequest(
                header=hdr,
                request_id=req_id,
                operation="CancelRequest",
                db_command=None,
                command_tag="CANCEL",
                response_expected=False,
                object_key="",
                object_key_raw=b"",
            )

        if hdr.msg_type == 3:
            reader = CDRReader(giop_packet, hdr.is_little_endian, offset=12)
            req_id = reader.read_ulong()
            if hdr.version_minor >= 2:
                addr_disp = reader.read_ushort()
                raw_key = reader.read_octet_seq() if addr_disp == 0 else giop_packet[reader.offset :]
            else:
                raw_key = reader.read_octet_seq()
            return ParsedTangoRequest(
                header=hdr,
                request_id=req_id,
                operation="LocateRequest",
                db_command=None,
                command_tag="LOCATE",
                response_expected=True,
                object_key=self._decode_object_key(raw_key),
                object_key_raw=raw_key,
            )

        if hdr.msg_type != 0:
            raise ValueError(f"Expected Request/LocateRequest/CancelRequest, got {hdr.msg_type_name}")

        if (hdr.version_major, hdr.version_minor) >= (1, 2):
            req_id = struct.unpack_from(f"{endian}I", body, 0)[0]
            resp_flags = body[4]
            expect_reply = bool(resp_flags & 0x01)

            offset = 8
            disp = struct.unpack_from(f"{endian}H", body, offset)[0]
            offset += 2
            raw_key = b""

            if disp == 0:
                offset = self._align(offset, 4)
                key_len = struct.unpack_from(f"{endian}I", body, offset)[0]
                raw_key = body[offset + 4 : offset + 4 + key_len]
                offset = self._align(offset + 4 + key_len, 4)
            elif disp == 1:
                offset = self._align(offset + 4, 4)
                prof_len = struct.unpack_from(f"{endian}I", body, offset)[0]
                raw_key = body[offset + 4 : offset + 4 + prof_len]
                offset = self._align(offset + 4 + prof_len, 4)
            elif disp == 2:
                offset = self._align(offset + 4, 4)
                type_id_len = struct.unpack_from(f"{endian}I", body, offset)[0]
                offset = self._align(offset + 4 + type_id_len, 4)
                prof_count = struct.unpack_from(f"{endian}I", body, offset)[0]
                offset += 4
                for _ in range(prof_count):
                    offset = self._align(offset + 4, 4)
                    p_len = struct.unpack_from(f"{endian}I", body, offset)[0]
                    offset = self._align(offset + 4 + p_len, 4)

            operation, offset = self._read_cdr_string(body, offset, endian)

            offset = self._align(offset, 4)
            sc_count = struct.unpack_from(f"{endian}I", body, offset)[0]
            offset += 4
            contexts: list[tuple[int, bytes]] = []
            for _ in range(sc_count):
                offset = self._align(offset, 4)
                ctx_id = struct.unpack_from(f"{endian}I", body, offset)[0]
                offset += 4
                sc_len = struct.unpack_from(f"{endian}I", body, offset)[0]
                ctx_data = body[offset + 4 : offset + 4 + sc_len]
                contexts.append((ctx_id, ctx_data))
                offset = self._align(offset + 4 + sc_len, 4)

            rem = (offset + 12) % 8
            if rem != 0:
                offset += 8 - rem

            tag, db_cmd, args, args_str = self._extract_command_args(operation, body, offset, endian)
            return ParsedTangoRequest(
                header=hdr,
                request_id=req_id,
                operation=operation,
                db_command=db_cmd,
                command_tag=tag,
                response_expected=expect_reply,
                object_key=self._decode_object_key(raw_key),
                object_key_raw=raw_key,
                arguments=args,
                args_formatted=args_str,
                service_contexts=contexts,
            )
        else:
            sc_count = struct.unpack_from(f"{endian}I", body, 0)[0]
            offset = 4
            contexts = []
            for _ in range(sc_count):
                offset = self._align(offset, 4)
                ctx_id = struct.unpack_from(f"{endian}I", body, offset)[0]
                offset += 4
                sc_len = struct.unpack_from(f"{endian}I", body, offset)[0]
                ctx_data = body[offset + 4 : offset + 4 + sc_len]
                contexts.append((ctx_id, ctx_data))
                offset = self._align(offset + 4 + sc_len, 4)

            offset = self._align(offset, 4)
            req_id = struct.unpack_from(f"{endian}I", body, offset)[0]
            expect_reply = bool(body[offset + 4])
            offset += 8

            key_len = struct.unpack_from(f"{endian}I", body, offset)[0]
            raw_key = body[offset + 4 : offset + 4 + key_len]
            offset = self._align(offset + 4 + key_len, 4)

            operation, offset = self._read_cdr_string(body, offset, endian)

            offset = self._align(offset, 4)
            prin_len = struct.unpack_from(f"{endian}I", body, offset)[0]
            offset = self._align(offset + 4 + prin_len, 4)

            tag, db_cmd, args, args_str = self._extract_command_args(operation, body, offset, endian)
            return ParsedTangoRequest(
                header=hdr,
                request_id=req_id,
                operation=operation,
                db_command=db_cmd,
                command_tag=tag,
                response_expected=expect_reply,
                object_key=self._decode_object_key(raw_key),
                object_key_raw=raw_key,
                arguments=args,
                args_formatted=args_str,
                service_contexts=contexts,
            )
