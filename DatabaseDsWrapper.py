import argparse
import asyncio
import logging
import struct
from typing import Optional

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)

GIOP_MSG_TYPES = {
    0: "Request",
    1: "Reply  ",
    2: "CancelRequest",
    3: "LocateRequest",
    4: "LocateReply",
    5: "CloseConnection",
    6: "MessageError",
    7: "Fragment",
}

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


def align(offset: int, boundary: int) -> int:
    return (offset + boundary - 1) & ~(boundary - 1)


def read_cdr_string(buf: bytes, offset: int, endian: str) -> tuple[str, int]:
    offset = align(offset, 4)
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

def parse_reply_body(body: bytes, offset: int, endian: str) -> str:
    """Извлекает возвращаемые строки (DevVarStringArray / DevString) из тела GIOP Reply."""
    try:
        offset = align(offset, 4)
        if offset + 4 > len(body):
            return ""

        tk_kind = struct.unpack_from(f"{endian}I", body, offset)[0]
        offset += 4

        # tk_null (0) / tk_void (1) -> пустой ответ (например, на DbPutDeviceProperty)
        if tk_kind in (0, 1):
            return ""

        # tk_string (18) -> одиночная строка
        if tk_kind == 18:
            val, _ = read_cdr_string(body, offset, endian)
            return f' -> "{val}"'

        # tk_alias (21) / tk_sequence (19) -> DevVarStringArray
        # tk_alias (21) / tk_sequence (19) -> DevVarStringArray или DevVarLongStringArray
        if tk_kind in (15, 19, 21):
            offset = align(offset, 4)
            encap_len = struct.unpack_from(f"{endian}I", body, offset)[0]
            encap_bytes = b""
            if encap_len <= len(body) - offset:
                encap_bytes = body[offset + 4 : offset + 4 + encap_len]
                offset = align(offset + 4 + encap_len, 4)

            # Если ответ имеет тип DevVarLongStringArray (например, DbGetDeviceInfo)
            if b"LongStringArray" in encap_bytes and offset + 4 <= len(body):
                l_count = struct.unpack_from(f"{endian}I", body, offset)[0]
                offset += 4
                longs = list(struct.unpack_from(f"{endian}{l_count}i", body, offset))
                offset += l_count * 4
                
                s_count = struct.unpack_from(f"{endian}I", body, offset)[0]
                offset += 4
                strings = []
                for _ in range(min(s_count, 10)):
                    val, offset = read_cdr_string(body, offset, endian)
                    # Сокращаем длинный IOR в логах для читаемости
                    if val.startswith("IOR:") and len(val) > 24:
                        val = f"{val[:16]}...({len(val)}B)"
                    strings.append(f'"{val}"')
                suffix = f", ... (+{s_count - 10})" if s_count > 10 else ""
                return f" -> longs={longs}, strings=[{', '.join(strings)}{suffix}]"

            # Обычный DevVarStringArray
            items = []
            scan = offset
            while scan + 4 <= len(body) and len(items) < 10:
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
                            items.append(f'"{text}"')
                            scan = align(scan + 4 + slen, 4)
                            continue
                scan += 4

            if items:
                suffix = ", ..." if scan + 4 < len(body) else ""
                return f" -> [{', '.join(items)}{suffix}]"

    except Exception:
        pass
    return ""


def parse_command_inout(body: bytes, offset: int, endian: str) -> tuple[str, str]:
    try:
        # 1. Находим точное начало аргументов сразу после "command_inout..."
        op_idx = body.find(b"command_inout")
        if op_idx != -1:
            op_len = struct.unpack_from(f"{endian}I", body, op_idx - 4)[0]
            after_op = align(op_idx + op_len, 4)
            for delta in (4, 8):
                cand = after_op + delta
                if cand + 4 <= len(body):
                    clen = struct.unpack_from(f"{endian}I", body, cand)[0]
                    if 3 <= clen <= 64 and cand + 4 + clen <= len(body):
                        raw_cmd = body[cand + 4 : cand + 4 + clen]
                        if raw_cmd.startswith(b"Db") and raw_cmd.endswith(b"\x00"):
                            offset = cand
                            break

        offset = align(offset, 4)
        cmd_name, offset = read_cdr_string(body, offset, endian)
        if not cmd_name:
            return "RAW", ""

        tag = classify_db_command(cmd_name)

        offset = align(offset, 4)
        if offset + 4 > len(body):
            return tag, f"{cmd_name}()"

        tk_kind = struct.unpack_from(f"{endian}I", body, offset)[0]
        offset += 4

        # tk_null (0) / tk_void (1) -> команда без аргументов (например, DbInfo)
        if tk_kind in (0, 1):
            return tag, f"{cmd_name}()"

        # tk_string (18) -> одиночная строка
        if tk_kind == 18:
            val, _ = read_cdr_string(body, offset, endian)
            return tag, f'{cmd_name}("{val}")'

        # tk_alias (21) / tk_sequence (19) -> пропускаем TypeCode и читаем строки аргументов
        if tk_kind in (19, 21):
            offset = align(offset, 4)
            encap_len = struct.unpack_from(f"{endian}I", body, offset)[0]
            if encap_len <= len(body) - offset:
                offset = align(offset + 4 + encap_len, 4)

            # Извлекаем строковые аргументы из области Any (до ClntIdent в конце пакета)
            # Отсекаем хвост ClntIdent (если есть маркер java/cpp клиента)
            end_limit = len(body)
            for marker in (b"jive", b"cpp", b"python"):
                m_idx = body.find(marker, offset)
                if m_idx != -1:
                    end_limit = min(end_limit, m_idx - 12)

            items = []
            scan = offset
            while scan + 4 <= end_limit and len(items) < 10:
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
                            items.append(f'"{text}"')
                            scan = align(scan + 4 + slen, 4)
                            continue
                scan += 4

            if items:
                return tag, f"{cmd_name}([{', '.join(items)}])"
            return tag, f"{cmd_name}([])"

        return tag, f"{cmd_name}(tk={tk_kind})"
    except Exception as exc:
        return "ERR", f"parse_err: {exc}"


def extract_command_args(operation: str, body: bytes, offset: int, endian: str) -> str:
    try:
        # Выравнивание начала тела параметров относительно заголовка GIOP (12 байт)
        # if offset % 8 != 4:
            # offset += (4 - (offset % 8)) % 8

        if offset >= len(body):
            return ""

        # Перехват вызовов команд Tango Device (DataBaseds работает как Tango-устройство)
        if operation in ("command_inout", "command_inout_2", "command_inout_4"):
            parsed = parse_command_inout(body, offset, endian)
            if parsed:
                return parsed

        if operation in SINGLE_STRING_CMDS:
            val, _ = read_cdr_string(body, offset, endian)
            return f'"{val}"'

        if operation in STRING_ARRAY_CMDS:
            offset = align(offset, 4)
            count = struct.unpack_from(f"{endian}I", body, offset)[0]
            offset += 4
            if count > 1000:
                return f"[{count} items]"
            items = []
            for _ in range(min(count, 5)):
                val, offset = read_cdr_string(body, offset, endian)
                items.append(f'"{val}"')
            suffix = f", ... (+{count - 5})" if count > 5 else ""
            return f"[{', '.join(items)}{suffix}]"

        if offset + 8 <= len(body):
            possible_len = struct.unpack_from(f"{endian}I", body, offset)[0]
            if 2 <= possible_len <= 128 and offset + 4 + possible_len <= len(body):
                raw = body[offset + 4 : offset + 4 + possible_len]
                if raw.endswith(b"\x00") and all(32 <= b < 127 for b in raw[:-1]):
                    return f'"{raw[:-1].decode("ascii")}"'

    except Exception:
        pass
    return ""


import time

# В parse_giop_packet меняем возвращаемое значение на tuple[Optional[str], dict]:
def parse_giop_packet(packet: bytes) -> tuple[Optional[str], dict]:
    if len(packet) < 12 or packet[:4] != b"GIOP":
        return None, {}

    major, minor, flags, msg_type = packet[4], packet[5], packet[6], packet[7]
    endian = "<" if (flags & 0x01) else ">"
    msg_name = GIOP_MSG_TYPES.get(msg_type, f"Unknown({msg_type})")
    body = packet[12:]

    # --- ЗАПРОСЫ (Request) ---
    if msg_type == 0 and len(body) >= 12:
        try:
            if (major, minor) >= (1, 2):
                req_id = struct.unpack_from(f"{endian}I", body, 0)[0]
                resp_flags = body[4]  # В GIOP 1.2: bit 0 (0x01) == response_expected
                expect_reply = bool(resp_flags & 0x01)

                offset = 8
                disp = struct.unpack_from(f"{endian}H", body, offset)[0]
                offset += 2

                if disp == 0:
                    offset = align(offset, 4)
                    key_len = struct.unpack_from(f"{endian}I", body, offset)[0]
                    offset = align(offset + 4 + key_len, 4)
                elif disp == 1:
                    offset = align(offset + 4, 4)
                    prof_len = struct.unpack_from(f"{endian}I", body, offset)[0]
                    offset = align(offset + 4 + prof_len, 4)
                elif disp == 2:
                    offset = align(offset + 4, 4)
                    type_id_len = struct.unpack_from(f"{endian}I", body, offset)[0]
                    offset = align(offset + 4 + type_id_len, 4)
                    prof_count = struct.unpack_from(f"{endian}I", body, offset)[0]
                    offset += 4
                    for _ in range(prof_count):
                        offset = align(offset + 4, 4)
                        p_len = struct.unpack_from(f"{endian}I", body, offset)[0]
                        offset = align(offset + 4 + p_len, 4)

                operation, offset = read_cdr_string(body, offset, endian)

                offset = align(offset, 4)
                sc_count = struct.unpack_from(f"{endian}I", body, offset)[0]
                offset += 4
                for _ in range(sc_count):
                    offset = align(offset, 4) + 4
                    sc_len = struct.unpack_from(f"{endian}I", body, offset)[0]
                    offset = align(offset + 4 + sc_len, 4)

                rem = (offset + 12) % 8
                if rem != 0:
                    offset += 8 - rem

                tag, args_str = extract_command_args(operation, body, offset, endian)
                tag_prefix = f"[{tag}] " if tag else ""
                desc = f"{tag_prefix}{operation}({args_str})"
                log_line = f"GIOP {major}.{minor} {msg_name} [id={req_id}] -> {desc}"
                return log_line, {"type": "req", "id": req_id, "expect_reply": expect_reply, "desc": desc}

            else:
                # GIOP 1.0 / 1.1 RequestHeader
                sc_count = struct.unpack_from(f"{endian}I", body, 0)[0]
                offset = 4
                for _ in range(sc_count):
                    offset = align(offset + 4, 4)
                    sc_len = struct.unpack_from(f"{endian}I", body, offset)[0]
                    offset = align(offset + 4 + sc_len, 4)

                offset = align(offset, 4)
                req_id = struct.unpack_from(f"{endian}I", body, offset)[0]
                expect_reply = bool(body[offset + 4])  # В GIOP 1.0/1.1: boolean сразу после req_id
                offset += 8

                key_len = struct.unpack_from(f"{endian}I", body, offset)[0]
                offset = align(offset + 4 + key_len, 4)

                operation, offset = read_cdr_string(body, offset, endian)

                offset = align(offset, 4)
                prin_len = struct.unpack_from(f"{endian}I", body, offset)[0]
                offset = align(offset + 4 + prin_len, 4)

                tag, args_str = extract_command_args(operation, body, offset, endian)
                tag_prefix = f"[{tag}] " if tag else ""
                desc = f"{tag_prefix}{operation}({args_str})"
                log_line = f"GIOP {major}.{minor} {msg_name} [id={req_id}] -> {desc}"
                return log_line, {"type": "req", "id": req_id, "expect_reply": expect_reply, "desc": desc}

        except (struct.error, ValueError):
            pass

    # --- ОТВЕТЫ (Reply) ---
    elif msg_type == 1 and len(body) >= 8:
        status_map = {
            0: "NO_EXCEPTION",
            1: "USER_EXCEPTION",
            2: "SYSTEM_EXCEPTION",
            3: "LOCATION_FORWARD",
            4: "LOCATION_FORWARD_PERM",
            5: "NEEDS_ADDRESSING_MODE",
        }
        try:
            if (major, minor) >= (1, 2):
                req_id, reply_status = struct.unpack_from(f"{endian}II", body, 0)
                offset = 8
                # Пропускаем service_context в GIOP 1.2 ReplyHeader
                sc_count = struct.unpack_from(f"{endian}I", body, offset)[0]
                offset += 4
                for _ in range(sc_count):
                    offset = align(offset, 4) + 4
                    sc_len = struct.unpack_from(f"{endian}I", body, offset)[0]
                    offset = align(offset + 4 + sc_len, 4)
                # Выравнивание тела ответа по 8 байт от начала GIOP-пакета
                rem = (offset + 12) % 8
                if rem != 0:
                    offset += 8 - rem
            else:
                # В GIOP 1.0/1.1 ReplyHeader начинается с service_context
                sc_count = struct.unpack_from(f"{endian}I", body, 0)[0]
                offset = 4
                for _ in range(sc_count):
                    offset = align(offset + 4, 4)
                    sc_len = struct.unpack_from(f"{endian}I", body, offset)[0]
                    offset = align(offset + 4 + sc_len, 4)
                offset = align(offset, 4)
                req_id, reply_status = struct.unpack_from(f"{endian}II", body, offset)
                offset += 8

            st_str = status_map.get(reply_status, str(reply_status))
            ret_str = parse_reply_body(body, offset, endian) if reply_status == 0 else ""
            log_line = f"GIOP {major}.{minor} {msg_name} [id={req_id}] status={st_str}{ret_str}"
            return log_line, {"type": "rep", "id": req_id}
        except struct.error:
            pass

    # --- ОТМЕНА ЗАПРОСА (CancelRequest, msg_type == 2) ---
    elif msg_type == 2 and len(body) >= 4:
        req_id = struct.unpack_from(f"{endian}I", body, 0)[0]
        return f"GIOP {major}.{minor} {msg_name} [id={req_id}]", {"type": "cancel", "id": req_id}

    return f"GIOP {major}.{minor} {msg_name} (size={len(packet)}B)", {}


MAX_GIOP_BUFFER_SIZE = 10 * 1024 * 1024  # Лимит 10 МБ на буфер инспекции

async def watchdog_unanswered(
    pending_requests: dict[int, dict],
    peer_str: str,
    timeout_sec: float = 3.0,
):
    """Периодически проверяет запросы, на которые долго нет ответа."""
    try:
        while True:
            await asyncio.sleep(1.0)
            now = time.monotonic()
            for req_id, info in list(pending_requests.items()):
                elapsed = now - info["ts"]
                if elapsed >= timeout_sec and not info["warned"]:
                    info["warned"] = True
                    logging.warning(
                        f"[{peer_str}] НЕТ ОТВЕТА уже {elapsed:.1f}с на запрос [id={req_id}]: {info['desc']}"
                    )
    except asyncio.CancelledError:
        pass


async def pipe(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    direction: str,
    peer_str: str,
    pending_requests: dict[int, dict],
    inspect: bool = True,
):
    giop_buffer = bytearray()

    try:
        while chunk := await reader.read(65536):
            writer.write(chunk)
            await writer.drain()

            if inspect:
                giop_buffer.extend(chunk)
                if len(giop_buffer) > MAX_GIOP_BUFFER_SIZE:
                    logging.warning(f"[{peer_str}] {direction} | GIOP buffer overflow (>10MB), сброс")
                    giop_buffer.clear()
                    continue

                while len(giop_buffer) >= 12:
                    if giop_buffer[:4] != b"GIOP":
                        idx = giop_buffer.find(b"GIOP")
                        skipped = bytes(giop_buffer[:idx]) if idx != -1 else bytes(giop_buffer)
                        logging.warning(
                            f"[{peer_str}] {direction} | Не-GIOP данные ({len(skipped)}B): {skipped[:64]!r}"
                        )
                        if idx == -1:
                            giop_buffer.clear()
                            break
                        del giop_buffer[:idx]
                        if len(giop_buffer) < 12:
                            break

                    endian = "<" if (giop_buffer[6] & 0x01) else ">"
                    msg_size = struct.unpack_from(f"{endian}I", giop_buffer, 8)[0]
                    total_len = 12 + msg_size

                    if total_len > MAX_GIOP_BUFFER_SIZE:
                        logging.warning(f"[{peer_str}] {direction} | Слишком большой пакет GIOP ({total_len}B), пропуск")
                        del giop_buffer[:4]
                        continue

                    if len(giop_buffer) < total_len:
                        break

                    packet = bytes(giop_buffer[:total_len])
                    del giop_buffer[:total_len]

                    info_str, meta = parse_giop_packet(packet)
                    if info_str:
                        req_id = meta.get("id")
                        m_type = meta.get("type")

                        if m_type == "req" and meta.get("expect_reply"):
                            pending_requests[req_id] = {
                                "ts": time.monotonic(),
                                "desc": meta["desc"],
                                "warned": False,
                            }
                            logging.info(f"[{peer_str}] {direction} | {info_str}")

                        elif m_type == "rep":
                            req_info = pending_requests.pop(req_id, None)
                            if req_info:
                                rtt_ms = (time.monotonic() - req_info["ts"]) * 1000
                                logging.info(f"[{peer_str}] {direction} | {info_str} ({rtt_ms:.1f} ms)")
                            else:
                                logging.warning(f"[{peer_str}] {direction} | {info_str} (ответ на неизвестный/уже закрытый id)")

                        elif m_type == "cancel":
                            pending_requests.pop(req_id, None)
                            logging.info(f"[{peer_str}] {direction} | {info_str}")

                        else:
                            logging.info(f"[{peer_str}] {direction} | {info_str}")

    except (ConnectionResetError, BrokenPipeError, asyncio.CancelledError):
        pass


async def handle_client(
    client_reader: asyncio.StreamReader,
    client_writer: asyncio.StreamWriter,
    target_host: str,
    target_port: int,
    inspect: bool,
):
    peer_info = client_writer.get_extra_info("peername")
    peer_str = f"{peer_info[0]}:{peer_info[1]}" if peer_info else "unknown"
    logging.info(f"Подключение: {peer_str}")

    try:
        target_reader, target_writer = await asyncio.wait_for(
            asyncio.open_connection(target_host, target_port),
            timeout=5.0,
        )
    except Exception as e:
        logging.error(f"Databaseds недоступен ({target_host}:{target_port}): {e}")
        await close_writer(client_writer)
        return

    pending_requests: dict[int, dict] = {}

    task1 = asyncio.create_task(
        pipe(client_reader, target_writer, "C -> DB", peer_str, pending_requests, inspect)
    )
    task2 = asyncio.create_task(
        pipe(target_reader, client_writer, "DB -> C", peer_str, pending_requests, inspect)
    )
    wd_task = asyncio.create_task(
        watchdog_unanswered(pending_requests, peer_str, timeout_sec=3.0)
    )

    done, pending = await asyncio.wait(
        [task1, task2], return_when=asyncio.FIRST_COMPLETED
    )
    wd_task.cancel()
    for task in pending:
        task.cancel()
    await asyncio.gather(*pending, wd_task, return_exceptions=True)

    # Проверяем, остались ли запросы, которые так и не получили ответ к моменту разрыва
    if pending_requests:
        now = time.monotonic()
        for req_id, info in pending_requests.items():
            elapsed = now - info["ts"]
            logging.error(
                f"[{peer_str}] ПОТЕРЯН ОТВЕТ при закрытии соединения! "
                f"[id={req_id}] ждал {elapsed:.2f}с: {info['desc']}"
            )

    await asyncio.gather(
        close_writer(client_writer),
        close_writer(target_writer),
    )
    logging.info(f"Отключение: {peer_str}")


async def close_writer(writer: asyncio.StreamWriter):
    if not writer.is_closing():
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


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

def classify_db_command(cmd_name: str) -> str:
    if cmd_name.startswith(WRITE_CMD_PREFIXES):
        return "WRITE"
    if cmd_name.startswith(READ_CMD_PREFIXES):
        return "READ"
    return "OTHER"


async def main(
    listen_ip: str,
    listen_port: int,
    target_host: str,
    target_port: int,
    inspect: bool,
):
    server = await asyncio.start_server(
        lambda r, w: handle_client(r, w, target_host, target_port, inspect),
        listen_ip,
        listen_port,
    )
    logging.info(
        f"Прокси слушает {listen_ip}:{listen_port} -> {target_host}:{target_port} "
        f"(GIOP-инспекция: {'ВКЛ' if inspect else 'ВЫКЛ'})"
    )
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="TCP-прокси для Tango Databaseds с GIOP/CDR-инспекцией"
    )
    parser.add_argument("--ip", default="0.0.0.0", help="IP для прослушивания")
    parser.add_argument("--port", default=10001, type=int, help="Порт для прослушивания")
    # parser.add_argument("--port", type=int, required=True, help="Порт для прослушивания")
    parser.add_argument("--target-ip", default="127.0.0.1", help="IP сервера Databaseds")
    parser.add_argument("--target-port", type=int, default=10000, help="Порт сервера Databaseds")
    parser.add_argument("--no-inspect", action="store_true", help="Отключить логирование GIOP-пакетов")

    args = parser.parse_args()

    try:
        asyncio.run(
            main(args.ip, args.port, args.target_ip, args.target_port, not args.no_inspect)
        )
    except KeyboardInterrupt:
        logging.info("Остановка прокси.")
