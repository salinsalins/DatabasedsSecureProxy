#!/usr/bin/env python3
import argparse
import json
import os
import shutil
import socket
import struct
import sys
import time


def parse_giop_header(data: bytes) -> tuple[int, int, str, int, int]:
    if len(data) < 12 or data[:4] != b"GIOP":
        raise ValueError("Invalid GIOP header")
    major, minor = data[4], data[5]
    flags = data[6]
    msg_type = data[7]
    endian = "<" if (flags & 0x01) else ">"
    (msg_size,) = struct.unpack_from(endian + "I", data, 8)
    return major, minor, endian, msg_type, msg_size


def align4(offset: int) -> int:
    rem = offset % 4
    return offset if rem == 0 else offset + (4 - rem)


def giop10_body_header_offset(packet: bytes, endian: str) -> int:
    # В GIOP 1.0/1.1 после 12-байтного заголовка идёт sequence<ServiceContext>,
    # где первое uint32 — число элементов, а не длина в байтах.
    pos = 12
    (sc_count,) = struct.unpack_from(endian + "I", packet, pos)
    pos += 4
    for _ in range(sc_count):
        pos = align4(pos)
        _, data_len = struct.unpack_from(endian + "II", packet, pos)
        pos += 8 + data_len
    return align4(pos)


def patch_giop_request_id(packet: bytes, new_req_id: int) -> bytes:
    major, minor, endian, msg_type, _ = parse_giop_header(packet)
    if msg_type != 0:
        raise ValueError(f"Expected GIOP Request (type=0), got {msg_type}")

    buf = bytearray(packet)
    offset = 12 if (major, minor) >= (1, 2) else giop10_body_header_offset(buf, endian)
    if offset + 4 > len(buf):
        raise ValueError("Packet too short for request_id")
    struct.pack_into(endian + "I", buf, offset, new_req_id)
    return bytes(buf)


def recv_exact(sock: socket.socket, n: int) -> bytes:
    chunks = []
    remaining = n
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            raise ConnectionError("Unexpected EOF while reading GIOP reply")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def recv_giop_message(sock: socket.socket) -> tuple[int, int, str, int, bytes]:
    header = recv_exact(sock, 12)
    major, minor, endian, msg_type, msg_size = parse_giop_header(header)
    if msg_size > 16 * 1024 * 1024:
        raise ValueError(f"GIOP frame too large: {msg_size}")
    body = recv_exact(sock, msg_size)
    return major, minor, endian, msg_type, header + body


def parse_reply_status(reply_packet: bytes) -> tuple[int, int]:
    major, minor, endian, msg_type, _ = parse_giop_header(reply_packet)
    if msg_type != 1:
        raise ValueError(f"Expected GIOP Reply (type=1), got {msg_type}")

    offset = 12 if (major, minor) >= (1, 2) else giop10_body_header_offset(reply_packet, endian)
    req_id, reply_status = struct.unpack_from(endian + "II", reply_packet, offset)
    return req_id, reply_status


def is_unknown_entry(cmd_label: str) -> bool:
    return cmd_label.startswith(("unknown_", "parse_skip"))


def main():
    parser = argparse.ArgumentParser(
        description="Replay missed GIOP requests from SyncJournal jsonl file to target DataBaseds."
    )
    parser.add_argument("journal", help="Path to db1_pending_sync.jsonl or db2_pending_sync.jsonl")
    parser.add_argument("--host", default="localhost", help="Target DataBaseds host")
    parser.add_argument("--port", type=int, required=True, help="Target DataBaseds port (e.g. 10002)")
    parser.add_argument("--timeout", type=float, default=5.0, help="Socket timeout in seconds")
    parser.add_argument(
        "--include-unknown",
        action="store_true",
        help="Also send unknown_*/parse_skip entries (by default they are skipped unless confirmed)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Inspect entries and rewrite request_id without opening a network connection",
    )
    parser.add_argument(
        "--archive-on-success",
        action="store_true",
        help="Move processed journal to <journal>.done.<timestamp> when all sent requests return NO_EXCEPTION",
    )
    args = parser.parse_args()

    if not os.path.exists(args.journal):
        print(f"Journal file not found: {args.journal}", file=sys.stderr)
        sys.exit(1)

    with open(args.journal, "r", encoding="utf-8") as f:
        raw_lines = [line.strip() for line in f if line.strip()]

    if not raw_lines:
        print("Journal is empty.")
        return

    entries = [json.loads(line) for line in raw_lines]
    print(f"Loaded {len(entries)} entries from {args.journal}")

    sock = None
    if not args.dry_run:
        sock = socket.create_connection((args.host, args.port), timeout=args.timeout)
        sock.settimeout(args.timeout)

    sent = 0
    skipped = 0
    failed = 0
    req_id = 1

    try:
        for idx, entry in enumerate(entries, start=1):
            cmd_label = entry.get("cmd", "")
            if is_unknown_entry(cmd_label) and not args.include_unknown:
                skipped += 1
                print(f"[{idx}/{len(entries)}] SKIP (unrecognized, use --include-unknown): {cmd_label}")
                continue

            packet = bytes.fromhex(entry["packet_hex"])
            patched = patch_giop_request_id(packet, req_id)
            req_id += 1

            if args.dry_run:
                sent += 1
                print(f"[{idx}/{len(entries)}] DRY-RUN ok: {cmd_label} ({len(patched)} bytes)")
                continue

            sock.sendall(patched)
            while True:
                _, _, _, msg_type, reply = recv_giop_message(sock)
                if msg_type in (5, 6):
                    label = "CloseConnection" if msg_type == 5 else "MessageError"
                    print(f"[{idx}/{len(entries)}] WARN: received GIOP {label} (type={msg_type}), reconnecting")
                    sock.close()
                    sock = socket.create_connection((args.host, args.port), timeout=args.timeout)
                    sock.settimeout(args.timeout)
                    failed += 1
                    break
                if msg_type == 1:
                    _, reply_status = parse_reply_status(reply)
                    if reply_status == 0:
                        sent += 1
                        print(f"[{idx}/{len(entries)}] OK (NO_EXCEPTION): {cmd_label}")
                    else:
                        failed += 1
                        print(f"[{idx}/{len(entries)}] REPLY status={reply_status}: {cmd_label}")
                    break
                print(f"[{idx}/{len(entries)}] INFO: ignoring GIOP msg_type={msg_type}")
    finally:
        if sock is not None:
            sock.close()

    print(f"Done: sent={sent}, skipped={skipped}, failed={failed}")

    if args.archive_on_success and not args.dry_run and failed == 0 and skipped == 0:
        stamp = time.strftime("%Y%m%d_%H%M%S", time.localtime())
        dst = f"{args.journal}.done.{stamp}"
        shutil.move(args.journal, dst)
        print(f"Archived journal to {dst}")


if __name__ == "__main__":
    main()
