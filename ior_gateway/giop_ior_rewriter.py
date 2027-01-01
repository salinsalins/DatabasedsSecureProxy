import re
import struct
from typing import Callable

from ior_gateway.ior_codec import parse_ior_endpoints, rewrite_ior_endpoint

IOR_BYTES_RE = re.compile(rb"IOR:[0-9a-fA-F]{16,}\x00")


def rewrite_giop_ior_strings(
    packet: bytes,
    resolver: Callable[[str, int], tuple[str, int]],
) -> tuple[bytes, int]:
    if len(packet) < 12 or packet[:4] != b"GIOP":
        return packet, 0

    is_le = bool(packet[6] & 0x01)
    endian = "<" if is_le else ">"
    body_start = 12
    body = packet[body_start:]

    out = bytearray()
    cursor = 0
    replaced = 0

    for match in IOR_BYTES_RE.finditer(body):
        raw_start = match.start()
        raw_end = match.end()
        if raw_start < 4 or raw_start < cursor:
            continue

        cdr_len = struct.unpack_from(f"{endian}I", body, raw_start - 4)[0]
        if cdr_len != (raw_end - raw_start):
            continue

        ior_text = body[raw_start : raw_end - 1].decode("ascii")
        try:
            endpoints = parse_ior_endpoints(ior_text)
        except Exception:
            continue
        if not endpoints:
            continue

        new_host, new_port = resolver(endpoints[0].host, endpoints[0].port)
        if (new_host, new_port) == (endpoints[0].host, endpoints[0].port):
            continue

        new_ior_text, rewritten_endpoints = rewrite_ior_endpoint(
            ior_text,
            resolver=resolver,
        )
        if new_ior_text == ior_text:
            continue
        if not rewritten_endpoints:
            continue
        new_raw = new_ior_text.encode("ascii") + b"\x00"

        old_pad = (4 - (raw_end % 4)) % 4
        out.extend(body[cursor : raw_start - 4])
        out.extend(struct.pack(f"{endian}I", len(new_raw)))
        out.extend(new_raw)

        new_pad = (4 - (len(out) % 4)) % 4
        if new_pad:
            out.extend(b"\x00" * new_pad)

        cursor = raw_end + old_pad
        replaced += 1

    if replaced == 0:
        return packet, 0

    out.extend(body[cursor:])
    header = bytearray(packet[:body_start])
    struct.pack_into(f"{endian}I", header, 8, len(out))
    return bytes(header) + bytes(out), replaced
