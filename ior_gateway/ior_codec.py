import struct
from dataclasses import dataclass
from typing import Callable

TAG_INTERNET_IOP = 0


def _align(offset: int, alignment: int) -> int:
    rem = offset % alignment
    return offset if rem == 0 else offset + (alignment - rem)


def _pad(buf: bytearray, alignment: int) -> None:
    rem = len(buf) % alignment
    if rem:
        buf.extend(b"\x00" * (alignment - rem))


def _read_ulong(data: bytes, offset: int, endian: str) -> tuple[int, int]:
    offset = _align(offset, 4)
    val = struct.unpack_from(f"{endian}I", data, offset)[0]
    return val, offset + 4


def _read_string(data: bytes, offset: int, endian: str) -> tuple[str, int]:
    length, offset = _read_ulong(data, offset, endian)
    if length == 0:
        return "", offset
    raw = data[offset : offset + length - 1]
    return raw.decode("latin1"), offset + length


def _read_octets(data: bytes, offset: int, endian: str) -> tuple[bytes, int]:
    length, offset = _read_ulong(data, offset, endian)
    return data[offset : offset + length], offset + length


def _write_ulong(buf: bytearray, val: int, endian: str) -> None:
    _pad(buf, 4)
    buf.extend(struct.pack(f"{endian}I", val))


def _write_string(buf: bytearray, text: str, endian: str) -> None:
    raw = text.encode("latin1") + b"\x00"
    _write_ulong(buf, len(raw), endian)
    buf.extend(raw)


def _write_octets(buf: bytearray, payload: bytes, endian: str) -> None:
    _write_ulong(buf, len(payload), endian)
    buf.extend(payload)


@dataclass(frozen=True)
class IiopEndpoint:
    host: str
    port: int
    major: int
    minor: int


def _rewrite_iiop_profile(
    profile_bytes: bytes,
    new_host: str | None = None,
    new_port: int | None = None,
) -> tuple[bytes, IiopEndpoint]:
    is_le = bool(profile_bytes[0] & 0x01)
    endian = "<" if is_le else ">"
    major = profile_bytes[1]
    minor = profile_bytes[2]
    offset = 3

    host, offset = _read_string(profile_bytes, offset, endian)
    offset = _align(offset, 2)
    port = struct.unpack_from(f"{endian}H", profile_bytes, offset)[0]
    offset += 2

    object_key, offset = _read_octets(profile_bytes, offset, endian)
    tail = profile_bytes[offset:]

    endpoint = IiopEndpoint(host=host, port=port, major=major, minor=minor)
    if new_host is None and new_port is None:
        return profile_bytes, endpoint

    out = bytearray((profile_bytes[0], major, minor))
    _write_string(out, host if new_host is None else new_host, endian)
    _pad(out, 2)
    target_port = port if new_port is None else new_port
    out.extend(struct.pack(f"{endian}H", target_port))
    _write_octets(out, object_key, endian)

    # Выравниваем хвост (tagged components в IIOP 1.1+) по 4 байтам относительно начала профиля
    if tail:
        tail_aligned_start = _align(offset, 4)
        _pad(out, 4)
        out.extend(profile_bytes[tail_aligned_start:])

    return bytes(out), endpoint


def parse_ior_endpoints(ior_str: str) -> list[IiopEndpoint]:
    if not ior_str.startswith("IOR:"):
        raise ValueError("String does not start with 'IOR:'")
    raw = bytes.fromhex(ior_str[4:])
    is_le = bool(raw[0] & 0x01)
    endian = "<" if is_le else ">"
    offset = 1

    _, offset = _read_string(raw, offset, endian)
    profile_count, offset = _read_ulong(raw, offset, endian)
    endpoints: list[IiopEndpoint] = []

    for _ in range(profile_count):
        tag, offset = _read_ulong(raw, offset, endian)
        profile_data, offset = _read_octets(raw, offset, endian)
        if tag == TAG_INTERNET_IOP:
            _, ep = _rewrite_iiop_profile(profile_data)
            endpoints.append(ep)

    return endpoints


def rewrite_ior_endpoint(
    ior_str: str,
    new_host: str | None = None,
    new_port: int | None = None,
    resolver: Callable[[str, int], tuple[str, int]] | None = None,
) -> tuple[str, list[IiopEndpoint]]:
    if not ior_str.startswith("IOR:"):
        raise ValueError("String does not start with 'IOR:'")
    raw = bytes.fromhex(ior_str[4:])
    is_le = bool(raw[0] & 0x01)
    endian = "<" if is_le else ">"
    offset = 1

    type_id, offset = _read_string(raw, offset, endian)
    profile_count, offset = _read_ulong(raw, offset, endian)

    out = bytearray((raw[0],))
    _write_string(out, type_id, endian)
    _write_ulong(out, profile_count, endian)

    original_endpoints: list[IiopEndpoint] = []
    for _ in range(profile_count):
        tag, offset = _read_ulong(raw, offset, endian)
        profile_data, offset = _read_octets(raw, offset, endian)
        if tag == TAG_INTERNET_IOP:
            _original_profile, ep = _rewrite_iiop_profile(profile_data)
            if resolver is not None:
                resolved_host, resolved_port = resolver(ep.host, ep.port)
            else:
                resolved_host = ep.host if new_host is None else new_host
                resolved_port = ep.port if new_port is None else new_port

            new_profile, ep = _rewrite_iiop_profile(
                profile_data,
                new_host=resolved_host,
                new_port=resolved_port,
            )
            original_endpoints.append(ep)
            _write_ulong(out, tag, endian)
            _write_octets(out, new_profile, endian)
        else:
            _write_ulong(out, tag, endian)
            _write_octets(out, profile_data, endian)

    return "IOR:" + out.hex(), original_endpoints
