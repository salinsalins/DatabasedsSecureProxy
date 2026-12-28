import os
import ssl
from typing import FrozenSet, Mapping, Optional

TLS_CA_FILE = os.getenv("TANGO_TLS_CA_FILE", "certs/ca/ca.crt")
TLS_CERT_FILE = os.getenv("TANGO_TLS_CERT_FILE", "certs/server/proxy.crt")
TLS_KEY_FILE = os.getenv("TANGO_TLS_KEY_FILE", "certs/server/proxy.key")

ADMIN_CNS: FrozenSet[str] = frozenset(
    cn.strip()
    for cn in os.getenv("TANGO_ADMIN_CNS", "tango-admin").split(",")
    if cn.strip()
)

READONLY_CNS: FrozenSet[str] = frozenset(
    cn.strip()
    for cn in os.getenv("TANGO_READONLY_CNS", "jive-readonly").split(",")
    if cn.strip()
)


def build_server_ssl_context(
    ca_file: str = TLS_CA_FILE,
    cert_file: str = TLS_CERT_FILE,
    key_file: str = TLS_KEY_FILE,
) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=cert_file, keyfile=key_file)
    ctx.load_verify_locations(cafile=ca_file)
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def extract_peer_cn(peercert: Optional[Mapping]) -> Optional[str]:
    if not peercert:
        return None
    for rdn in peercert.get("subject", ()):
        for key, value in rdn:
            if key == "commonName":
                return str(value)
    return None


def is_command_allowed(
    client_cn: Optional[str],
    command_name: Optional[str],
    readonly_commands: FrozenSet[str],
) -> bool:
    if not client_cn:
        return False
    if client_cn in ADMIN_CNS:
        return True
    if client_cn == "ds-registrar" or (client_cn and client_cn.startswith("ds-registrar-")):
        extra = {
            "DbExportDevice",
            "DbUnExportDevice",
            "DbUnExportServer",
            "DbExportEvent",
            "DbUnExportEvent",
            "DbPutClassProperty",
            "DbDeleteAllDeviceAttributeProperty",
            "DbPutDeviceAttributeProperty2",
            "DbDeleteDeviceAttributeProperty",
            "DbDeleteDeviceProperty",
            "DbGetHostServersInfo",
            "DbGetServerList",
            "DbGetHostList",
            "read_attributes_5",
        }
        return bool(command_name and (command_name in readonly_commands or command_name in extra))
    if client_cn in READONLY_CNS:
        return bool(command_name and command_name in readonly_commands)
    return False
