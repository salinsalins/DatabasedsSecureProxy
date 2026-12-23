import argparse
import asyncio
import logging
import os
import ssl
import sys
from typing import FrozenSet

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cdr_parser import read_giop_message
from ior_gateway.giop_ior_rewriter import rewrite_giop_ior_strings
from security import extract_peer_cn

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("TangoServerAgent")


def build_gateway_server_ssl_context(
    ca_file: str, cert_file: str, key_file: str
) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=cert_file, keyfile=key_file)
    ctx.load_verify_locations(cafile=ca_file)
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def build_gateway_client_ssl_context(
    ca_file: str, cert_file: str, key_file: str
) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_verify_locations(cafile=ca_file)
    ctx.load_cert_chain(certfile=cert_file, keyfile=key_file)
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = True
    return ctx


async def pipe_raw(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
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


class ServerAgent:
    def __init__(
        self,
        gateway_bind: str,
        gateway_port: int,
        public_host: str,
        ds_local_port: int,
        db_listen_port: int,
        proxy_host: str,
        proxy_port: int,
        proxy_tls_hostname: str,
        server_ssl_ctx: ssl.SSLContext,
        client_ssl_ctx: ssl.SSLContext,
        allowed_cns: FrozenSet[str],
    ):
        self.gateway_bind = gateway_bind
        self.gateway_port = gateway_port
        self.public_host = public_host
        self.ds_local_port = ds_local_port
        self.db_listen_port = db_listen_port
        self.proxy_host = proxy_host
        self.proxy_port = proxy_port
        self.proxy_tls_hostname = proxy_tls_hostname
        self.server_ssl_ctx = server_ssl_ctx
        self.client_ssl_ctx = client_ssl_ctx
        self.allowed_cns = allowed_cns

    def _rewrite_export_endpoint(self, _host: str, _port: int) -> tuple[str, int]:
        return (self.public_host, self.gateway_port)

    async def handle_incoming_mtls_client(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        ssl_obj = client_writer.get_extra_info("ssl_object")
        client_cn = extract_peer_cn(ssl_obj.getpeercert()) if ssl_obj else None
        if not client_cn or client_cn not in self.allowed_cns:
            logger.warning(f"Rejected mTLS client CN='{client_cn}' on DS gateway")
            client_writer.close()
            return

        try:
            ds_reader, ds_writer = await asyncio.open_connection(
                "localhost", self.ds_local_port
            )
        except Exception as e:
            logger.error(f"Local DS connect failed on port {self.ds_local_port}: {e}")
            client_writer.close()
            return

        t1 = asyncio.create_task(pipe_raw(client_reader, ds_writer))
        t2 = asyncio.create_task(pipe_raw(ds_reader, client_writer))
        await asyncio.gather(t1, t2, return_exceptions=True)

    async def handle_local_ds_db_registration(
        self,
        ds_reader: asyncio.StreamReader,
        ds_writer: asyncio.StreamWriter,
    ) -> None:
        try:
            proxy_reader, proxy_writer = await asyncio.open_connection(
                self.proxy_host,
                self.proxy_port,
                ssl=self.client_ssl_ctx,
                server_hostname=self.proxy_tls_hostname,
            )
        except Exception as e:
            logger.error(
                f"Proxy mTLS connect failed ({self.proxy_host} port {self.proxy_port}): {e}"
            )
            ds_writer.close()
            return

        async def ds_to_proxy() -> None:
            try:
                while True:
                    packet = await read_giop_message(ds_reader)
                    if len(packet) >= 8 and packet[7] == 0:
                        packet, count = rewrite_giop_ior_strings(
                            packet, self._rewrite_export_endpoint
                        )
                        if count:
                            logger.info(
                                f"Rewrote {count} exported IOR(s) -> "
                                f"{self.public_host} port {self.gateway_port}"
                            )
                    proxy_writer.write(packet)
                    await proxy_writer.drain()
            except (asyncio.IncompleteReadError, ConnectionResetError, BrokenPipeError):
                pass
            finally:
                if not proxy_writer.is_closing():
                    proxy_writer.close()

        t_up = asyncio.create_task(ds_to_proxy())
        t_down = asyncio.create_task(pipe_raw(proxy_reader, ds_writer))
        await asyncio.gather(t_up, t_down, return_exceptions=True)

    async def run(self) -> None:
        gateway_srv = await asyncio.start_server(
            self.handle_incoming_mtls_client,
            self.gateway_bind,
            self.gateway_port,
            ssl=self.server_ssl_ctx,
            reuse_address=True,
        )
        db_relay_srv = await asyncio.start_server(
            self.handle_local_ds_db_registration,
            "localhost",
            self.db_listen_port,
            reuse_address=True,
        )
        logger.info(
            f"DS mTLS gateway on {self.gateway_bind} port {self.gateway_port} "
            f"(public {self.public_host}) -> localhost port {self.ds_local_port}; "
            f"DB relay on localhost port {self.db_listen_port}"
        )
        async with gateway_srv, db_relay_srv:
            await asyncio.gather(
                gateway_srv.serve_forever(),
                db_relay_srv.serve_forever(),
            )


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Tango Device Server mTLS gateway + export IOR rewriter"
    )
    parser.add_argument("--gateway-bind", default=os.getenv("DS_GATEWAY_BIND", "0.0.0.0"))
    parser.add_argument(
        "--gateway-port", type=int, default=int(os.getenv("DS_GATEWAY_PORT", "12000"))
    )
    parser.add_argument("--public-host", default=os.getenv("DS_PUBLIC_HOST", "localhost"))
    parser.add_argument(
        "--ds-local-port", type=int, default=int(os.getenv("DS_LOCAL_PORT", "45678"))
    )
    parser.add_argument(
        "--db-listen-port", type=int, default=int(os.getenv("DS_DB_PORT", "11003"))
    )
    parser.add_argument("--proxy-host", default=os.getenv("PROXY_HOST", "localhost"))
    parser.add_argument(
        "--proxy-port", type=int, default=int(os.getenv("PROXY_PORT", "10001"))
    )
    parser.add_argument(
        "--proxy-tls-hostname", default=os.getenv("PROXY_TLS_HOSTNAME", "tango-secure-proxy")
    )
    parser.add_argument("--ca", default=os.getenv("TANGO_TLS_CA_FILE", "certs/ca/ca.crt"))
    parser.add_argument(
        "--server-cert", default=os.getenv("TANGO_TLS_CERT_FILE", "certs/server/proxy.crt")
    )
    parser.add_argument(
        "--server-key", default=os.getenv("TANGO_TLS_KEY_FILE", "certs/server/proxy.key")
    )
    parser.add_argument(
        "--client-cert", default=os.getenv("TANGO_DS_CERT", "certs/clients/tango-admin.crt")
    )
    parser.add_argument(
        "--client-key", default=os.getenv("TANGO_DS_KEY", "certs/clients/tango-admin.key")
    )
    args = parser.parse_args()

    allowed = frozenset(
        cn.strip()
        for cn in os.getenv("TANGO_DS_ALLOWED_CNS", "jive-readonly,tango-admin").split(",")
        if cn.strip()
    )
    agent = ServerAgent(
        gateway_bind=args.gateway_bind,
        gateway_port=args.gateway_port,
        public_host=args.public_host,
        ds_local_port=args.ds_local_port,
        db_listen_port=args.db_listen_port,
        proxy_host=args.proxy_host,
        proxy_port=args.proxy_port,
        proxy_tls_hostname=args.proxy_tls_hostname,
        server_ssl_ctx=build_gateway_server_ssl_context(
            args.ca, args.server_cert, args.server_key
        ),
        client_ssl_ctx=build_gateway_client_ssl_context(
            args.ca, args.client_cert, args.client_key
        ),
        allowed_cns=allowed,
    )
    asyncio.run(agent.run())


if __name__ == "__main__":
    main()
