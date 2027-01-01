import argparse
import asyncio
import logging
import os
import socket
import ssl
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cdr_parser import read_giop_message, read_giop_reply_chain
from ior_gateway.giop_ior_rewriter import rewrite_giop_ior_strings
from ior_gateway.ior_codec import parse_ior_endpoints

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("TangoClientAgent")

def build_client_ssl_context(ca_file: str, cert_file: str, key_file: str) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_verify_locations(cafile=ca_file)
    ctx.load_cert_chain(certfile=cert_file, keyfile=key_file)
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = True
    return ctx

def _create_bound_local_socket() -> tuple[socket.socket, int]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("localhost", 0))
    sock.listen(128)
    sock.setblocking(False)
    return sock, sock.getsockname()[1]

async def close_writer(writer: asyncio.StreamWriter | None) -> None:
    if writer is None or writer.is_closing():
        return
    writer.close()
    try:
        await writer.wait_closed()
    except (ConnectionResetError, BrokenPipeError, asyncio.CancelledError):
        pass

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
        await close_writer(writer)

class DynamicTunnelPool:
    def __init__(self, ssl_ctx: ssl.SSLContext):
        self.ssl_ctx = ssl_ctx
        self.endpoints_to_local: dict[tuple[str, int], int] = {}
        self.servers: list[asyncio.AbstractServer] = []
        self._connections: set[tuple[asyncio.StreamWriter, asyncio.StreamWriter]] = set()
        self._lock = asyncio.Lock()

    async def ensure_endpoint(self, remote_host: str, remote_port: int) -> tuple[str, int]:
        if not remote_host or not (1 <= remote_port <= 65535):
            raise ValueError(f"Invalid tunnel endpoint: {remote_host}:{remote_port}")

        key = (remote_host, remote_port)
        async with self._lock:
            local_port = self.endpoints_to_local.get(key)
            if local_port is not None:
                return ("localhost", local_port)

            sock, local_port = _create_bound_local_socket()
            server = await asyncio.start_server(
                lambda r, w: self._handle_ds_client(r, w, remote_host, remote_port),
                sock=sock,
            )
            self.servers.append(server)
            self.endpoints_to_local[key] = local_port
            logger.info(
                f"mTLS tunnel active on localhost port {local_port} -> {remote_host} port {remote_port}"
            )
            return ("localhost", local_port)

    async def prepare_packet_endpoints(self, packet: bytes) -> None:
        import re

        for match in re.finditer(rb"IOR:[0-9a-fA-F]{16,}\x00", packet):
            ior_text = match.group(0)[:-1].decode("ascii", errors="ignore")
            try:
                endpoints = parse_ior_endpoints(ior_text)
            except Exception:
                continue
            for ep in endpoints:
                await self.ensure_endpoint(ep.host, ep.port)

    def resolve_endpoint(self, remote_host: str, remote_port: int) -> tuple[str, int]:
        local_port = self.endpoints_to_local.get((remote_host, remote_port))
        if local_port is None:
            return (remote_host, remote_port)
        return ("localhost", local_port)

    async def _handle_ds_client(
        self,
        local_reader: asyncio.StreamReader,
        local_writer: asyncio.StreamWriter,
        remote_host: str,
        remote_port: int,
    ) -> None:
        try:
            remote_reader, remote_writer = await asyncio.open_connection(
                remote_host,
                remote_port,
                ssl=self.ssl_ctx,
                server_hostname=remote_host,
            )
        except Exception as e:
            logger.error(f"DS mTLS connect failed ({remote_host} port {remote_port}): {e}")
            await close_writer(local_writer)
            return

        connection = (local_writer, remote_writer)
        self._connections.add(connection)
        t1 = asyncio.create_task(pipe_raw(local_reader, remote_writer))
        t2 = asyncio.create_task(pipe_raw(remote_reader, local_writer))
        try:
            done, pending = await asyncio.wait(
                (t1, t2),
                return_when=asyncio.FIRST_COMPLETED,
            )
            for task in pending:
                task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
        finally:
            self._connections.discard(connection)
            await close_writer(local_writer)
            await close_writer(remote_writer)

    async def close_all(self) -> None:
        for server in self.servers:
            server.close()
        await asyncio.gather(
            *(server.wait_closed() for server in self.servers),
            return_exceptions=True,
        )

        connections = list(self._connections)
        for local_writer, remote_writer in connections:
            await close_writer(local_writer)
            await close_writer(remote_writer)

        self._connections.clear()
        self.servers.clear()
        self.endpoints_to_local.clear()

class ClientAgent:
    def __init__(
        self,
        listen_port: int,
        proxy_host: str,
        proxy_port: int,
        ssl_ctx: ssl.SSLContext,
        server_hostname: str,
    ):
        self.listen_port = listen_port
        self.proxy_host = proxy_host
        self.proxy_port = proxy_port
        self.ssl_ctx = ssl_ctx
        self.server_hostname = server_hostname
        self.tunnels = DynamicTunnelPool(ssl_ctx)

    async def handle_client(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        try:
            proxy_reader, proxy_writer = await asyncio.open_connection(
                self.proxy_host,
                self.proxy_port,
                ssl=self.ssl_ctx,
                server_hostname=self.server_hostname,
            )
        except Exception as e:
            logger.error(
                f"Proxy mTLS connect failed ({self.proxy_host} port {self.proxy_port}): {e}"
            )
            await close_writer(client_writer)
            return

        async def proxy_to_client() -> None:
            try:
                while True:
                    packet = await read_giop_reply_chain(proxy_reader)
                    if len(packet) >= 8 and packet[7] == 1:
                        await self.tunnels.prepare_packet_endpoints(packet)
                        packet, count = rewrite_giop_ior_strings(
                            packet, self.tunnels.resolve_endpoint
                        )
                        if count:
                            logger.info(f"Rewrote {count} IOR endpoint(s) in DB reply")
                    client_writer.write(packet)
                    await client_writer.drain()
            except (asyncio.IncompleteReadError, ConnectionResetError, BrokenPipeError, ValueError) as exc:
                if isinstance(exc, ValueError):
                    logger.warning("GIOP Reply assembly failed: %s", exc)
            finally:
                if not client_writer.is_closing():
                    await close_writer(client_writer)

        t_up = asyncio.create_task(pipe_raw(client_reader, proxy_writer))
        t_down = asyncio.create_task(proxy_to_client())
        try:
            done, pending = await asyncio.wait(
                (t_up, t_down),
                return_when=asyncio.FIRST_COMPLETED,
            )
            for task in pending:
                task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
        finally:
            await close_writer(proxy_writer)
            await close_writer(client_writer)

    async def run(self) -> None:
        server = await asyncio.start_server(
            self.handle_client,
            "localhost",
            self.listen_port,
            reuse_address=True,
        )
        logger.info(
            f"Client agent listening on localhost port {self.listen_port} "
            f"-> mTLS proxy {self.proxy_host} port {self.proxy_port}"
        )
        try:
            async with server:
                await server.serve_forever()
        finally:
            server.close()
            await server.wait_closed()
            await self.tunnels.close_all()

def main() -> None:
    parser = argparse.ArgumentParser(description="Tango client mTLS + IOR rewrite agent")
    parser.add_argument("--listen-port", type=int, default=int(os.getenv("CLIENT_PORT", "11001")))
    parser.add_argument("--proxy-host", default=os.getenv("PROXY_HOST", "localhost"))
    parser.add_argument("--proxy-port", type=int, default=int(os.getenv("PROXY_PORT", "10001")))
    parser.add_argument(
        "--server-hostname", default=os.getenv("PROXY_TLS_HOSTNAME", "tango-secure-proxy")
    )
    parser.add_argument("--ca", default=os.getenv("TANGO_TLS_CA_FILE", "certs/ca/ca.crt"))
    parser.add_argument(
        "--cert", default=os.getenv("TANGO_CLIENT_CERT", "certs/clients/jive-readonly.crt")
    )
    parser.add_argument(
        "--key", default=os.getenv("TANGO_CLIENT_KEY", "certs/clients/jive-readonly.key")
    )
    args = parser.parse_args()

    ssl_ctx = build_client_ssl_context(args.ca, args.cert, args.key)
    agent = ClientAgent(
        listen_port=args.listen_port,
        proxy_host=args.proxy_host,
        proxy_port=args.proxy_port,
        ssl_ctx=ssl_ctx,
        server_hostname=args.server_hostname,
    )
    asyncio.run(agent.run())

if __name__ == "__main__":
    main()
