# DatabasedsSecureProxy

The stack is deployed in `/opt/tango-secure-proxy/` (branch `wip/ds-registrar-gateway`, commits `5421b26`, `c7949e2`, `7568d65`), and end-to-end operation is verified with `Starter`, `TangoTest`, `jive`, `atkpanel`, and `astor`.

## What Was Done

- **Restored the reverse DB relay stream (`5421b26`):** added `NodeServerAgent._db2ds` in `ior_gateway/server_agent.py` (reads GIOP frames with `read_giop_frame` and rewrites `IOR:` strings via `rewrite_giop_ior_strings` to `127.0.0.1:11003`) and tightened `if ep and ep[0]:` in `extract_db_export_device_route` so an empty `(None, None, None)` tuple is not treated as a valid route.
- **Allowed property cleanup for `CN=ds-registrar` (`c7949e2`):** added `DbDeleteDeviceProperty` to the `ds-registrar` allowlist in `security.py`.
- **Fixed `IOR:` rewriting on device export (`7568d65`):** added `rewrite_giop_ior_strings` to `_rewrite_export_giop_bytes` so `DataBaseds` stores the gateway's public endpoint `localhost:12000` in the `device` table instead of the device server's local socket.
- **Switched to production `systemd` units and `nftables`:** deployed code and certificates (`ca/ca.crt`, `jive-readonly`, `tango-admin`) to `/opt/tango-secure-proxy/` owned by `tango-proxy:tango-proxy`, removed temporary `dev.conf` drop-in overrides, created `tango-client-agent@jive-readonly` (`11001`) and `tango-client-agent@tango-admin` (`11002`), and restricted port `11002` with `meta skgid 1001` (group `tango-admin`) in `/etc/nftables.conf`.

## How Client Connections Work

- **Read-only (`CN=jive-readonly`):** clients run with `TANGO_HOST=127.0.0.1:11001` (`tango-client-agent@jive-readonly`). The agent opens an mTLS connection to `127.0.0.1:10001` (`tango-secure-proxy.service`, SNI `tango-secure-proxy`), where read commands pass and write operations are blocked (verified: `DbDeleteDeviceProperty` logs `DENIED cmd='DbDeleteDeviceProperty' for CN='jive-readonly'`).
- **Admin / write (`CN=tango-admin`):** clients (`jive`, `atkpanel`, `astor`) launch via `sg tango-admin -c 'TANGO_HOST=127.0.0.1:11002 ...'`. Chain `inet tango_guard lo_guard` permits only `UID 0` and `GID 1001` (`tango-admin`) on port `11002` over IPv4 and IPv6 and sends `tcp reset` to everyone else; upstream traffic uses mTLS with the `tango-admin` certificate.
- **Calls to device servers:** in DB replies, `client_agent.py` rewrites `IOR:` (`localhost:12000`) to a local mTLS tunnel targeting `127.0.0.1:12000` (`tango-ds-gateway.service`), which looks up `object_key` in `/var/lib/tango-ds-gateway/routes.json` and forwards traffic to the real device server socket.

## How Server Connections Work

- **Registration through the DB relay:** `tango-starter.service` (and the `TangoTest` process it spawns) run with `TANGO_HOST=127.0.0.1:11003` (`tango-ds-gateway.service`). The gateway connects to `127.0.0.1:10001` over mTLS using the restricted `CN=ds-registrar` role (direct access to `DataBaseds` on port `10000` is blocked in `nftables` for everyone except `UID 0` and `999`).
- **Export and route table:** when intercepting `DbExportDevice`, the gateway stores `object_key -> (host, port)` in `/var/lib/tango-ds-gateway/routes.json` (`127.0.0.1:45679` for `Starter`, dynamic `192.168.111.103:<port>` for `TangoTest`) and rewrites `IOR:` in the request sent to the DB to `localhost:12000`.
- **DB replies back to servers:** `NodeServerAgent._db2ds` rewrites `IOR:` in DB replies back to `127.0.0.1:11003`, keeping subsequent device-server database calls inside the relay.

## Summary and Architecture (`wip/ds-registrar-gateway`)

- **Access control (`tango-secure-proxy`, port `10001`, SNI `tango-secure-proxy`)**: terminates mTLS in front of `DataBaseds` (`10000`). `CN=ds-registrar` is allowed device registration and attribute property operations (`DbExportDevice`, `DbUnExportDevice`, `DbUnExportServer`, `DbPutDeviceAttributeProperty2`, `DbDeleteDeviceAttributeProperty`, `DbDeleteAllDeviceAttributeProperty`, `DbDeleteDeviceProperty`).
- **Node gateway (`tango-ds-gateway`, mTLS `0.0.0.0:12000`, `public=localhost:12000`, `db_relay=127.0.0.1:11003`)**: rewrites IORs on `DbExportDevice`, extracts the real device name from the GIOP request body, and replaces the previous `object_key` for the same device 1-to-1 in `/var/lib/tango-ds-gateway/routes.json`. The device-to-key index is persisted in `/var/lib/tango-ds-gateway/routes.devices.json` across gateway restarts.
- **Client agents and `nftables`**: `tango-client-agent@jive-readonly` (`127.0.0.1:11001`, `CN=jive-readonly`) and `tango-client-agent@tango-admin` (`127.0.0.1:11002`, `CN=tango-admin`) are isolated via `inet tango_guard` (`lo_guard`). Direct access to `10000`, `45678`, and `45679` is restricted to UID `0` and `999`, and `11002` to UID `0` and GID `1001` (`tango-admin`).
- **Node servers (`tango-starter`)**: run against `TANGO_HOST=localhost:11003` (`127.0.0.1:45679`), managing `Starter`, `PicoPyServer/1`, and `TangoTest/test`.
- **GIOP multiplexing (`handle_mtls_client`)**: each `GIOP_MSG_REQUEST` within a single mTLS connection is routed by its own `object_key` to the matching local server port, and replies are written back to the shared client socket under `client_write_lock` (prevents `OBJECT_NOT_EXIST` when Java ORB / Jive / Astor reuses a TCP connection).
