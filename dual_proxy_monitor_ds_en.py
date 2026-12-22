import json
import logging
import urllib.request
from tango import AttrWriteType, DevState
from tango.server import Device, attribute, command, device_property

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("DualProxyMonitorDS")

DS_VERSION = "1.4.0"


class DualProxyMonitor(Device):
    # Tango Device Server: all attributes are READ-ONLY, synchronized on UpgradeStatus() and on read

    StatusFilePath = device_property(
        dtype=str,
        default_value="/dev/shm/tango_dual_proxy_status.json",
        doc="Fallback path to the proxy status JSON file",
    )

    ProxyControlUrl = device_property(
        dtype=str,
        default_value="http://127.0.0.1:10003/command",
        doc="HTTP API URL for controlling the running proxy",
    )

    LatencyAlarmThresholdMs = device_property(
        dtype=float,
        default_value=500.0,
        doc="Latency threshold (ms) above which it is considered critical",
    )

    def init_device(self):
        super().init_device()
        self._db1_alive: bool = True
        self._db2_alive: bool = True
        self._proxy_status_msg: str = "Initialized (waiting for proxy status)"
        self._proxy_version: str = "unknown"

        self._db1_avg_ms: float = -1.0
        self._db2_avg_ms: float = -1.0
        self._db1_p95_ms: float = -1.0
        self._db2_p95_ms: float = -1.0

        self.set_change_event("DB1_Alive", True, False)
        self.set_change_event("DB2_Alive", True, False)
        self.set_change_event("ProxyStatusMessage", True, False)
        self.set_change_event("ProxyVersion", True, False)
        self.set_change_event("DB1_AvgLatencyMs", True, False)
        self.set_change_event("DB2_AvgLatencyMs", True, False)
        self.set_change_event("DB1_P95LatencyMs", True, False)
        self.set_change_event("DB2_P95LatencyMs", True, False)

        self._sync_all_from_proxy(silent=True)
        logger.info(
            f"Device {self.get_name()} (DS v{DS_VERSION}, proxy v{self._proxy_version}) initialized."
        )

    def _send_proxy_cmd(self, payload: dict) -> str:
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            self.ProxyControlUrl,
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=3.0) as resp:
                return resp.read().decode("utf-8")
        except Exception as e:
            raise RuntimeError(f"Failed to query {self.ProxyControlUrl}: {e}") from e

    def _is_latency_critical(self, val: float) -> bool:
        return val >= 0.0 and val > float(self.LatencyAlarmThresholdMs)

    def _apply_status_snapshot(self, snap: dict):
        # 1. Proxy version
        new_ver = str(snap.get("proxy_version") or "").strip()
        if new_ver and new_ver != self._proxy_version:
            old_ver = self._proxy_version
            self._proxy_version = new_ver
            self.push_change_event("ProxyVersion", self._proxy_version)
            if old_ver != "unknown":
                logger.info(f"Proxy version updated: {old_ver} -> {self._proxy_version}")

        # 2. DB1 and DB2 server states (critical attributes)
        servers = snap.get("servers", {})
        s1 = servers.get("DB1", {})
        s2 = servers.get("DB2", {})

        raw_db1 = s1.get("alive")
        raw_db2 = s2.get("alive")
        new_db1 = True if raw_db1 is None else bool(raw_db1)
        new_db2 = True if raw_db2 is None else bool(raw_db2)

        db1_changed = (self._db1_alive != new_db1)
        db2_changed = (self._db2_alive != new_db2)
        self._db1_alive = new_db1
        self._db2_alive = new_db2

        if db1_changed:
            self.push_change_event("DB1_Alive", self._db1_alive)
        if db2_changed:
            self.push_change_event("DB2_Alive", self._db2_alive)

        # 3. Summary status message
        r1 = s1.get("reason", "unknown")
        r2 = s2.get("reason", "unknown")
        new_msg = f"[v{self._proxy_version}] DB1={raw_db1} ({r1}); DB2={raw_db2} ({r2})"
        msg_changed = (self._proxy_status_msg != new_msg)
        self._proxy_status_msg = new_msg
        if msg_changed and (db1_changed or db2_changed or not new_db1 or not new_db2):
            self.push_change_event("ProxyStatusMessage", self._proxy_status_msg)

        # 4. Latency statistics (notification when entering or leaving a critical state)
        lat_stats = snap.get("latency_stats", {})
        w1 = lat_stats.get("DB1", {}).get("window", {})
        w2 = lat_stats.get("DB2", {}).get("window", {})

        new_db1_avg = float(w1["avg_ms"]) if w1.get("avg_ms") is not None else -1.0
        new_db2_avg = float(w2["avg_ms"]) if w2.get("avg_ms") is not None else -1.0
        new_db1_p95 = float(w1["p95_ms"]) if w1.get("p95_ms") is not None else -1.0
        new_db2_p95 = float(w2["p95_ms"]) if w2.get("p95_ms") is not None else -1.0

        for attr_name, old_val, new_val, setter in (
            ("DB1_AvgLatencyMs", self._db1_avg_ms, new_db1_avg, lambda v: setattr(self, "_db1_avg_ms", v)),
            ("DB2_AvgLatencyMs", self._db2_avg_ms, new_db2_avg, lambda v: setattr(self, "_db2_avg_ms", v)),
            ("DB1_P95LatencyMs", self._db1_p95_ms, new_db1_p95, lambda v: setattr(self, "_db1_p95_ms", v)),
            ("DB2_P95LatencyMs", self._db2_p95_ms, new_db2_p95, lambda v: setattr(self, "_db2_p95_ms", v)),
        ):
            was_crit = self._is_latency_critical(old_val)
            is_crit = self._is_latency_critical(new_val)
            setter(new_val)
            if is_crit != was_crit or (is_crit and old_val != new_val):
                self.push_change_event(attr_name, new_val)

        # 5. Update overall Tango device State/Status
        self._update_device_state()

    def _sync_all_from_proxy(self, silent: bool = False) -> bool:
        try:
            raw = self._send_proxy_cmd({"cmd": "status"})
            snap = json.loads(raw)
            if isinstance(snap, dict) and snap.get("ok"):
                self._apply_status_snapshot(snap)
                return True
        except Exception as e:
            if not silent:
                logger.warning(f"Failed to sync status from proxy: {e}")
        return False

    def _update_device_state(self):
        high_latency = any(
            self._is_latency_critical(v)
            for v in (self._db1_avg_ms, self._db2_avg_ms, self._db1_p95_ms, self._db2_p95_ms)
        )
        if not self._db1_alive and not self._db2_alive:
            self.set_state(DevState.FAULT)
            self.set_status(f"CRITICAL: Both DB1 and DB2 are unavailable! {self._proxy_status_msg}")
        elif not self._db1_alive or not self._db2_alive:
            self.set_state(DevState.ALARM)
            self.set_status(f"WARNING: Database redundancy degraded. {self._proxy_status_msg}")
        elif high_latency:
            self.set_state(DevState.ALARM)
            self.set_status(
                f"WARNING: High DB latency (> {self.LatencyAlarmThresholdMs} ms). {self._proxy_status_msg}"
            )
        else:
            self.set_state(DevState.ON)
            self.set_status(f"OK: Both DB1 and DB2 are active. {self._proxy_status_msg}")

    # --- Attributes (all strictly READ-ONLY) ---

    @attribute(
        dtype=bool,
        access=AttrWriteType.READ,
        label="DB1 Alive",
        doc="Availability status of the primary Tango DataBaseds server (DB1)",
    )
    def DB1_Alive(self) -> bool:
        self._sync_all_from_proxy(silent=True)
        return self._db1_alive

    @attribute(
        dtype=bool,
        access=AttrWriteType.READ,
        label="DB2 Alive",
        doc="Availability status of the backup Tango DataBaseds server (DB2)",
    )
    def DB2_Alive(self) -> bool:
        self._sync_all_from_proxy(silent=True)
        return self._db2_alive

    @attribute(
        dtype=str,
        access=AttrWriteType.READ,
        label="Proxy Status Message",
        doc="Text summary of DB1/DB2 server states and failure reasons",
    )
    def ProxyStatusMessage(self) -> str:
        self._sync_all_from_proxy(silent=True)
        return self._proxy_status_msg

    @attribute(
        dtype=str,
        access=AttrWriteType.READ,
        label="Proxy Version",
        doc="Current version of the running GIOP Dual Proxy instance",
    )
    def ProxyVersion(self) -> str:
        self._sync_all_from_proxy(silent=True)
        return self._proxy_version

    @attribute(
        dtype=str,
        access=AttrWriteType.READ,
        label="DS Version",
        doc="Version of the monitoring Tango Device Server",
    )
    def DSVersion(self) -> str:
        return DS_VERSION

    @attribute(
        dtype=float,
        access=AttrWriteType.READ,
        unit="ms",
        format="%8.3f",
        label="DB1 Avg Latency",
        doc="Sliding window average response time of DB1 (ms)",
    )
    def DB1_AvgLatencyMs(self) -> float:
        self._sync_all_from_proxy(silent=True)
        return self._db1_avg_ms

    @attribute(
        dtype=float,
        access=AttrWriteType.READ,
        unit="ms",
        format="%8.3f",
        label="DB2 Avg Latency",
        doc="Sliding window average response time of DB2 (ms)",
    )
    def DB2_AvgLatencyMs(self) -> float:
        self._sync_all_from_proxy(silent=True)
        return self._db2_avg_ms

    @attribute(
        dtype=float,
        access=AttrWriteType.READ,
        unit="ms",
        format="%8.3f",
        label="DB1 P95 Latency",
        doc="95th percentile response time of DB1 (ms)",
    )
    def DB1_P95LatencyMs(self) -> float:
        self._sync_all_from_proxy(silent=True)
        return self._db1_p95_ms

    @attribute(
        dtype=float,
        access=AttrWriteType.READ,
        unit="ms",
        format="%8.3f",
        label="DB2 P95 Latency",
        doc="95th percentile response time of DB2 (ms)",
    )
    def DB2_P95LatencyMs(self) -> float:
        self._sync_all_from_proxy(silent=True)
        return self._db2_p95_ms

    # --- Commands ---

    @command(doc_in="Re-read all attributes from the proxy and push change events for critical updates")
    def UpgradeStatus(self):
        ok = self._sync_all_from_proxy(silent=False)
        if not ok:
            raise RuntimeError(f"Failed to upgrade status from proxy at {self.ProxyControlUrl}")

    @command(
        dtype_in=str,
        dtype_out=str,
        doc_in="Proxy response routing mode: AUTO, DB1, or DB2",
        doc_out="Proxy JSON response",
    )
    def ForceDB(self, target: str) -> str:
        res = self._send_proxy_cmd({"cmd": "force_db", "target": target})
        self._sync_all_from_proxy(silent=True)
        return res

    @command(
        dtype_in=str,
        dtype_out=str,
        doc_in="Force proxy reconnect to DB: ALL, DB1, or DB2",
        doc_out="Proxy JSON response",
    )
    def ForceReconnect(self, target: str) -> str:
        res = self._send_proxy_cmd({"cmd": "reconnect", "target": target})
        self._sync_all_from_proxy(silent=True)
        return res

    @command(
        dtype_out=str,
        doc_out="Full diagnostic JSON status of the running proxy",
    )
    def GetProxyStatus(self) -> str:
        res = self._send_proxy_cmd({"cmd": "status"})
        try:
            snap = json.loads(res)
            if isinstance(snap, dict) and snap.get("ok"):
                self._apply_status_snapshot(snap)
        except json.JSONDecodeError:
            pass
        return res

    @command(
        dtype_out=str,
        doc_out="Running proxy version (JSON)",
    )
    def GetProxyVersion(self) -> str:
        res = self._send_proxy_cmd({"cmd": "version"})
        self._sync_all_from_proxy(silent=True)
        return res

    @command(
        dtype_out=str,
        doc_out="Detailed response time statistics for DB1 and DB2 (JSON)",
    )
    def GetLatencyStats(self) -> str:
        res = self._send_proxy_cmd({"cmd": "stats"})
        self._sync_all_from_proxy(silent=True)
        return res

    @command(
        dtype_in=str,
        dtype_out=str,
        doc_in="Reset latency counters: ALL, DB1, or DB2",
        doc_out="Proxy JSON response",
    )
    def ResetLatencyStats(self, target: str) -> str:
        res = self._send_proxy_cmd({"cmd": "reset_stats", "target": target})
        self._sync_all_from_proxy(silent=True)
        return res


if __name__ == "__main__":
    DualProxyMonitor.run_server()
