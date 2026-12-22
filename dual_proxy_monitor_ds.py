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
    # Tango Device Server: все атрибуты READ-ONLY, синхронизация по UpgradeStatus() и при чтении

    StatusFilePath = device_property(
        dtype=str,
        default_value="/dev/shm/tango_dual_proxy_status.json",
        doc="Резервный путь к JSON-файлу статуса прокси",
    )

    ProxyControlUrl = device_property(
        dtype=str,
        default_value="http://localhost:10003/command",
        doc="URL HTTP API управления работающим прокси",
    )

    LatencyAlarmThresholdMs = device_property(
        dtype=float,
        default_value=500.0,
        doc="Порог задержки (мс), превышение которого считается критическим",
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
        body = snap.get("status") or snap.get("data") or snap.get("result") or snap
        if not isinstance(body, dict):
            body = snap

        new_ver = str(body.get("proxy_version") or snap.get("proxy_version") or "").strip()
        if new_ver and new_ver != self._proxy_version:
            old_ver = self._proxy_version
            self._proxy_version = new_ver
            self.push_change_event("ProxyVersion", self._proxy_version)
            if old_ver != "unknown":
                logger.info(f"Proxy version updated: {old_ver} -> {self._proxy_version}")

        servers = body.get("servers", {})
        s1 = servers.get("DB1", {})
        s2 = servers.get("DB2", {})

        raw_db1 = s1.get("alive")
        raw_db2 = s2.get("alive")
        new_db1 = self._db1_alive if raw_db1 is None else bool(raw_db1)
        new_db2 = self._db2_alive if raw_db2 is None else bool(raw_db2)

        db1_changed = self._db1_alive != new_db1
        db2_changed = self._db2_alive != new_db2
        self._db1_alive = new_db1
        self._db2_alive = new_db2

        if db1_changed:
            self.push_change_event("DB1_Alive", self._db1_alive)
        if db2_changed:
            self.push_change_event("DB2_Alive", self._db2_alive)

        r1 = s1.get("reason", "unknown")
        r2 = s2.get("reason", "unknown")
        new_msg = f"[v{self._proxy_version}] DB1={self._db1_alive} ({r1}); DB2={self._db2_alive} ({r2})"
        msg_changed = self._proxy_status_msg != new_msg
        self._proxy_status_msg = new_msg
        if msg_changed and (db1_changed or db2_changed or not new_db1 or not new_db2):
            self.push_change_event("ProxyStatusMessage", self._proxy_status_msg)

        lat_stats = body.get("latency_stats") or snap.get("latency_stats", {})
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

        self._update_device_state()

    def read_attr_hardware(self, attr_list):
        self._sync_all_from_proxy(silent=False)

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

    @attribute(
        dtype=bool,
        access=AttrWriteType.READ,
        label="DB1 Alive",
        doc="Состояние доступности основного сервера Tango DataBaseds (DB1)",
    )
    def DB1_Alive(self) -> bool:
        self._sync_all_from_proxy(silent=True)
        return self._db1_alive

    @attribute(
        dtype=bool,
        access=AttrWriteType.READ,
        label="DB2 Alive",
        doc="Состояние доступности резервного сервера Tango DataBaseds (DB2)",
    )
    def DB2_Alive(self) -> bool:
        self._sync_all_from_proxy(silent=True)
        return self._db2_alive

    @attribute(
        dtype=str,
        access=AttrWriteType.READ,
        label="Proxy Status Message",
        doc="Текстовая сводка состояния серверов DB1/DB2 и причин сбоев",
    )
    def ProxyStatusMessage(self) -> str:
        self._sync_all_from_proxy(silent=True)
        return self._proxy_status_msg

    @attribute(
        dtype=str,
        access=AttrWriteType.READ,
        label="Proxy Version",
        doc="Актуальная версия запущенного экземпляра GIOP Dual Proxy",
    )
    def ProxyVersion(self) -> str:
        self._sync_all_from_proxy(silent=True)
        return self._proxy_version

    @attribute(
        dtype=str,
        access=AttrWriteType.READ,
        label="DS Version",
        doc="Версия Tango Device Server мониторинга",
    )
    def DSVersion(self) -> str:
        return DS_VERSION

    @attribute(
        dtype=float,
        access=AttrWriteType.READ,
        unit="ms",
        format="%8.3f",
        label="DB1 Avg Latency",
        doc="Среднее время ответа DB1 по скользящему окну (мс)",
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
        doc="Среднее время ответа DB2 по скользящему окну (мс)",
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
        doc="95-й перцентиль времени ответа DB1 (мс)",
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
        doc="95-й перцентиль времени ответа DB2 (мс)",
    )
    def DB2_P95LatencyMs(self) -> float:
        self._sync_all_from_proxy(silent=True)
        return self._db2_p95_ms

    @command(doc_in="Перечитать все атрибуты из прокси и отправить уведомления о критических изменениях")
    def UpgradeStatus(self):
        ok = self._sync_all_from_proxy(silent=False)
        if not ok:
            raise RuntimeError(f"Failed to upgrade status from proxy at {self.ProxyControlUrl}")

    @command(
        dtype_in=str,
        dtype_out=str,
        doc_in="Режим маршрутизации ответов прокси: AUTO, DB1 или DB2",
        doc_out="JSON-ответ прокси",
    )
    def ForceDB(self, target: str) -> str:
        res = self._send_proxy_cmd({"cmd": "force_db", "target": target})
        self._sync_all_from_proxy(silent=True)
        return res

    @command(
        dtype_in=str,
        dtype_out=str,
        doc_in="Принудительный реконнект прокси к БД: ALL, DB1 или DB2",
        doc_out="JSON-ответ прокси",
    )
    def ForceReconnect(self, target: str) -> str:
        res = self._send_proxy_cmd({"cmd": "reconnect", "target": target})
        self._sync_all_from_proxy(silent=True)
        return res

    @command(
        dtype_out=str,
        doc_out="Полный диагностический JSON-статус работающего прокси",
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
        doc_out="Версия работающего прокси (JSON)",
    )
    def GetProxyVersion(self) -> str:
        res = self._send_proxy_cmd({"cmd": "version"})
        self._sync_all_from_proxy(silent=True)
        return res

    @command(
        dtype_out=str,
        doc_out="Подробная статистика времени ответа DB1 и DB2 (JSON)",
    )
    def GetLatencyStats(self) -> str:
        res = self._send_proxy_cmd({"cmd": "stats"})
        self._sync_all_from_proxy(silent=True)
        return res

    @command(
        dtype_in=str,
        dtype_out=str,
        doc_in="Сбросить счётчики задержек: ALL, DB1 или DB2",
        doc_out="JSON-ответ прокси",
    )
    def ResetLatencyStats(self, target: str) -> str:
        res = self._send_proxy_cmd({"cmd": "reset_stats", "target": target})
        self._sync_all_from_proxy(silent=True)
        return res


if __name__ == "__main__":
    DualProxyMonitor.run_server()
