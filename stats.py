from collections import deque
import math
import time

from config import STATS_WINDOW_SIZE


class ServerLatencyStats:
    # Хранит метрики времени ответа (в мс) для одного сервера БД (счётчики + скользящее окно)
    def __init__(self, name: str, window_size: int = STATS_WINDOW_SIZE):
        self.name = name
        self.window_size = window_size
        self.samples_ms: deque[float] = deque(maxlen=window_size)
        self.total_requests: int = 0
        self.total_replies: int = 0
        self.total_timeouts: int = 0
        self.total_errors: int = 0
        self.sum_ms: float = 0.0
        self.min_ms: float | None = None
        self.max_ms: float | None = None
        self.last_ms: float | None = None
        self.last_reply_at: float | None = None

    def record_request(self):
        self.total_requests += 1

    def record_reply(self, duration_ms: float):
        self.total_replies += 1
        self.sum_ms += duration_ms
        self.last_ms = duration_ms
        self.last_reply_at = time.time()
        if self.min_ms is None or duration_ms < self.min_ms:
            self.min_ms = duration_ms
        if self.max_ms is None or duration_ms > self.max_ms:
            self.max_ms = duration_ms
        self.samples_ms.append(duration_ms)

    def record_timeout(self):
        self.total_timeouts += 1

    def record_error(self):
        self.total_errors += 1

    def reset(self):
        self.samples_ms.clear()
        self.total_requests = 0
        self.total_replies = 0
        self.total_timeouts = 0
        self.total_errors = 0
        self.sum_ms = 0.0
        self.min_ms = None
        self.max_ms = None
        self.last_ms = None
        self.last_reply_at = None

    @staticmethod
    def _percentile(sorted_vals: list[float], p: float) -> float | None:
        if not sorted_vals:
            return None
        if len(sorted_vals) == 1:
            return round(sorted_vals[0], 3)
        k = (len(sorted_vals) - 1) * (p / 100.0)
        f = math.floor(k)
        c = math.ceil(k)
        if f == c:
            return round(sorted_vals[int(k)], 3)
        val = sorted_vals[f] * (c - k) + sorted_vals[c] * (k - f)
        return round(val, 3)

    def to_dict(self) -> dict:
        window = list(self.samples_ms)
        sorted_w = sorted(window)
        win_avg = round(sum(window) / len(window), 3) if window else None
        win_min = round(sorted_w[0], 3) if sorted_w else None
        win_max = round(sorted_w[-1], 3) if sorted_w else None
        all_avg = round(self.sum_ms / self.total_replies, 3) if self.total_replies > 0 else None

        return {
            "server": self.name,
            "requests_sent": self.total_requests,
            "replies_received": self.total_replies,
            "timeouts": self.total_timeouts,
            "errors": self.total_errors,
            "last_ms": round(self.last_ms, 3) if self.last_ms is not None else None,
            "last_reply_at": self.last_reply_at,
            "all_time": {
                "avg_ms": all_avg,
                "min_ms": round(self.min_ms, 3) if self.min_ms is not None else None,
                "max_ms": round(self.max_ms, 3) if self.max_ms is not None else None,
            },
            "window": {
                "size": len(window),
                "capacity": self.window_size,
                "avg_ms": win_avg,
                "min_ms": win_min,
                "max_ms": win_max,
                "p50_ms": self._percentile(sorted_w, 50.0),
                "p95_ms": self._percentile(sorted_w, 95.0),
                "p99_ms": self._percentile(sorted_w, 99.0),
            },
        }


class ProxyStats:
    # Агрегатор статистики времени ответа по всем серверам БД
    def __init__(self, window_size: int = STATS_WINDOW_SIZE):
        self.started_at: float = time.time()
        self.db1 = ServerLatencyStats("DB1", window_size=window_size)
        self.db2 = ServerLatencyStats("DB2", window_size=window_size)

    def get_server(self, db_name: str) -> ServerLatencyStats:
        return self.db1 if db_name == "DB1" else self.db2

    def reset(self, target: str = "ALL"):
        if target in ("ALL", "DB1"):
            self.db1.reset()
        if target in ("ALL", "DB2"):
            self.db2.reset()
        if target == "ALL":
            self.started_at = time.time()

    def to_dict(self) -> dict:
        return {
            "uptime_sec": round(time.time() - self.started_at, 2),
            "DB1": self.db1.to_dict(),
            "DB2": self.db2.to_dict(),
        }
