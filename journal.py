import json
import logging
import os
import threading
import time

from cdr_parser import extract_tango_request_command
from config import READ_ONLY_DB_COMMANDS, SYNC_JOURNAL_DIR, SYNC_JOURNAL_MAX_BYTES

logger = logging.getLogger("TangoDualProxy")

NON_MUTATING_CORBA_OPS = frozenset({"_is_a", "_non_existent", "_interface", "_component"})

READ_ONLY_DB_PREFIXES = (
    "DbGet",
    "DbInfo",
    "DbMySqlSelect",
)

MUTATING_DB_PREFIXES = (
    "DbPut",
    "DbAdd",
    "DbDelete",
    "DbExport",
    "DbUnExport",
    "DbSet",
    "DbRename",
    "DbUpdate",
    "DbImport",
)


class SyncJournal:
    # Записывает мутирующие и нераспознанные GIOP-запросы, отсеивая заведомо read-only операции
    def __init__(
        self,
        journal_dir: str = SYNC_JOURNAL_DIR,
        max_bytes: int = SYNC_JOURNAL_MAX_BYTES,
    ):
        self.journal_dir = journal_dir
        self.max_bytes = max_bytes
        self._lock = threading.Lock()
        os.makedirs(self.journal_dir, exist_ok=True)

        self._paths = {
            "DB1": os.path.join(self.journal_dir, "db1_pending_sync.jsonl"),
            "DB2": os.path.join(self.journal_dir, "db2_pending_sync.jsonl"),
        }
        self._overflow_warned = {"DB1": False, "DB2": False}
        self._counts = {
            "DB1": self._count_lines(self._paths["DB1"]),
            "DB2": self._count_lines(self._paths["DB2"]),
        }

    @staticmethod
    def _count_lines(path: str) -> int:
        if not os.path.exists(path):
            return 0
        try:
            with open(path, "rb") as f:
                return sum(1 for _ in f)
        except OSError:
            return 0

    def is_mutating_request(self, packet: bytes) -> tuple[bool, str]:
        if len(packet) <= 7:
            return False, "packet_too_short"

        msg_type = packet[7]
        if msg_type != 0:
            return False, f"msg_type={msg_type}"

        try:
            op_name, tango_cmd = extract_tango_request_command(packet)
        except Exception as e:
            return True, f"parse_skip({e})"

        if op_name in NON_MUTATING_CORBA_OPS:
            return False, op_name

        if tango_cmd is not None:
            if tango_cmd in READ_ONLY_DB_COMMANDS or tango_cmd.startswith(READ_ONLY_DB_PREFIXES):
                return False, f"{op_name}:{tango_cmd}"
            if tango_cmd.startswith(MUTATING_DB_PREFIXES):
                return True, f"{op_name}:{tango_cmd}"
            return True, f"unknown_cmd:{op_name}:{tango_cmd}"

        return True, f"unknown_op:{op_name}"

    def record_missed_request(self, target_db: str, packet: bytes, client_addr=None) -> bool:
        if target_db not in self._paths:
            return False

        should_record, cmd_label = self.is_mutating_request(packet)
        if not should_record:
            return False

        path = self._paths[target_db]
        entry = {
            "ts": time.time(),
            "iso_time": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime()),
            "target": target_db,
            "cmd": cmd_label,
            "client": str(client_addr) if client_addr else "",
            "packet_hex": packet.hex(),
        }
        line = (json.dumps(entry, ensure_ascii=False) + "\n").encode("utf-8")

        with self._lock:
            current_size = os.path.getsize(path) if os.path.exists(path) else 0
            if current_size + len(line) > self.max_bytes:
                if not self._overflow_warned[target_db]:
                    logger.critical(
                        f"[JOURNAL] {target_db} journal reached max size ({self.max_bytes} bytes)! "
                        f"New missed mutations will be dropped until resync."
                    )
                    self._overflow_warned[target_db] = True
                return False

            try:
                with open(path, "ab") as f:
                    f.write(line)
                    f.flush()
                self._counts[target_db] += 1
                logger.warning(
                    f"[JOURNAL] Recorded missed request for {target_db}: {cmd_label} "
                    f"(pending_count={self._counts[target_db]})"
                )
                return True
            except OSError as e:
                logger.error(f"[JOURNAL] Failed to write to {path}: {e}")
                return False

    def get_status(self) -> dict:
        with self._lock:
            res = {}
            for db_name, path in self._paths.items():
                size = os.path.getsize(path) if os.path.exists(path) else 0
                count = self._counts[db_name]
                res[db_name] = {
                    "needs_sync": count > 0,
                    "pending_requests": count,
                    "file_size_bytes": size,
                    "path": path,
                }
            return res

    def clear(self, target_db: str = "ALL"):
        targets = ("DB1", "DB2") if target_db == "ALL" else (target_db,)
        with self._lock:
            for db_name in targets:
                path = self._paths[db_name]
                if os.path.exists(path):
                    try:
                        os.remove(path)
                    except OSError as e:
                        logger.error(f"[JOURNAL] Failed to remove {path}: {e}")
                self._counts[db_name] = 0
                self._overflow_warned[db_name] = False
                logger.info(f"[JOURNAL] Cleared sync journal for {db_name}")
