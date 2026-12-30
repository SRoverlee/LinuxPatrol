"""
Author: SRover Lee
Date: 2026-12-30
Language: Python
Development Environment: VSCode + Claude Code + LongCat-2.6-Flash-Preview
Description: 巡检结果的内存存储（TTL 到期即删除，不落盘）
    1. save() 返回 32 位 hex 结果 ID
    2. get() 命中过期记录时立即删除并返回 None
    3. cleanup() 清理全部过期记录，线程安全
"""

from __future__ import annotations

import re
import threading
import time
import uuid

# 结果 ID 白名单：32 位小写十六进制
RESULT_ID_RE = re.compile(r"^[0-9a-f]{32}$")
# 内存中最多保留的报告条数，超出时淘汰最旧记录（防止持续请求撑爆内存）
MAX_RECORDS = 200


class MemoryReportStore:
    """线程安全的内存 TTL 存储：超时后不保留任何巡检信息。"""

    def __init__(self, ttl_minutes: int, max_records: int = MAX_RECORDS):
        self._ttl_seconds = int(ttl_minutes) * 60
        self._max_records = max(1, int(max_records))
        self._records: dict[str, dict] = {}
        self._lock = threading.Lock()

    def save(self, report: dict, extra: dict | None = None) -> str:
        """保存报告，返回结果 ID；同时顺带清理过期记录，超上限时淘汰最旧记录。"""
        rid = uuid.uuid4().hex
        now = time.time()
        record = {
            "report": report,
            "extra": dict(extra or {}),
            "created": now,
            "expires": now + self._ttl_seconds,
        }
        with self._lock:
            self._purge_locked(now)
            if len(self._records) >= self._max_records:
                oldest = min(self._records, key=lambda k: self._records[k]["created"])
                self._records.pop(oldest, None)
            self._records[rid] = record
        return rid

    def get(self, rid: str) -> dict | None:
        """按 ID 读取记录；ID 非法或已过期返回 None（过期立即删除）。"""
        if not RESULT_ID_RE.match(rid or ""):
            return None
        with self._lock:
            record = self._records.get(rid)
            if record is None:
                return None
            if record["expires"] <= time.time():
                self._records.pop(rid, None)
                return None
            return record

    def remaining_seconds(self, rid: str) -> int:
        """剩余有效秒数（不存在返回 0）。"""
        record = self.get(rid)
        if record is None:
            return 0
        return max(0, int(record["expires"] - time.time()))

    def cleanup(self) -> int:
        """清理全部过期记录，返回删除条数。"""
        with self._lock:
            return self._purge_locked(time.time())

    def count(self) -> int:
        """当前记录数（清理过期后）。"""
        with self._lock:
            self._purge_locked(time.time())
            return len(self._records)

    def _purge_locked(self, now: float) -> int:
        """在持锁状态下删除过期记录。"""
        expired = [rid for rid, rec in self._records.items() if rec["expires"] <= now]
        for rid in expired:
            self._records.pop(rid, None)
        return len(expired)
