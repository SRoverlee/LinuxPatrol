"""
Author: SRover Lee
Date: 2026-12-30
Language: Python
Development Environment: VSCode + Claude Code + LongCat-2.6-Flash-Preview
Description: 巡检服务层：输入校验 + SSH 采集编排 + 报告构建
    1. validate_inspection() 校验表单字段（地址/端口/用户名/密码/项目名）
    2. run_inspection() 以全局信号量限制并发（默认 2），SSH 只读采集并生成 report
    3. 错误统一转为 InspectionError 子类，由路由层映射为 HTTP 状态码
"""

from __future__ import annotations

import ipaddress
import re
import threading
import time
from datetime import datetime

from ..config import Settings
from ..core.collectors import collect_facts
from ..core.errors import InputValidationError, QueueTimeoutError
from ..core.report_builder import CST, build_report
from ..core.ssh_runner import SshRunner

# 主机名规则：字母数字与连字符，点分标签，总长 ≤253
_HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)"
                          r"(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$")

# 并发信号量（单进程）
_sem_lock = threading.Lock()
_semaphore: threading.BoundedSemaphore | None = None
_semaphore_limit = 0


def _get_semaphore(limit: int) -> threading.BoundedSemaphore:
    """获取（或按需重建）并发信号量。"""
    global _semaphore, _semaphore_limit
    with _sem_lock:
        if _semaphore is None or _semaphore_limit != limit:
            _semaphore = threading.BoundedSemaphore(max(1, int(limit)))
            _semaphore_limit = limit
        return _semaphore


def _is_address(text: str) -> bool:
    """判断字符串是否为允许巡检的 IPv4 地址或合法主机名（禁止回环/链路本地/未指定地址）。"""
    try:
        addr = ipaddress.IPv4Address(text)
    except ValueError:
        pass
    else:
        if addr.is_loopback or addr.is_link_local or addr.is_unspecified or addr.is_multicast or addr.is_reserved:
            return False
        return True
    if text.lower() == "localhost" or text.lower().endswith(".localhost"):
        return False
    return bool(_HOSTNAME_RE.match(text))


def validate_inspection(payload: dict) -> dict:
    """校验巡检表单，返回规范化后的参数；非法输入抛 InputValidationError。"""
    payload = payload or {}

    address = str(payload.get("address") or "").strip()
    if not address:
        raise InputValidationError("请填写 IP 地址或主机名")
    if not _is_address(address):
        raise InputValidationError("IP 地址或主机名格式不正确（示例：192.0.2.10 或 host.example.com）")

    raw_port = payload.get("port", 22)
    if raw_port in (None, ""):
        raw_port = 22
    if isinstance(raw_port, bool) or isinstance(raw_port, float):
        raise InputValidationError("端口必须为 1–65535 的整数")
    try:
        port = int(raw_port)
    except (TypeError, ValueError) as exc:
        raise InputValidationError("端口必须为 1–65535 的整数") from exc
    if not 1 <= port <= 65535:
        raise InputValidationError("端口必须为 1–65535 的整数")

    username = str(payload.get("username") or "").strip()
    if not username:
        raise InputValidationError("请填写 SSH 用户名")
    if len(username) > 64 or any(ch.isspace() or ord(ch) < 32 for ch in username):
        raise InputValidationError("用户名不合法（不能包含空白字符，长度不超过 64）")

    password = payload.get("password")
    if not isinstance(password, str) or not password:
        raise InputValidationError("请填写 SSH 密码")
    if len(password) > 512:
        raise InputValidationError("密码长度超出上限")

    project = str(payload.get("project") or "").strip()
    if len(project) > 60:
        raise InputValidationError("项目名最多 60 个字符")

    return {
        "address": address,
        "port": port,
        "username": username,
        "password": password,
        "project": project,
    }


def run_inspection(payload: dict, settings: Settings) -> tuple[dict, float]:
    """执行一次巡检：SSH 采集 → 生成 report，返回 (report, 耗时秒)。"""
    params = validate_inspection(payload)
    started = time.perf_counter()

    semaphore = _get_semaphore(settings.max_concurrent)
    if not semaphore.acquire(timeout=settings.queue_timeout):
        raise QueueTimeoutError("当前巡检任务已满，请稍后重试")
    try:
        runner = SshRunner(
            host=params["address"],
            port=params["port"],
            username=params["username"],
            password=params["password"],
            connect_timeout=settings.ssh_connect_timeout,
            command_timeout=settings.ssh_command_timeout,
            total_timeout=settings.inspect_total_timeout,
        )
        try:
            runner.connect()
            facts = collect_facts(runner)
        finally:
            runner.close()
    finally:
        semaphore.release()

    duration = time.perf_counter() - started
    report = build_report(
        facts,
        address=params["address"],
        port=params["port"],
        username=params["username"],
        project=params["project"],
        generated_at=datetime.now(CST),
        duration=duration,
    )
    return report, round(duration, 2)
