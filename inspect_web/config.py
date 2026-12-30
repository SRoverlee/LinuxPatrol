"""
Author: SRover Lee
Date: 2026-12-30
Language: Python
Development Environment: VSCode + Claude Code + LongCat-2.6-Flash-Preview
Description: 应用配置：dataclass Settings + 环境变量覆盖（前缀 HOSTINSPECT_）
    1. 路径全部基于 __file__ 推导，避免绝对路径硬编码
    2. 所有阈值/超时/并发/TTL 均可通过环境变量调整
    3. load_settings() 做范围校验，非法配置直接抛中文 ValueError
"""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, field, replace
from pathlib import Path

ENV_PREFIX = "HOSTINSPECT_"
BASE_DIR = Path(__file__).resolve().parent.parent

_TRUE_VALUES = ("1", "true", "yes", "on")


def _env_str(name: str, default: str) -> str:
    """读取字符串环境变量（空串视为未设置）。"""
    value = os.environ.get(ENV_PREFIX + name)
    return value.strip() if value and value.strip() else default


def _env_int(name: str, default: int) -> int:
    """读取整数环境变量，解析失败抛中文 ValueError。"""
    raw = os.environ.get(ENV_PREFIX + name)
    if raw is None or not raw.strip():
        return default
    try:
        return int(raw.strip())
    except ValueError as exc:
        raise ValueError(f"环境变量 {ENV_PREFIX}{name} 必须为整数：{raw!r}") from exc


def _env_float(name: str, default: float) -> float:
    """读取浮点环境变量，解析失败抛中文 ValueError。"""
    raw = os.environ.get(ENV_PREFIX + name)
    if raw is None or not raw.strip():
        return default
    try:
        return float(raw.strip())
    except ValueError as exc:
        raise ValueError(f"环境变量 {ENV_PREFIX}{name} 必须为数字：{raw!r}") from exc


def _env_bool(name: str, default: bool) -> bool:
    """读取布尔环境变量。"""
    raw = os.environ.get(ENV_PREFIX + name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in _TRUE_VALUES


@dataclass(frozen=True)
class Settings:
    """应用配置（不可变）。"""

    host: str = "127.0.0.1"
    port: int = 8090
    debug: bool = False
    secret_key: str = field(default_factory=lambda: secrets.token_hex(32))
    result_ttl_minutes: int = 60
    max_concurrent: int = 2
    ssh_connect_timeout: float = 5.0
    ssh_command_timeout: float = 10.0
    inspect_total_timeout: float = 90.0
    rate_limit_per_minute: int = 10
    queue_timeout: float = 10.0
    max_results: int = 200


def validate_settings(settings: Settings) -> Settings:
    """校验配置取值范围，非法时抛中文 ValueError。"""
    if not 1 <= settings.port <= 65535:
        raise ValueError("port 必须在 1~65535 之间")
    if not 1 <= settings.result_ttl_minutes <= 1440:
        raise ValueError("result_ttl_minutes 必须在 1~1440 之间")
    if not 1 <= settings.max_concurrent <= 8:
        raise ValueError("max_concurrent 必须在 1~8 之间")
    if settings.ssh_connect_timeout <= 0:
        raise ValueError("ssh_connect_timeout 必须大于 0")
    if settings.ssh_command_timeout <= 0:
        raise ValueError("ssh_command_timeout 必须大于 0")
    if settings.inspect_total_timeout < settings.ssh_connect_timeout:
        raise ValueError("inspect_total_timeout 不能小于 ssh_connect_timeout")
    if settings.rate_limit_per_minute < 0:
        raise ValueError("rate_limit_per_minute 不能小于 0")
    if settings.queue_timeout <= 0:
        raise ValueError("queue_timeout 必须大于 0")
    if settings.max_results < 1:
        raise ValueError("max_results 必须大于等于 1")
    return settings


def load_settings() -> Settings:
    """从环境变量加载配置并校验。"""
    settings = Settings(
        host=_env_str("HOST", "127.0.0.1"),
        port=_env_int("PORT", 8090),
        debug=_env_bool("DEBUG", False),
        secret_key=_env_str("SECRET_KEY", ""),
        result_ttl_minutes=_env_int("RESULT_TTL_MINUTES", 60),
        max_concurrent=_env_int("MAX_CONCURRENT", 2),
        ssh_connect_timeout=_env_float("SSH_CONNECT_TIMEOUT", 5.0),
        ssh_command_timeout=_env_float("SSH_COMMAND_TIMEOUT", 10.0),
        inspect_total_timeout=_env_float("INSPECT_TOTAL_TIMEOUT", 90.0),
        rate_limit_per_minute=_env_int("RATE_LIMIT_PER_MINUTE", 10),
        queue_timeout=_env_float("QUEUE_TIMEOUT", 10.0),
        max_results=_env_int("MAX_RESULTS", 200),
    )
    if not settings.secret_key:
        settings = replace(settings, secret_key=secrets.token_hex(32))
    return validate_settings(settings)
