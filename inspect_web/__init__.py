"""
Author: SRover Lee
Date: 2026-12-30
Language: Python
Development Environment: VSCode + Claude Code + LongCat-2.6-Flash-Preview
Description: 应用工厂：创建 Flask 应用、注册蓝图、安全响应头与内存存储
    1. create_app(settings) 构建应用，注入配置与 MemoryReportStore
    2. 后台守护线程定时 cleanup，确保过期巡检结果被及时清除
    3. ProxyFix 支持反向代理子路径部署
"""

from __future__ import annotations

import logging
import re
import threading
from pathlib import Path

from flask import Flask
from werkzeug.middleware.proxy_fix import ProxyFix

from .config import Settings, load_settings
from .routes import bp
from .services.store import MemoryReportStore

__version__ = "1.0.0"

_BASE = Path(__file__).resolve().parent
_CLEANUP_INTERVAL = 60.0
# 请求体上限（字节）：巡检表单只有几个短字段，64 KB 足够
MAX_CONTENT_LENGTH = 64 * 1024
# 合法的 X-Forwarded-Prefix：以 / 开头的路径片段，不允许协议相对（//）或含特殊字符
_PREFIX_RE = re.compile(r"^/[A-Za-z0-9_\-/.]*$")


def _sanitize_forwarded_prefix(environ: dict) -> None:
    """校验并净化 X-Forwarded-Prefix，防止注入协议相对 URL（如 //evil.com）。"""
    prefix = environ.get("HTTP_X_FORWARDED_PREFIX", "")
    if prefix and (prefix.startswith("//") or not _PREFIX_RE.match(prefix)):
        environ.pop("HTTP_X_FORWARDED_PREFIX", None)


def _start_cleaner(store: MemoryReportStore) -> None:
    """启动后台守护线程，周期清理过期记录（不阻塞进程退出）。"""
    logger = logging.getLogger(__name__)

    def _loop() -> None:
        while True:
            threading.Event().wait(_CLEANUP_INTERVAL)
            try:
                store.cleanup()
            except Exception:  # noqa: BLE001 - 后台清理失败不影响主流程，但记录日志
                logger.exception("清理过期报告失败")

    threading.Thread(target=_loop, name="hostinspect-cleaner", daemon=True).start()


def create_app(settings: Settings | None = None) -> Flask:
    """创建 Flask 应用。"""
    settings = settings or load_settings()
    app = Flask(
        __name__,
        template_folder=str(_BASE / "templates"),
        static_folder=str(_BASE / "static"),
        static_url_path="/static",
    )
    app.config.update(
        SECRET_KEY=settings.secret_key,
        HOSTINSPECT_SETTINGS=settings,
        MAX_CONTENT_LENGTH=MAX_CONTENT_LENGTH,
    )
    app.json.ensure_ascii = False  # 中文 JSON 直接输出，便于前端展示
    store = MemoryReportStore(settings.result_ttl_minutes, max_records=settings.max_results)
    app.extensions["hostinspect_store"] = store
    _start_cleaner(store)

    app.register_blueprint(bp)

    # 子路径部署：反向代理传递 X-Forwarded-Prefix 时还原真实前缀（先净化非法前缀再交给 ProxyFix）
    proxy_fixed = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)

    def _wsgi(environ, start_response):
        """在 ProxyFix 解析前净化 X-Forwarded-Prefix。"""
        _sanitize_forwarded_prefix(environ)
        return proxy_fixed(environ, start_response)

    app.wsgi_app = _wsgi

    @app.after_request
    def security_headers(response):
        """统一安全响应头；报告与接口响应禁止缓存。"""
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "SAMEORIGIN"
        response.headers["Referrer-Policy"] = "no-referrer"
        path = request_path()
        if path.startswith("/reports/") or path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    return app


def request_path() -> str:
    """当前请求路径（在无请求上下文时返回空串）。"""
    from flask import has_request_context, request

    return request.path if has_request_context() else ""
