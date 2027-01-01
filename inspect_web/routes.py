"""
Author: SRover Lee
Date: 2026-12-30
Language: Python
Development Environment: VSCode + Claude Code + LongCat-2.6-Flash-Preview
Description: 路由层：首页、巡检接口、报告页与三种格式下载、健康检查
    1. POST /api/inspect 发起巡检并把结果存入内存 TTL 存储
    2. GET /reports/<rid> 报告页；GET /reports/<rid>/download/<fmt> 下载 html/md/json（PDF 由浏览器打印生成）
    3. 过期或不存在的结果统一返回 404
"""

from __future__ import annotations

import threading
import time
from urllib.parse import quote

from flask import (
    Blueprint,
    current_app,
    jsonify,
    render_template,
    request,
    url_for,
)

from .core.errors import (
    AuthenticationError,
    InputValidationError,
    QueueTimeoutError,
    ReportNotFoundError,
    SshConnectError,
)
from .core.renderers import build_export_stem, report_to_html, report_to_json, report_to_markdown
from .services.inspection_service import run_inspection

bp = Blueprint("main", __name__)

# 下载格式 → MIME（PDF 由浏览器打印生成，不再提供服务端导出）
_MIME = {
    "html": "text/html",
    "md": "text/markdown",
    "json": "application/json",
}

# 巡检接口限流：按客户端 IP 的 60 秒滑动窗口计数
_RATE_WINDOW_SECONDS = 60.0
_rate_lock = threading.Lock()
_rate_hits: dict[str, list[float]] = {}


def _rate_limited(client_ip: str, limit: int) -> bool:
    """按客户端 IP 做 60 秒滑动窗口限流，超过 limit 次/分钟返回 True。"""
    if limit <= 0:
        return False
    now = time.monotonic()
    with _rate_lock:
        hits = [t for t in _rate_hits.get(client_ip, []) if now - t < _RATE_WINDOW_SECONDS]
        if len(hits) >= limit:
            _rate_hits[client_ip] = hits
            return True
        hits.append(now)
        _rate_hits[client_ip] = hits
        return False


def _reset_rate_limit() -> None:
    """清空限流计数（测试用）。"""
    with _rate_lock:
        _rate_hits.clear()


def _settings():
    """取当前应用配置。"""
    return current_app.config["HOSTINSPECT_SETTINGS"]


def _store():
    """取当前应用的内存结果存储。"""
    return current_app.extensions["hostinspect_store"]


def _error_response(code: int, message: str, title: str = "请求出错"):
    """按请求类型返回 JSON 或错误页。"""
    if request.path.startswith("/api/"):
        return jsonify(ok=False, error=message), code
    return render_template("error.html", code=code, title=title, message=message), code


def _load_record(rid: str) -> dict:
    """按结果 ID 取记录，不存在/过期抛 ReportNotFoundError。"""
    record = _store().get(rid)
    if record is None:
        raise ReportNotFoundError("报告不存在或已过期，请重新发起巡检")
    return record


def _attachment(disposition_name: str, content: bytes, mime: str, fmt: str) -> tuple:
    """构造带 RFC 5987 文件名的下载响应。"""
    from flask import Response

    resp = Response(content, mimetype=mime)
    resp.headers["Content-Disposition"] = (
        f"attachment; filename=\"report.{fmt}\"; filename*=UTF-8''{quote(disposition_name)}"
    )
    return resp


@bp.get("/")
def index():
    """首页：巡检表单。"""
    return render_template("index.html", ttl_minutes=_settings().result_ttl_minutes)


@bp.post("/api/inspect")
def inspect():
    """发起巡检：校验输入、SSH 采集、生成报告并存入内存。"""
    client_ip = (request.remote_addr or "unknown")
    if _rate_limited(client_ip, _settings().rate_limit_per_minute):
        return _error_response(429, "请求过于频繁，请 1 分钟后再试", "请求过于频繁")

    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return _error_response(400, "请求格式不正确（需要 JSON 请求体）")

    started = time.perf_counter()
    try:
        report, duration = run_inspection(payload, _settings())
    except InputValidationError as exc:
        return _error_response(400, str(exc), "输入校验失败")
    except AuthenticationError:
        return _error_response(401, "SSH 认证失败：用户名或密码错误", "认证失败")
    except SshConnectError as exc:
        current_app.logger.warning("SSH 连接失败：%s", exc)
        return _error_response(502, "无法连接目标主机，请检查地址、端口与网络可达性", "连接目标主机失败")
    except QueueTimeoutError as exc:
        return _error_response(429, str(exc), "任务已满")
    except Exception:  # noqa: BLE001 - 兜底：记录日志并返回通用错误，不泄露内部细节
        current_app.logger.exception("巡检失败")
        return _error_response(500, "巡检过程中发生未预期的错误，请稍后重试", "巡检失败")

    rid = _store().save(report)
    current_app.logger.info("巡检完成 id=%s", rid)
    report_url = url_for("main.report_page", rid=rid)
    return jsonify(
        ok=True,
        id=rid,
        url=report_url,
        report_url=report_url,
        summary=report["summary"].get("text", ""),
        elapsed=round(time.perf_counter() - started, 2),
        hostname=report["meta"]["hostname"],
        basename=report["meta"]["basename"],
    )


@bp.get("/reports/<rid>")
def report_page(rid: str):
    """报告页：钴蓝风格 HTML，提供 HTML / Markdown / JSON 下载与浏览器打印。"""
    record = _load_record(rid)
    report = record["report"]
    meta = report["meta"]
    title = meta.get("project") or f"{meta.get('hostname', '')}巡检报告"
    ttl_minutes = max(1, round(_store().remaining_seconds(rid) / 60))
    return render_template(
        "report.html",
        report=report,
        rid=rid,
        title=title,
        ttl_minutes=ttl_minutes,
    )


@bp.get("/reports/<rid>/download/<fmt>")
def download(rid: str, fmt: str):
    """下载报告：html / md / json（PDF 由浏览器打印另存）。"""
    if fmt not in _MIME:
        return _error_response(404, f"不支持的下载格式：{fmt}", "格式不存在")
    record = _load_record(rid)
    report = record["report"]

    if fmt == "html":
        content = report_to_html(report).encode("utf-8")
    elif fmt == "md":
        content = report_to_markdown(report).encode("utf-8")
    else:
        content = report_to_json(report).encode("utf-8")

    name = build_export_stem(report, fmt)
    return _attachment(name, content, _MIME[fmt], fmt)


@bp.get("/api/reports/<rid>")
def api_report(rid: str):
    """以 JSON 返回报告内容（供 API 调用方直接获取结构化数据）。"""
    record = _load_record(rid)
    return jsonify(record["report"])


@bp.get("/api/healthz")
@bp.get("/healthz")
def healthz():
    """健康检查。"""
    return jsonify(ok=True, service="hostinspect-web")


@bp.app_errorhandler(ReportNotFoundError)
def report_missing(error):
    """报告不存在或过期：统一返回 404。"""
    return _error_response(404, str(error), "报告不存在")


@bp.app_errorhandler(404)
def not_found(error):
    """404 兜底。"""
    if request.path.startswith("/api/"):
        return jsonify(ok=False, error="接口不存在"), 404
    return render_template("error.html", code=404, title="页面不存在", message="你访问的页面不存在"), 404


@bp.app_errorhandler(413)
def payload_too_large(error):
    """请求体超过上限（MAX_CONTENT_LENGTH）。"""
    return _error_response(413, "请求体过大（上限 64 KB）", "请求体过大")


@bp.app_errorhandler(500)
def server_error(error):
    """500 兜底：返回中文错误页，不泄露内部细节。"""
    return _error_response(500, "服务器内部错误，请稍后重试", "服务器内部错误")
