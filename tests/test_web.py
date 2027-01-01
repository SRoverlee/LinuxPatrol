"""
Author: SRover Lee
Date: 2026-12-30
Language: Python
Development Environment: VSCode + Claude Code + LongCat-2.6-Flash-Preview
Description: Web 层测试（脚本式，使用 Flask test_client，不依赖真实 SSH）
    1. 首页 / 健康检查 / 安全响应头
    2. /api/inspect 输入校验与成功链路
    3. 报告页与 html / md / json 下载、打印按钮、过期 404、非法格式 404
"""

from __future__ import annotations

import sys
import time
from datetime import datetime
from pathlib import Path
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from inspect_web import create_app  # noqa: E402
from inspect_web.config import Settings  # noqa: E402
from inspect_web.core.errors import AuthenticationError, QueueTimeoutError  # noqa: E402
from inspect_web.core.report_builder import CST, build_report  # noqa: E402
import inspect_web.routes as routes_module  # noqa: E402
from inspect_web.services.inspection_service import validate_inspection  # noqa: E402
from tests.test_core import sample_facts  # noqa: E402

PASSED = 0
FAILED = 0


def check(name: str, condition: bool) -> None:
    """断言并累计通过/失败数量。"""
    global PASSED, FAILED
    if condition:
        PASSED += 1
    else:
        FAILED += 1
        print(f"  FAIL: {name}")


def make_app(ttl_minutes: int = 60):
    """创建测试用 Flask 应用。"""
    settings = Settings(result_ttl_minutes=ttl_minutes, debug=False)
    app = create_app(settings)
    app.config.update(TESTING=True)
    return app


def fake_run_inspection(payload: dict, settings) -> tuple[dict, float]:
    """伪造巡检结果（先走真实输入校验），避免测试时真正 SSH 连接。"""
    params = validate_inspection(payload)
    report = build_report(
        sample_facts(),
        address=params["address"],
        port=params["port"],
        username=params["username"],
        project=params["project"],
        generated_at=datetime(2026, 12, 30, 10, 30, 0, tzinfo=CST),
        duration=0.25,
    )
    return report, 0.25


def test_pages(client) -> None:
    """首页与健康检查。"""
    resp = client.get("/")
    body = resp.get_data(as_text=True)
    check("首页 200", resp.status_code == 200)
    check("标题为四叶主机巡检工具", "四叶主机巡检工具" in body and "<title>" in body)
    check("首页含钴蓝 token 链接", "cobalt.css" in body)

    hz = client.get("/healthz")
    check("healthz", hz.status_code == 200 and hz.get_json().get("ok") is True)
    ahz = client.get("/api/healthz")
    check("api healthz", ahz.status_code == 200 and ahz.get_json().get("service") == "hostinspect-web")

    r404 = client.get("/no-such-page")
    check("未知页面 404", r404.status_code == 404)


def test_headers(client) -> None:
    """安全响应头。"""
    resp = client.get("/")
    check("nosniff", resp.headers.get("X-Content-Type-Options") == "nosniff")
    check("SAMEORIGIN", resp.headers.get("X-Frame-Options") == "SAMEORIGIN")
    check("no-referrer", resp.headers.get("Referrer-Policy") == "no-referrer")


def test_api_validation(client) -> None:
    """接口输入校验。"""
    r = client.post("/api/inspect", data="not json", content_type="text/plain")
    check("非 JSON → 400", r.status_code == 400 and r.get_json().get("ok") is False)

    r = client.post("/api/inspect", json={"address": "", "username": "u", "password": "p"})
    check("空地址 → 400 中文提示", r.status_code == 400 and "地址" in r.get_json().get("error", ""))

    r = client.post("/api/inspect", json={"address": "9.9.9.9", "username": "u", "password": ""})
    check("空密码 → 400", r.status_code == 400 and "密码" in r.get_json().get("error", ""))

    r = client.post("/api/inspect", json={"address": "9.9.9.9", "port": 0, "username": "u", "password": "p"})
    check("端口非法 → 400", r.status_code == 400)

    check("错误响应无缓存", r.headers.get("Cache-Control") == "no-store")


def test_inspect_flow(client) -> None:
    """巡检成功链路：接口 → 报告页 → 下载。"""
    resp = client.post(
        "/api/inspect",
        json={"address": "10.0.0.5", "port": 22, "username": "root", "password": "pw", "project": "演示项目"},
    )
    data = resp.get_json()
    check("inspect 200", resp.status_code == 200 and data.get("ok") is True)
    check("返回 url", data.get("url", "").startswith("/reports/"))
    check("返回 report_url", data.get("report_url") == data.get("url"))
    check("返回 summary", isinstance(data.get("summary"), str) and len(data.get("summary", "")) > 0)
    rid = data.get("id", "")

    api_rpt = client.get(f"/api/reports/{rid}")
    check("API 报告 JSON 200", api_rpt.status_code == 200 and len(api_rpt.get_json().get("sections", [])) == 16)
    check("API 报告无缓存", api_rpt.headers.get("Cache-Control") == "no-store")

    page = client.get(f"/reports/{rid}")
    body = page.get_data(as_text=True)
    check("报告页 200", page.status_code == 200)
    check("报告页含项目名标题", "演示项目" in body)
    check("报告页含 16 章", body.count('class="card sec"') == 16)
    check("报告页含打印按钮", 'id="printBtn"' in body and "window.print()" in body)
    check("报告页无钴蓝风格字样", "钴蓝风格" not in body)
    check("报告页无「项目：」", "项目：" not in body)
    check("报告页无缓存", page.headers.get("Cache-Control") == "no-store")

    dl = client.get(f"/reports/{rid}/download/html")
    check("HTML 下载 200", dl.status_code == 200 and b"<!DOCTYPE html>" in dl.data)
    check("HTML 文件名", "演示项目-20261230-103000" in unquote(dl.headers.get("Content-Disposition", "")))

    md = client.get(f"/reports/{rid}/download/md")
    check("MD 下载 200", md.status_code == 200 and "# 演示项目" in md.get_data(as_text=True))

    js = client.get(f"/reports/{rid}/download/json")
    check("JSON 下载 200", js.status_code == 200 and '"sections"' in js.get_data(as_text=True))

    bad = client.get(f"/reports/{rid}/download/xml")
    check("非法格式 404", bad.status_code == 404)

    pdf = client.get(f"/reports/{rid}/download/pdf")
    check("PDF 下载已下线 404", pdf.status_code == 404)

    missing = client.get("/reports/" + "0" * 32)
    check("不存在结果 404", missing.status_code == 404)


def test_expiry() -> None:
    """结果过期后不可访问。"""
    app = make_app(ttl_minutes=1)
    client = app.test_client()
    resp = client.post(
        "/api/inspect",
        json={"address": "10.0.0.5", "port": 22, "username": "root", "password": "pw"},
    )
    rid = resp.get_json()["id"]
    store = app.extensions["hostinspect_store"]
    store._records[rid]["expires"] = time.time() - 1

    check("过期报告页 404", client.get(f"/reports/{rid}").status_code == 404)
    check("过期下载 404", client.get(f"/reports/{rid}/download/html").status_code == 404)
    check("过期记录被清除", store.count() == 0)


def test_p0_hardening() -> None:
    """P0 安全加固：请求体上限、前缀注入、限流、认证失败状态码。"""
    app = make_app()
    client = app.test_client()

    # 请求体超限 → 413
    big = '{"address":"10.0.0.5","username":"u","password":"p","project":"' + "x" * (70 * 1024) + '"}'
    resp = client.post("/api/inspect", data=big, content_type="application/json")
    check("超大请求体 413", resp.status_code == 413)

    # 非法 X-Forwarded-Prefix（协议相对 URL）被丢弃，不得注入静态资源地址
    body = client.get("/", headers={"X-Forwarded-Prefix": "//evil.example.com"}).get_data(as_text=True)
    check("前缀注入被净化", "evil.example.com" not in body)
    ok_body = client.get("/", headers={"X-Forwarded-Prefix": "/LinuxPatrol"}).get_data(as_text=True)
    check("合法前缀仍生效", "/LinuxPatrol/static/" in ok_body)

    # 限流：默认 10 次/分钟，第 11 次返回 429
    routes_module._reset_rate_limit()
    codes = []
    for _ in range(11):
        r = client.post("/api/inspect", json={"address": "", "username": "u", "password": "p"})
        codes.append(r.status_code)
    check("第 11 次被限流 429", codes[-1] == 429 and codes[0] == 400)

    # 认证失败 → 401；连接失败 → 502 固定文案
    original = routes_module.run_inspection

    def _auth_fail(payload, settings):
        raise AuthenticationError("SSH 认证失败：用户名或密码错误")

    routes_module.run_inspection = _auth_fail
    routes_module._reset_rate_limit()
    r = client.post("/api/inspect", json={"address": "10.0.0.5", "username": "u", "password": "p"})
    check("认证失败 401", r.status_code == 401)

    # 并发已满排队超时 → 429
    def _busy(payload, settings):
        raise QueueTimeoutError("当前巡检任务已满，请稍后重试")

    routes_module.run_inspection = _busy
    routes_module._reset_rate_limit()
    r = client.post("/api/inspect", json={"address": "10.0.0.5", "username": "u", "password": "p"})
    check("排队超时 429", r.status_code == 429)
    routes_module.run_inspection = original


def main() -> None:
    """运行全部 Web 测试。"""
    print("== test_web ==")
    original = routes_module.run_inspection
    routes_module.run_inspection = fake_run_inspection
    try:
        app = make_app()
        client = app.test_client()
        test_pages(client)
        test_headers(client)
        test_api_validation(client)
        test_inspect_flow(client)
        test_expiry()
        test_p0_hardening()
    finally:
        routes_module.run_inspection = original
    print(f"通过 {PASSED} 项，失败 {FAILED} 项")
    if FAILED:
        sys.exit(1)


if __name__ == "__main__":
    main()
