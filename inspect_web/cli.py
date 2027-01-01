"""
Author: SRover Lee
Date: 2027-01-01
Language: Python
Development Environment: VSCode + Claude Code
Description: 命令行入口（python -m inspect_web inspect / serve）
    1. inspect：命令行直接 SSH 巡检并输出 html / md / json 报告
    2. serve：启动 Web 服务（waitress，与 app.py 等价）
"""

from __future__ import annotations

import argparse
import os
import sys

from .config import load_settings
from .core.errors import InspectionError
from .core.renderers import report_to_html, report_to_json, report_to_markdown
from .services.inspection_service import run_inspection

EXIT_OK = 0
EXIT_FAIL = 1
EXIT_USAGE = 2


def _build_parser() -> argparse.ArgumentParser:
    """构造命令行参数解析器。"""
    parser = argparse.ArgumentParser(prog="hostinspect", description="四叶主机巡检工具（命令行）")
    sub = parser.add_subparsers(dest="command")

    p = sub.add_parser("inspect", help="巡检一台主机并输出报告")
    p.add_argument("--address", required=True, help="目标主机 IP 地址或主机名")
    p.add_argument("--port", type=int, default=22, help="SSH 端口（默认 22）")
    p.add_argument("--user", dest="username", required=True, help="SSH 用户名")
    p.add_argument("--password", default=None, help="SSH 密码（不推荐写在命令行）")
    p.add_argument("--password-stdin", action="store_true", help="从标准输入读取密码")
    p.add_argument("--project", default="", help="项目名（用于报告标题与文件名）")
    p.add_argument("--format", dest="fmt", choices=["html", "md", "json"], default="md", help="输出格式")
    p.add_argument("-o", "--output", default=None, help="输出文件路径（缺省输出到标准输出）")

    s = sub.add_parser("serve", help="启动 Web 服务")
    s.add_argument("--host", default=None, help="监听地址（默认取配置）")
    s.add_argument("--port", type=int, default=None, help="监听端口（默认取配置）")
    return parser


def _read_password(args: argparse.Namespace) -> str:
    """按 --password / --password-stdin / HOSTINSPECT_PASSWORD 顺序获取密码。"""
    if args.password:
        return args.password
    if args.password_stdin:
        return sys.stdin.readline().rstrip("\r\n")
    return os.environ.get("HOSTINSPECT_PASSWORD", "")


def _cmd_inspect(args: argparse.Namespace) -> int:
    """执行命令行巡检并输出报告，返回退出码。"""
    payload: dict = {
        "address": args.address,
        "port": args.port,
        "username": args.username,
        "password": _read_password(args),
        "project": args.project,
    }
    try:
        settings = load_settings()
    except ValueError as exc:
        print(f"配置校验失败：{exc}", file=sys.stderr)
        return EXIT_USAGE
    try:
        report, _elapsed = run_inspection(payload, settings)
    except InspectionError as exc:
        print(f"巡检失败：{exc}", file=sys.stderr)
        return EXIT_FAIL
    if args.fmt == "html":
        body = report_to_html(report)
    elif args.fmt == "json":
        body = report_to_json(report)
    else:
        body = report_to_markdown(report)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(body)
        print(f"已写入 {args.output}")
    else:
        sys.stdout.write(body)
    return EXIT_OK


def _cmd_serve(args: argparse.Namespace) -> int:
    """启动 Web 服务（waitress），返回退出码。"""
    from . import create_app

    try:
        settings = load_settings()
    except ValueError as exc:
        print(f"配置校验失败：{exc}", file=sys.stderr)
        return EXIT_USAGE
    host = args.host or settings.host
    port = args.port or settings.port
    app = create_app(settings)
    if settings.debug:
        # 调试模式：使用 Flask 内置开发服务器（HOSTINSPECT_DEBUG=1 时生效）
        app.run(host=host, port=port, debug=True)
        return EXIT_OK
    try:
        from waitress import serve
    except ImportError:
        print("未安装 waitress，无法启动 Web 服务", file=sys.stderr)
        return EXIT_FAIL
    serve(app, host=host, port=port, threads=4)
    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    """命令行主函数。"""
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command == "inspect":
        return _cmd_inspect(args)
    if args.command == "serve":
        return _cmd_serve(args)
    parser.print_help()
    return EXIT_USAGE
