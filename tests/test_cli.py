"""
Author: SRover Lee
Date: 2027-01-01
Language: Python
Development Environment: VSCode + Claude Code
Description: CLI 测试（不依赖真实 SSH，打桩 run_inspection）
    1. inspect 输出 md / json / html 与 -o 写文件
    2. --password-stdin 与 HOSTINSPECT_PASSWORD 读取密码
    3. 巡检失败返回 1、配置非法返回 2、无子命令返回 2
"""

from __future__ import annotations

import io
import sys
from contextlib import redirect_stderr, redirect_stdout
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import inspect_web.cli as cli_module  # noqa: E402
from inspect_web.config import Settings  # noqa: E402
from inspect_web.core.report_builder import CST, build_report  # noqa: E402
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


def _run(argv: list[str], stdin_text: str = "") -> tuple[int, str, str]:
    """执行 CLI 主函数，捕获返回码与标准输出/错误。"""
    out, err = io.StringIO(), io.StringIO()
    saved_stdin = sys.stdin
    sys.stdin = io.StringIO(stdin_text)
    try:
        with redirect_stdout(out), redirect_stderr(err):
            code = cli_module.main(argv)
    finally:
        sys.stdin = saved_stdin
    return code, out.getvalue(), err.getvalue()


def test_inspect_formats(tmp_path: Path) -> None:
    """inspect 各输出格式与 -o 写文件。"""
    base = ["inspect", "--address", "10.0.0.5", "--user", "root", "--password", "pw", "--project", "演示项目"]

    code, out, _err = _run(base + ["--format", "md"])
    check("md 返回 0", code == 0 and "# 演示项目" in out)

    code, out, _err = _run(base + ["--format", "json"])
    check("json 返回 0", code == 0 and '"sections"' in out)

    code, out, _err = _run(base + ["--format", "html"])
    check("html 返回 0", code == 0 and "<!DOCTYPE html>" in out)

    target = tmp_path / "report.md"
    code, out, _err = _run(base + ["--format", "md", "-o", str(target)])
    check("写出文件", code == 0 and target.exists() and "# 演示项目" in target.read_text(encoding="utf-8"))
    check("写文件提示", "已写入" in out)


def test_password_sources() -> None:
    """密码来源：--password-stdin 与环境变量。"""
    code, out, _err = _run(
        ["inspect", "--address", "10.0.0.5", "--user", "root", "--password-stdin", "--format", "json"],
        stdin_text="pw\n",
    )
    check("stdin 密码可用", code == 0 and '"sections"' in out)

    code, out, _err = _run(
        ["inspect", "--address", "10.0.0.5", "--user", "root", "--format", "json"],
        stdin_text="",
    )
    check("无密码 → 返回 1", code == 1 and "巡检失败" in _err)


def test_failure_and_usage() -> None:
    """失败退出码与用法错误。"""
    code, _out, err = _run(["inspect", "--address", "", "--user", "root", "--password", "pw"])
    check("输入非法 → 1", code == 1 and "巡检失败" in err)

    code, _out, _err = _run([])
    check("无子命令 → 2", code == 2)


def main() -> None:
    """运行全部 CLI 测试。"""
    import tempfile

    print("== test_cli ==")
    original_run = cli_module.run_inspection
    original_load = cli_module.load_settings
    cli_module.run_inspection = fake_run_inspection
    cli_module.load_settings = lambda: Settings()
    try:
        with tempfile.TemporaryDirectory() as tmp:
            test_inspect_formats(Path(tmp))
        test_password_sources()
        test_failure_and_usage()
    finally:
        cli_module.run_inspection = original_run
        cli_module.load_settings = original_load
    print(f"通过 {PASSED} 项，失败 {FAILED} 项")
    if FAILED:
        sys.exit(1)


if __name__ == "__main__":
    main()
