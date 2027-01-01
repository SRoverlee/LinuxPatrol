"""
Author: SRover Lee
Date: 2026-12-30
Language: Python
Development Environment: VSCode + Claude Code + LongCat-2.6-Flash-Preview
Description: 四叶主机巡检工具 - 应用入口
    1. 读取环境变量配置并创建 Flask 应用
    2. 本地调试直接 run；生产用 waitress-serve 加载 app:app
"""

from inspect_web import create_app
from inspect_web.config import load_settings

settings = load_settings()
app = create_app(settings)

if __name__ == "__main__":
    from inspect_web.cli import main

    raise SystemExit(main(["serve"]))
