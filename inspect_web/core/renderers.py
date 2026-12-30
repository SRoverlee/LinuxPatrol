"""
Author: SRover Lee
Date: 2026-12-30
Language: Python
Development Environment: VSCode + Claude Code + LongCat-2.6-Flash-Preview
Description: 报告渲染器：把 report 字典渲染为 HTML / Markdown / JSON 三种格式
    1. report_to_json：结构化数据（含元信息、统计卡、结论、等保审核、16 章）
    2. report_to_markdown：16 章纯文本，便于归档与检索
    3. report_to_html：单文件自包含 HTML（内联钴蓝样式），用于下载
"""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

TEMPLATES_DIR = Path(__file__).resolve().parent.parent / "templates"
CSS_DIR = Path(__file__).resolve().parent.parent / "static" / "css"

_ENV: Environment | None = None


def _env() -> Environment:
    """惰性构造 Jinja 环境（自动转义 HTML）。"""
    global _ENV
    if _ENV is None:
        _ENV = Environment(
            loader=FileSystemLoader(str(TEMPLATES_DIR)),
            autoescape=select_autoescape(["html", "xml"]),
            trim_blocks=True,
            lstrip_blocks=True,
        )
    return _ENV


def _read_css() -> str:
    """读取钴蓝基础样式与页面专用样式，用于内联到独立 HTML。"""
    parts = []
    for name in ("cobalt.css", "app.css"):
        path = CSS_DIR / name
        if path.exists():
            parts.append(path.read_text(encoding="utf-8"))
    return "\n".join(parts)


# ---------------------------------------------------------------------------
# JSON
# ---------------------------------------------------------------------------


def report_to_json(report: dict) -> str:
    """输出结构化 JSON（UTF-8、缩进 2）。"""
    return json.dumps(report, ensure_ascii=False, indent=2)


# ---------------------------------------------------------------------------
# Markdown
# ---------------------------------------------------------------------------


def _md_escape(text: object) -> str:
    """转义 Markdown 表格中的竖线与换行。"""
    return str(text).replace("|", "\\|").replace("\n", " ")


def _md_inline(text: object) -> str:
    """把多行文本压成单行（用于 kv / note / list，避免破坏文档结构）。"""
    return " ".join(str(text).splitlines())


def _md_fence(text: str) -> str:
    """返回比文本内最长反引号串更长的围栏（防 ``` 提前闭合）。"""
    longest = 0
    run = 0
    for ch in text:
        if ch == "`":
            run += 1
            longest = max(longest, run)
        else:
            run = 0
    return "`" * max(3, longest + 1)


def _md_table(head: list[str], rows: list[list[object]]) -> list[str]:
    """渲染 Markdown 表格。"""
    lines = ["| " + " | ".join(_md_escape(h) for h in head) + " |"]
    lines.append("| " + " | ".join("---" for _ in head) + " |")
    for row in rows:
        cells = [_md_escape(c) for c in row]
        cells += [""] * (len(head) - len(cells))
        lines.append("| " + " | ".join(cells[: len(head)]) + " |")
    return lines


def _md_block(block: dict) -> list[str]:
    """渲染单个内容块。"""
    kind = block.get("type")
    if kind == "kv":
        return [f"- **{_md_inline(k)}**：{_md_inline(v)}" for k, v in block.get("items", [])]
    if kind == "table":
        return _md_table(block.get("head", []), block.get("rows", []))
    if kind == "note":
        return [f"> {_md_inline(block.get('text', ''))}"]
    if kind == "pre":
        text = str(block.get("text", ""))
        fence = _md_fence(text)
        return [f"{fence}text", text, fence]
    if kind == "list":
        return [f"- {_md_inline(item)}" for item in block.get("items", [])]
    if kind == "conclusions":
        rows = [
            [f"{item.get('label', '')}", item.get("title", ""), item.get("detail", ""), item.get("advice", "")]
            for item in block.get("items", [])
        ]
        return _md_table(["级别", "结论", "说明", "建议"], rows)
    return []


def report_to_markdown(report: dict) -> str:
    """把 report 渲染为 Markdown 文本。"""
    meta = report.get("meta") or {}
    lines: list[str] = []
    title = meta.get("project") or f"{meta.get('hostname', '')}巡检报告"
    lines.append(f"# {title}")
    lines.append("")
    lines.append(f"> {report.get('summary', {}).get('text', '')}")
    lines.append("")
    lines.append(f"- 生成时间：{meta.get('generated_at', '')}")
    lines.append(f"- 主机名：{meta.get('hostname', '')}")
    lines.append(f"- 地址：{meta.get('address', '')}:{meta.get('port', '')}")
    lines.append(f"- 系统：{meta.get('distro', '')}")
    lines.append(f"- 报告文件：{meta.get('basename', '')}")
    lines.append("")

    stats = report.get("stats") or []
    if stats:
        lines.append("## 概览")
        lines.append("")
        lines.extend(
            _md_table(
                ["指标", "值", "说明"],
                [[s.get("k", ""), s.get("v", ""), s.get("sub", "")] for s in stats],
            )
        )
        lines.append("")

    for sec in report.get("sections", []):
        lines.append(f"## {sec.get('num')}. {sec.get('title', '')}")
        lines.append("")
        for block in sec.get("blocks", []):
            lines.extend(_md_block(block))
            lines.append("")
    return "\n".join(lines).rstrip() + "\n"


# ---------------------------------------------------------------------------
# HTML（单文件自包含）
# ---------------------------------------------------------------------------


def report_to_html(report: dict) -> str:
    """渲染单文件自包含 HTML（内联 CSS，用于下载/离线归档）。"""
    template = _env().get_template("report_standalone.html")
    meta = report.get("meta") or {}
    title = meta.get("project") or f"{meta.get('hostname', '')}巡检报告"
    return template.render(report=report, css=_read_css(), title=title)


def build_export_stem(report: dict, fmt: str) -> str:
    """生成下载文件名（带扩展名）。"""
    meta = report.get("meta") or {}
    return f"{meta.get('basename') or '巡检报告'}.{fmt}"


def now_cst() -> datetime:
    """当前时间（Asia/Shanghai）。"""
    from datetime import timedelta, timezone

    return datetime.now(timezone(timedelta(hours=8)))
