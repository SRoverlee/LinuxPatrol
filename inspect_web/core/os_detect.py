"""
Author: SRover Lee
Date: 2026-12-30
Language: Python
Development Environment: VSCode + Claude Code + LongCat-2.6-Flash-Preview
Description: 发行版族识别：根据 /etc/os-release 与 uname 判定系统族
    1. 解析 os-release 为字典
    2. 区分 rhel / debian / arch / suse / bsd / linux / unknown
    3. 给出族中文标签、包管理器与常用工具降级建议
"""

from __future__ import annotations

from dataclasses import dataclass

# 族 → 中文标签
FAMILY_LABELS = {
    "rhel": "RHEL 系",
    "debian": "Debian 系",
    "arch": "Arch 系",
    "suse": "SUSE 系",
    "bsd": "BSD 系",
    "linux": "Linux（未识别发行版）",
    "unknown": "未知系统",
}

# 各族 ID / ID_LIKE 关键字（精确分词匹配）
_FAMILY_KEYWORDS = {
    "rhel": (
        "rhel", "fedora", "centos", "rocky", "almalinux", "ol", "amzn", "cloudlinux",
        "openeuler", "euleros", "anolis", "kylin", "uos", "opencloudos", "tencentos",
    ),
    "debian": ("debian", "ubuntu", "linuxmint", "kali", "raspbian", "deepin"),
    "arch": ("arch", "manjaro", "endeavouros", "garuda", "artix"),
    "suse": ("suse", "sles", "sled", "opensuse"),
    "bsd": ("freebsd", "openbsd", "netbsd", "dragonfly"),
}


@dataclass(frozen=True)
class OsInfo:
    """目标主机操作系统信息。"""

    family: str
    family_label: str
    pretty: str
    version: str
    kernel: str
    arch: str
    package_manager: str
    package_manager_hint: str


def parse_os_release(text: str) -> dict[str, str]:
    """把 /etc/os-release 文本解析成字典（去掉引号与行尾换行）。"""
    result: dict[str, str] = {}
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        result[key.strip()] = value
    return result


def classify_family(os_release: dict[str, str], uname_s: str = "Linux") -> str:
    """根据 os-release 与 uname -s 输出判定发行版族（ID / ID_LIKE 分词精确匹配）。"""
    tokens: set[str] = set()
    for key in ("ID", "ID_LIKE"):
        value = (os_release.get(key) or "").lower()
        tokens.update(t for t in value.replace(",", " ").split() if t)
    for family, keywords in _FAMILY_KEYWORDS.items():
        if tokens & set(keywords):
            return family
    name = (os_release.get("NAME") or "").lower()
    for family, keywords in _FAMILY_KEYWORDS.items():
        if any(k in name for k in keywords if len(k) >= 4):
            return family
    u = (uname_s or "").lower()
    if "bsd" in u:
        return "bsd"
    if "linux" in u:
        return "linux"
    return "unknown"


def build_os_info(
    os_release: dict[str, str], uname_srm: str, package_manager: str, fallback_name: str = ""
) -> OsInfo:
    """根据 os-release 字典、uname -srm、包管理器名与兜底名组装 OsInfo。"""
    parts = (uname_srm or "").split()
    uname_s = parts[0] if parts else "Linux"
    kernel = parts[1] if len(parts) >= 2 else ""
    arch = parts[2] if len(parts) >= 3 else ""

    family = classify_family(os_release, uname_s)
    pretty = os_release.get("PRETTY_NAME") or os_release.get("NAME") or fallback_name or uname_s
    version = os_release.get("VERSION_ID", "")

    return OsInfo(
        family=family,
        family_label=FAMILY_LABELS.get(family, FAMILY_LABELS["unknown"]),
        pretty=pretty,
        version=version,
        kernel=kernel,
        arch=arch,
        package_manager=package_manager,
        package_manager_hint=_pm_hint(family),
    )


def _pm_hint(family: str) -> str:
    """给出该族常见包管理器说明。"""
    return {
        "rhel": "dnf / yum / rpm",
        "debian": "apt / dpkg",
        "arch": "pacman",
        "suse": "zypper",
        "bsd": "pkg",
    }.get(family, "未识别")
