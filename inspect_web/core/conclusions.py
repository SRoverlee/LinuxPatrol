"""
Author: SRover Lee
Date: 2026-12-30
Language: Python
Development Environment: VSCode + Claude Code + LongCat-2.6-Flash-Preview
Description: 巡检结论规则引擎：根据采集 facts 生成结论与建议（不调用 LLM）
    1. 覆盖防火墙、fail2ban、SSH 配置、资源使用率、失败服务、备份、证书等规则
    2. 每条结论含级别（high/mid/low）、标题、说明与建议
    3. 纯函数，便于单元测试
"""

from __future__ import annotations

from datetime import datetime, timezone

LEVEL_LABELS = {"high": "高", "mid": "中", "low": "低"}


def evaluate(facts: dict) -> list[dict]:
    """按规则评估 facts，返回结论列表 [{level, title, detail, advice}]。"""
    items: list[dict] = []
    items.extend(_check_firewall(facts))
    items.extend(_check_fail2ban(facts))
    items.extend(_check_sshd(facts))
    items.extend(_check_resources(facts))
    items.extend(_check_failed_units(facts))
    items.extend(_check_backup(facts))
    items.extend(_check_certs(facts))
    items.extend(_check_privilege(facts))
    items.extend(_check_swap(facts))
    return items


def summarize(conclusions: list[dict]) -> dict:
    """统计各等级数量，生成一句话摘要。"""
    counts = {"high": 0, "mid": 0, "low": 0}
    for item in conclusions or []:
        level = item.get("level", "low")
        counts[level] = counts.get(level, 0) + 1
    total = sum(counts.values())
    if total == 0:
        text = "本次巡检未发现明显风险项。"
    else:
        parts = [f"{LEVEL_LABELS[k]} {counts[k]}" for k in ("high", "mid", "low") if counts[k]]
        text = f"本次巡检共发现 {total} 项待关注事项：" + " · ".join(parts) + "。"
    return {"total": total, "counts": counts, "text": text}


# ---------------------------------------------------------------------------
# 单项规则
# ---------------------------------------------------------------------------


def _add(items: list[dict], level: str, title: str, detail: str, advice: str) -> None:
    """添加一条结论。"""
    items.append({"level": level, "title": title, "detail": detail, "advice": advice})


def _check_firewall(facts: dict) -> list[dict]:
    """防火墙未启用。"""
    fw = facts.get("firewall") or {}
    if fw.get("active"):
        return []
    return [
        {
            "level": "mid",
            "title": "未启用主机防火墙",
            "detail": "未检测到生效的防火墙（ufw / firewalld / iptables / nft）。",
            "advice": "建议启用 ufw 或 firewalld，仅放行必需端口。",
        }
    ]


def _check_fail2ban(facts: dict) -> list[dict]:
    """fail2ban 未运行。"""
    state = (facts.get("fail2ban") or "").strip().lower()
    if state == "active":
        return []
    return [
        {
            "level": "mid",
            "title": "未启用 SSH 暴力破解防护",
            "detail": f"fail2ban 状态为 {state or '未检测'}。",
            "advice": "建议安装并启用 fail2ban，保护 SSH 登录。",
        }
    ]


def _check_sshd(facts: dict) -> list[dict]:
    """SSH 默认端口 + 允许密码登录。"""
    sshd = facts.get("sshd") or {}
    port = (sshd.get("port") or "").strip()
    password_auth = (sshd.get("passwordauthentication") or "").strip().lower()
    if port == "22" and password_auth == "yes":
        return [
            {
                "level": "mid",
                "title": "SSH 使用默认端口并允许密码登录",
                "detail": "sshd 端口为 22，PasswordAuthentication 为 yes。",
                "advice": "建议改用密钥登录、关闭密码登录，并将端口改为非常用端口。",
            }
        ]
    return []


def _check_resources(facts: dict) -> list[dict]:
    """内存 / 磁盘使用率阈值。"""
    items: list[dict] = []
    mem = facts.get("mem") or {}
    total = mem.get("total_mb") or 0
    used = mem.get("used_mb") or 0
    if total and used / total > 0.8:
        pct = round(used / total * 100)
        items.append(
            {
                "level": "high",
                "title": "内存使用率偏高",
                "detail": f"已用 {used} MiB / 共 {total} MiB（{pct}%）。",
                "advice": "请排查占用内存的进程，必要时扩容或调整配置。",
            }
        )
    for disk in facts.get("disks") or []:
        if disk.get("mount") != "/":
            continue
        pct = disk.get("use_pct") or 0
        if pct > 85:
            items.append(
                {
                    "level": "high",
                    "title": "根分区磁盘使用率偏高",
                    "detail": f"/ 已用 {disk.get('used')} / {disk.get('size')}（{pct}%）。",
                    "advice": "请清理大文件或日志，必要时扩容磁盘。",
                }
            )
    return items


def _check_failed_units(facts: dict) -> list[dict]:
    """存在 failed 的 systemd 单元。"""
    failed = facts.get("services_failed") or []
    if not failed:
        return []
    return [
        {
            "level": "mid",
            "title": "存在失败的 systemd 单元",
            "detail": "失败单元：" + "、".join(failed[:5]),
            "advice": "请执行 systemctl status <unit> 并查看日志排查原因。",
        }
    ]


def _check_backup(facts: dict) -> list[dict]:
    """未发现定时备份。"""
    backups = facts.get("backups") or []
    timers = (facts.get("timers") or "").lower()
    if backups or "backup" in timers:
        return []
    return [
        {
            "level": "low",
            "title": "未发现定时备份",
            "detail": "未找到备份目录（/opt/backups）或备份相关定时器。",
            "advice": "建议为业务数据配置定时备份与异地留存。",
        }
    ]


def _check_certs(facts: dict) -> list[dict]:
    """TLS 证书 30 天内到期。"""
    items: list[dict] = []
    now = datetime.now(timezone.utc)
    for cert in facts.get("certs") or []:
        remain = _days_until(cert.get("not_after", ""), now)
        if remain is None:
            continue
        if remain < 0:
            items.append(
                {
                    "level": "high",
                    "title": "TLS 证书已过期",
                    "detail": f"{cert.get('path')}（{cert.get('not_after')}）。",
                    "advice": "请立即更新证书并重载 Nginx。",
                }
            )
        elif remain < 30:
            items.append(
                {
                    "level": "mid",
                    "title": "TLS 证书即将过期",
                    "detail": f"{cert.get('path')} 剩余 {remain} 天（{cert.get('not_after')}）。",
                    "advice": "请提前续期证书。",
                }
            )
    return items


def _check_privilege(facts: dict) -> list[dict]:
    """无 sudo 权限，部分项可能未采集。"""
    if facts.get("has_sudo"):
        return []
    return [
        {
            "level": "low",
            "title": "当前账号未获得 sudo 权限",
            "detail": "部分需要提权的巡检项（防火墙、sshd 生效配置等）可能未采集。",
            "advice": "如需完整巡检，请使用具备 sudo 权限的账号。",
        }
    ]


def _check_swap(facts: dict) -> list[dict]:
    """未配置 swap。"""
    mem = facts.get("mem") or {}
    if mem.get("swap_total_mb", 0) > 0:
        return []
    return [
        {
            "level": "low",
            "title": "未配置交换分区（Swap）",
            "detail": "Swap 总量为 0。",
            "advice": "内存紧张时可能触发 OOM，建议按需配置 Swap。",
        }
    ]


def _days_until(text: str, now: datetime) -> int | None:
    """解析 openssl 的 notAfter 文本并返回剩余天数。"""
    raw = (text or "").strip()
    if not raw:
        return None
    for fmt in ("%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y"):
        try:
            dt = datetime.strptime(raw, fmt).replace(tzinfo=timezone.utc)
            return int((dt - now).total_seconds() // 86400)
        except ValueError:
            continue
    return None
