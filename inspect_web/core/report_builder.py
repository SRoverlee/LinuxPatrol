"""
Author: SRover Lee
Date: 2026-12-30
Language: Python
Development Environment: VSCode + Claude Code + LongCat-2.6-Flash-Preview
Description: 巡检报告模型：把 facts 组装成 16 章可渲染的 report 字典
    1. 生成元信息、概览统计卡、结论摘要
    2. 16 章章节块（kv / table / note / pre / list / conclusions）
    3. 同一份 report 供 HTML / Markdown / JSON 三种格式渲染
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from functools import partial

from . import conclusions as conclusion_rules
from . import dengbao

# 16 章标题（固定顺序）
SECTION_TITLES = [
    "主机与身份",
    "操作系统与时间",
    "硬件资源",
    "软件运行时",
    "开发环境",
    "应用环境变量",
    "网络环境",
    "容器与虚拟化",
    "Nginx 与 TLS",
    "数据库",
    "已部署服务",
    "端口总览",
    "定时任务与备份",
    "安全现状",
    "等保三级 2.0 合规审核",
    "巡检结论与建议",
]

# 章节序号块轮转的 10 色
SECTION_COLORS = [
    "--icon-blue",
    "--icon-purple",
    "--icon-green",
    "--icon-orange",
    "--icon-cyan",
    "--icon-pink",
    "--icon-indigo",
    "--icon-teal",
    "--icon-rose",
    "--icon-yellow",
]

# 时区：Asia/Shanghai（CST，UTC+8）
CST = timezone(timedelta(hours=8))

_EMPTY = "未检测"


# ---------------------------------------------------------------------------
# 格式化工具
# ---------------------------------------------------------------------------


def fmt_uptime(seconds) -> str:
    """把秒数格式化成「X 天 Y 小时」。"""
    if not seconds:
        return _EMPTY
    total = int(seconds)
    days, rem = divmod(total, 86400)
    hours, rem = divmod(rem, 3600)
    minutes = rem // 60
    if days:
        return f"{days} 天 {hours} 小时"
    if hours:
        return f"{hours} 小时 {minutes} 分"
    return f"{minutes} 分钟"


def _gib(mb) -> str:
    """MiB → GiB 字符串（保留 1 位小数）。"""
    try:
        return f"{float(mb) / 1024:.1f} GiB"
    except (TypeError, ValueError):
        return _EMPTY


def _kv(items: list[tuple[str, object]]) -> dict:
    """构造键值块（值统一转字符串）。"""
    return {"type": "kv", "items": [[str(k), _text(v)] for k, v in items]}


def _table(head: list[str], rows: list[list[object]]) -> dict:
    """构造表格块。"""
    return {
        "type": "table",
        "head": head,
        "rows": [[_text(c) for c in row] for row in rows],
    }


def _note(text: str, level: str = "") -> dict:
    """构造提示块（level 可为 "" / warn / danger）。"""
    return {"type": "note", "level": level, "text": text}


def _pre(text: str) -> dict:
    """构造等宽文本块。"""
    return {"type": "pre", "text": text}


def _list(items: list[str]) -> dict:
    """构造列表块。"""
    return {"type": "list", "items": [_text(x) for x in items]}


def _text(value) -> str:
    """把任意值转成展示文本，空值显示「未检测」。"""
    if value is None:
        return _EMPTY
    if isinstance(value, (list, tuple)):
        return "、".join(_text(v) for v in value) if value else _EMPTY
    text = str(value).strip()
    return text if text else _EMPTY


# ---------------------------------------------------------------------------
# 总入口
# ---------------------------------------------------------------------------


def build_report(
    facts: dict,
    *,
    address: str,
    port: int,
    username: str,
    project: str,
    generated_at: datetime,
    duration: float,
) -> dict:
    """把 facts 组装为完整 report 字典。"""
    conclusions = conclusion_rules.evaluate(facts)
    summary = conclusion_rules.summarize(conclusions)
    dengbao_items = dengbao.evaluate(facts)
    dengbao_summary = dengbao.summarize(dengbao_items)
    summary["text"] = (summary.get("text") or "") + dengbao.summary_sentence(dengbao_summary)
    hostname = facts.get("hostname") or address
    basename = build_basename(project, hostname, generated_at)

    meta = {
        "app_name": "四叶主机巡检工具",
        "project": project or "",
        "hostname": hostname,
        "address": address,
        "port": port,
        "username": username,
        "generated_at": generated_at.strftime("%Y-%m-%d %H:%M:%S"),
        "generated_at_iso": generated_at.isoformat(timespec="seconds"),
        "basename": basename,
        "family_label": (facts.get("os") or {}).get("family_label", ""),
        "distro": (facts.get("os") or {}).get("pretty", ""),
        "duration_seconds": round(duration, 2),
        "sudo": bool(facts.get("has_sudo")),
    }

    sections: list[dict] = []
    builders = [
        _section_host,
        _section_os,
        _section_hardware,
        _section_runtime,
        _section_devenv,
        _section_env,
        _section_network,
        _section_container,
        _section_nginx,
        _section_database,
        _section_services,
        _section_ports,
        _section_schedule,
        _section_security,
        partial(_section_dengbao, items=dengbao_items),
        _section_conclusions,
    ]
    for index, builder in enumerate(builders, start=1):
        blocks = builder(facts, conclusions)
        sections.append(
            {
                "id": f"s{index}",
                "num": index,
                "title": SECTION_TITLES[index - 1],
                "color": SECTION_COLORS[(index - 1) % len(SECTION_COLORS)],
                "blocks": blocks,
            }
        )

    report = {
        "meta": meta,
        "stats": _build_stats(facts, conclusions),
        "hero_chips": _build_chips(facts),
        "summary": summary,
        "conclusions": conclusions,
        "dengbao": {
            "standard": dengbao.STANDARD,
            "total": dengbao_summary["total"],
            "counts": dengbao_summary["counts"],
            "rate": dengbao_summary["rate"],
            "high_risk": dengbao_summary["high_risk"],
            "items": dengbao_items,
        },
        "sections": sections,
    }
    return report


def build_basename(project: str, hostname: str, generated_at: datetime) -> str:
    """生成报告基本名（不含扩展名，各下载格式共用）。"""
    stamp = generated_at.strftime("%Y%m%d-%H%M%S")
    clean_project = _sanitize(project)
    if clean_project:
        return f"{clean_project}-{stamp}"
    clean_host = _sanitize(hostname) or "host"
    return f"{clean_host}巡检报告-{stamp}"


def _sanitize(text: str) -> str:
    """去掉文件名非法字符（斜杠、冒号、星号、问号、引号、尖括号、竖线）与控制字符。"""
    cleaned = []
    for ch in (text or "").strip():
        if ch in '/\\:*?"<>|' or ord(ch) < 32:
            continue
        cleaned.append(ch)
    return "".join(cleaned).strip()[:80]


# ---------------------------------------------------------------------------
# 概览
# ---------------------------------------------------------------------------


def _build_stats(facts: dict, conclusions: list[dict] | None = None) -> list[dict]:
    """生成顶部概览统计卡（6 格：系统 / CPU·内存 / 磁盘 / 负载 / 服务 / 风险）。"""
    os_info = facts.get("os") or {}
    mem = facts.get("mem") or {}
    disk = _root_disk(facts)
    nproc = facts.get("nproc")
    cpu_text = f"{nproc} 核" if nproc else _EMPTY
    mem_text = _gib(mem.get("total_mb")) if mem.get("total_mb") else _EMPTY
    disk_pct = disk.get("use_pct")
    disk_text = f"{disk_pct}%" if disk_pct is not None else _EMPTY
    disk_sub = f"{disk.get('used', '')} / {disk.get('size', '')}".strip(" /")
    load = (facts.get("load") or "").split()
    load_main = load[0] if load else _EMPTY
    load_sub = " ".join(load[1:3]) if len(load) > 1 else ""
    summary = conclusion_rules.summarize(conclusions or [])
    counts = summary.get("counts") or {}
    risk_sub = f"高 {counts.get('high', 0)} · 中 {counts.get('mid', 0)} · 低 {counts.get('low', 0)}"
    return [
        {"k": "操作系统", "v": _text(os_info.get("pretty")), "sub": os_info.get("family_label", "")},
        {"k": "CPU · 内存", "v": cpu_text, "sub": mem_text},
        {"k": "根盘使用", "v": disk_text, "sub": disk_sub},
        {"k": "系统负载", "v": load_main, "sub": load_sub},
        {"k": "systemd 服务", "v": f"{len(facts.get('services_running') or [])} 个", "sub": "运行中"},
        {"k": "风险项", "v": str(summary.get("total", 0)), "sub": risk_sub},
    ]


def _build_chips(facts: dict) -> list[str]:
    """生成 Hero 胶囊标签。"""
    os_info = facts.get("os") or {}
    mem = facts.get("mem") or {}
    nproc = facts.get("nproc")
    chips = [_text(os_info.get("pretty"))]
    if nproc and mem.get("total_mb"):
        chips.append(f"{nproc} vCPU / {_gib(mem.get('total_mb'))}")
    elif nproc:
        chips.append(f"{nproc} vCPU")
    up = fmt_uptime(facts.get("uptime_seconds"))
    if up != _EMPTY:
        chips.append(f"{up} 运行时长")
    chips.append(f"{len(facts.get('services_running') or [])} 个 systemd 服务")
    return chips


def _root_disk(facts: dict) -> dict:
    """返回根分区（mount 为 /）的磁盘信息。"""
    for disk in facts.get("disks") or []:
        if disk.get("mount") == "/":
            return disk
    return {}


# ---------------------------------------------------------------------------
# 16 章
# ---------------------------------------------------------------------------


def _section_host(facts: dict, _conclusions: list[dict]) -> list[dict]:
    """第 1 章：主机与身份。"""
    blocks = [
        _kv(
            [
                ("主机名", facts.get("hostname")),
                ("IP 地址", "、".join(facts.get("ips") or []) or _EMPTY),
                ("默认网关", facts.get("gateway")),
                ("虚拟化平台", _virt_label(facts.get("virt"))),
                ("运行时长", fmt_uptime(facts.get("uptime_seconds"))),
                ("当前登录用户", facts.get("login_user")),
                ("系统时间", facts.get("date")),
                ("SSH 主机密钥指纹", facts.get("host_key_fingerprint")),
                ("SSH 会话模式", "PTY（兼容非交互 shell 守卫）" if facts.get("use_pty") else "普通"),
            ]
        )
    ]
    return blocks


def _virt_label(virt: str) -> str:
    """虚拟化类型中文标签。"""
    mapping = {"none": "物理机", "kvm": "KVM", "vmware": "VMware", "xen": "Xen", "docker": "容器"}
    key = (virt or "").strip().lower()
    if not key or key == "unknown":
        return _EMPTY
    return mapping.get(key, virt)


def _section_os(facts: dict, _conclusions: list[dict]) -> list[dict]:
    """第 2 章：操作系统与时间。"""
    os_info = facts.get("os") or {}
    ntp_sync = (facts.get("ntp_sync") or "").strip()
    ntp_text = {"yes": "已同步", "no": "未同步"}.get(ntp_sync.lower(), ntp_sync or _EMPTY)
    pm = os_info.get("package_manager") or ""
    pm_text = f"{pm}（{os_info.get('package_manager_hint', '')}）" if pm else _EMPTY
    return [
        _kv(
            [
                ("发行版", os_info.get("pretty")),
                ("发行版族", os_info.get("family_label")),
                ("版本号", os_info.get("version")),
                ("内核", os_info.get("kernel")),
                ("架构", os_info.get("arch")),
                ("包管理器", pm_text),
                ("时区", facts.get("timezone")),
                ("NTP 同步", ntp_text),
                ("NTP 服务器", facts.get("ntp_server")),
                ("语言环境", facts.get("locale")),
            ]
        )
    ]


def _section_hardware(facts: dict, _conclusions: list[dict]) -> list[dict]:
    """第 3 章：硬件资源。"""
    cpu = facts.get("cpu") or {}
    mem = facts.get("mem") or {}
    blocks: list[dict] = []
    cpu_model = cpu.get("Model name") or cpu.get("型号名称") or cpu.get("Model") or _EMPTY

    cores_text = _EMPTY
    if facts.get("nproc"):
        cores_text = f"{facts['nproc']} 核"
        sockets = cpu.get("Socket(s)") or cpu.get("插槽")
        if sockets:
            cores_text += f"（{sockets} 插槽）"

    mem_text = _EMPTY
    if mem.get("total_mb"):
        mem_text = f"{mem.get('used_mb', 0)} / {mem.get('total_mb', 0)} MiB（{_gib(mem.get('total_mb'))}）"
    swap_text = _EMPTY
    if mem:
        swap_text = f"{mem.get('swap_used_mb', 0)} / {mem.get('swap_total_mb', 0)} MiB"

    blocks.append(
        _kv(
            [
                ("CPU 型号", cpu_model),
                ("CPU 核心", cores_text),
                ("内存", mem_text),
                ("交换分区", swap_text),
                ("系统负载", facts.get("load")),
            ]
        )
    )

    disks = facts.get("disks") or []
    if disks:
        rows = [
            [
                d.get("fs", ""),
                d.get("type", ""),
                d.get("size", ""),
                d.get("used", ""),
                d.get("avail", ""),
                f"{d.get('use_pct', 0)}%",
                d.get("mount", ""),
            ]
            for d in disks[:12]
        ]
        blocks.append(_table(["文件系统", "类型", "容量", "已用", "可用", "使用率", "挂载点"], rows))
    else:
        blocks.append(_note("未获取到磁盘挂载信息（df 未返回结果）。"))

    if facts.get("lsblk"):
        blocks.append(_pre(facts["lsblk"]))
    return blocks


def _section_runtime(facts: dict, _conclusions: list[dict]) -> list[dict]:
    """第 4 章：软件运行时。"""
    runtimes = facts.get("runtimes") or []
    if not runtimes:
        return [_note("未检测到常见运行时（Python / Nginx / 数据库 / 容器等）。")]
    rows = [[r.get("name", ""), r.get("version", "") or _EMPTY, r.get("path", "")] for r in runtimes]
    return [_table(["命令", "版本", "路径"], rows)]


def _section_devenv(facts: dict, _conclusions: list[dict]) -> list[dict]:
    """第 5 章：开发环境。"""
    blocks: list[dict] = []
    devtools = facts.get("devtools") or []
    if devtools:
        rows = [[d.get("name", ""), d.get("version", "") or _EMPTY, d.get("path", "")] for d in devtools]
        blocks.append(_table(["工具", "版本", "路径"], rows))
    else:
        blocks.append(_note("未检测到 gcc / make / mvn / go 等开发工具。"))

    blocks.append(
        _kv(
            [
                ("/opt 目录", facts.get("opt_dirs") or []),
                ("/opt/tools", facts.get("opt_tools") or []),
                ("/opt/apps", facts.get("opt_apps") or []),
                ("Python 虚拟环境", facts.get("venvs") or []),
            ]
        )
    )
    return blocks


def _section_env(facts: dict, _conclusions: list[dict]) -> list[dict]:
    """第 6 章：应用环境变量（只列键名，不展示值）。"""
    env_files = facts.get("env_files") or []
    if not env_files:
        return [_note("未发现 .env 形式的应用环境变量文件。")]
    rows = []
    for item in env_files:
        keys = item.get("keys") or []
        rows.append([item.get("path", ""), item.get("perm", "") or _EMPTY, "、".join(keys) or "（空）"])
    return [
        _table(["配置文件", "权限 / 属主", "变量键名（不含值）"], rows),
        _note("按隐私要求只展示变量键名，不展示任何变量值。"),
    ]


def _section_network(facts: dict, _conclusions: list[dict]) -> list[dict]:
    """第 7 章：网络环境。"""
    blocks: list[dict] = []
    interfaces = facts.get("interfaces") or []
    if interfaces:
        rows = [[i.get("name", ""), i.get("state", ""), i.get("addrs", "")] for i in interfaces]
        blocks.append(_table(["网卡", "状态", "地址"], rows))
    elif facts.get("iface_raw"):
        blocks.append(_pre(facts["iface_raw"]))
    else:
        blocks.append(_note("未获取到网卡信息。"))

    blocks.append(
        _kv(
            [
                ("路由表", facts.get("routes") or []),
                ("DNS 配置", facts.get("resolv") or []),
            ]
        )
    )
    return blocks


def _section_container(facts: dict, _conclusions: list[dict]) -> list[dict]:
    """第 8 章：容器与虚拟化。"""
    blocks: list[dict] = [
        _kv(
            [
                ("虚拟化平台", _virt_label(facts.get("virt"))),
                ("容器运行时", facts.get("container_tools") or "未安装"),
            ]
        )
    ]
    ps_lines = facts.get("docker_ps") or []
    if ps_lines:
        rows = [line.split("||") for line in ps_lines]
        blocks.append(_table(["容器", "镜像", "状态"], rows))
    else:
        blocks.append(_note("未检测到运行中的容器。"))
    return blocks


def _section_nginx(facts: dict, _conclusions: list[dict]) -> list[dict]:
    """第 9 章：Nginx 与 TLS。"""
    sites = facts.get("nginx_sites") or []
    directives = facts.get("nginx_directives") or []
    certs = facts.get("certs") or []
    if not sites and not directives and not certs:
        return [_note("未检测到 Nginx 配置或证书。")]

    blocks: list[dict] = []
    if sites:
        blocks.append(_kv([("站点配置", sites)]))
    if directives:
        blocks.append(_pre("\n".join(directives)))

    if certs:
        rows = [
            [
                c.get("path", ""),
                c.get("subject", "") or _EMPTY,
                c.get("not_after", "") or _EMPTY,
                c.get("san", "") or _EMPTY,
            ]
            for c in certs
        ]
        blocks.append(_table(["证书文件", "主题（Subject）", "有效期至", "SAN"], rows))
    else:
        blocks.append(_note("未检测到证书文件。"))
    return blocks


def _section_database(facts: dict, _conclusions: list[dict]) -> list[dict]:
    """第 10 章：数据库。"""
    db = facts.get("db") or {}
    blocks: list[dict] = []
    services = db.get("services") or {}
    if services:
        blocks.append(_kv([("数据库服务", [f"{k}（{v}）" for k, v in services.items()])]))
    else:
        blocks.append(_note("未检测到 MySQL / MariaDB / PostgreSQL / Redis 服务。"))

    if db.get("versions"):
        blocks.append(_pre("\n".join(db["versions"])))

    ports = db.get("ports") or []
    if ports:
        rows = [
            [str(p["port"]), p.get("bind", ""), p.get("process", "") or _EMPTY, str(p.get("pid", 0) or "")]
            for p in ports
        ]
        blocks.append(_table(["端口", "监听地址", "进程", "PID"], rows))
    return blocks


def _section_services(facts: dict, _conclusions: list[dict]) -> list[dict]:
    """第 11 章：已部署服务。"""
    running = facts.get("services_running") or []
    failed = facts.get("services_failed") or []
    enabled = facts.get("services_enabled") or []
    blocks: list[dict] = []
    if running:
        rows = [[s.get("name", ""), s.get("desc", "")] for s in running[:40]]
        blocks.append(_table(["服务", "描述"], rows))
    else:
        blocks.append(_note("未获取到运行中的 systemd 服务列表。"))

    blocks.append(
        _kv(
            [
                ("运行中服务数", str(len(running))),
                ("已启用单元数", str(len(enabled))),
                ("失败服务数", str(len(failed))),
            ]
        )
    )
    if failed:
        blocks.append(_note("存在失败单元：" + "、".join(failed), "danger"))
    return blocks


def _section_ports(facts: dict, _conclusions: list[dict]) -> list[dict]:
    """第 12 章：端口总览。"""
    listeners = facts.get("listeners") or []
    if not listeners:
        return [_note("未获取到监听端口（ss / netstat 无输出）。")]
    rows = [
        [str(p.get("port", "")), p.get("bind", ""), p.get("process", "") or _EMPTY, str(p.get("pid", "") or "")]
        for p in listeners
    ]
    return [_table(["端口", "监听地址", "进程", "PID"], rows)]


def _section_schedule(facts: dict, _conclusions: list[dict]) -> list[dict]:
    """第 13 章：定时任务与备份。"""
    blocks: list[dict] = []
    timers = facts.get("timers") or ""
    if timers:
        blocks.append(_pre(timers))
    else:
        blocks.append(_note("未获取到 systemd timer 列表。"))

    blocks.append(
        _kv(
            [
                ("/etc/cron.d", facts.get("cron_d") or _EMPTY),
                ("用户 crontab", (facts.get("crontab") or "").strip() or "（空）"),
                ("备份目录 /opt/backups", facts.get("backups") or _EMPTY),
            ]
        )
    )
    return blocks


def _section_security(facts: dict, _conclusions: list[dict]) -> list[dict]:
    """第 14 章：安全现状。"""
    blocks: list[dict] = []
    sshd = facts.get("sshd") or {}
    if sshd:
        rows = [[k, v] for k, v in sshd.items()]
        blocks.append(_table(["sshd 配置项", "值"], rows))
    else:
        blocks.append(_note("未获取到 sshd 配置。"))

    fw = facts.get("firewall") or {}
    fw_text = "启用" if fw.get("active") else "未启用"
    blocks.append(
        _kv(
            [
                ("防火墙", fw_text),
                ("ufw", fw.get("ufw") or "未安装"),
                ("firewalld", fw.get("firewalld") or "未安装"),
                ("iptables 规则数", str(fw.get("iptables_rules", 0))),
                ("fail2ban", facts.get("fail2ban")),
                ("AppArmor", facts.get("apparmor")),
                ("SELinux", facts.get("selinux")),
                ("sudo 命令", facts.get("sudo_cmd")),
                ("当前账号 sudo 权限", "可用" if facts.get("has_sudo") else "不可用"),
            ]
        )
    )
    users = facts.get("users") or []
    if users:
        rows = [[u.get("name", ""), u.get("uid", ""), u.get("home", ""), u.get("shell", "")] for u in users]
        blocks.append(_table(["可登录用户", "UID", "家目录", "Shell"], rows))
    return blocks


def _section_dengbao(facts: dict, _conclusions: list[dict], items: list[dict]) -> list[dict]:
    """第 15 章：等保三级 2.0 合规审核（块装配见 dengbao.build_blocks）。"""
    del _conclusions
    blocks = dengbao.build_blocks(items)
    if facts.get("collect_errors"):
        detail = "；".join(facts["collect_errors"])
        blocks.insert(0, _note(
            f"本次采集存在未完成项（{detail}），缺失证据的检查项已按「待人工确认」处理。",
            "warn",
        ))
    return blocks


def _section_conclusions(facts: dict, conclusions: list[dict]) -> list[dict]:
    """第 16 章：巡检结论与建议。"""
    blocks: list[dict] = []
    if conclusions:
        items = []
        for item in conclusions:
            level = item.get("level", "low")
            items.append(
                {
                    "level": level,
                    "label": conclusion_rules.LEVEL_LABELS.get(level, level),
                    "title": item.get("title", ""),
                    "detail": item.get("detail", ""),
                    "advice": item.get("advice", ""),
                }
            )
        blocks.append({"type": "conclusions", "items": items})
    else:
        blocks.append(_note("本次巡检未发现明显的风险项。"))

    if facts.get("collect_errors"):
        blocks.append(_note("；".join(facts["collect_errors"]), "warn"))

    blocks.append(
        _note(
            "本报告由「四叶主机巡检工具」自动生成，采集方式为 SSH 只读命令，未对目标主机做任何修改。"
        )
    )
    return blocks
