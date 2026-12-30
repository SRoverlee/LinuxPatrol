"""
Author: SRover Lee
Date: 2026-12-30
Language: Python
Development Environment: VSCode + Claude Code + LongCat-2.6-Flash-Preview
Description: 等保三级 2.0（GB/T 22239-2019 第三级 安全通用要求）主机侧合规审核
    1. evaluate(facts)：按 40 条检查项（11 控制域）生成四档判定 + 风险等级 + 整改建议
    2. summarize(items)：汇总总数、四档计数、合规率与高风险不符合/部分符合项数
    3. build_blocks(items)：装配为报告章节块（复用既有 kv / table / note 块类型）
"""

from __future__ import annotations

import re
from datetime import date, datetime, timezone

STANDARD = "GB/T 22239-2019 第三级 安全通用要求"

# 四档判定用语
STATUS_OK = "符合"
STATUS_PART = "部分符合"
STATUS_NO = "不符合"
STATUS_MANUAL = "待人工确认"

# 风险等级
RISK_HIGH = "高"
RISK_MID = "中"
RISK_LOW = "低"

# 控制域（顺序即报告展示顺序）
DOMAINS = [
    ("identity", "身份鉴别"),
    ("access", "访问控制"),
    ("audit", "安全审计"),
    ("intrusion", "入侵防范"),
    ("malware", "恶意代码防范"),
    ("trust", "可信验证"),
    ("integrity", "数据完整性"),
    ("confidential", "数据保密性"),
    ("backup", "数据备份恢复"),
    ("center", "安全管理中心"),
    ("manual", "其他层面（人工核查）"),
]

# ---- 可调判定阈值（集中配置，便于后续按组织口径调整）----
PASSWORD_MAX_DAYS_OK = 90       # 口令最长有效期（符合上限，天）
PASSWORD_MAX_DAYS_PART = 180    # 口令最长有效期（部分符合上限，天）
AUDIT_RULES_MIN = 3             # 审计规则条数下限
HIGH_RISK_PORTS = frozenset({21, 23, 135, 139, 445, 3389, 5900, 3306, 6379, 27017, 11211})
DEFAULT_ACCOUNT_NAMES = frozenset({"guest", "test", "admin", "demo", "user", "oracle", "postgres"})
SHADOW_ALG_LABELS = {"6": "SHA-512", "5": "SHA-256", "y": "yescrypt"}
REQUIRED_PERMS = {
    "/etc/shadow": {"640", "600", "400", "000"},
    "/etc/passwd": {"644", "640", "600"},
    "/etc/sudoers": {"440", "400", "600"},
    "/etc/ssh/sshd_config": {"600"},
}
EPOCH_DAYS = date(1970, 1, 1)


# ---------------------------------------------------------------------------
# 解析工具
# ---------------------------------------------------------------------------


def _lines(value) -> list[str]:
    """把多行文本切成去空白的非空行列表。"""
    return [line.strip() for line in str(value or "").splitlines() if line.strip()]


def _kv(lines: list[str]) -> dict[str, str]:
    """把 `KEY value` 行解析为小写键字典。"""
    result: dict[str, str] = {}
    for line in lines:
        parts = line.split(None, 1)
        if len(parts) == 2:
            result[parts[0].lower()] = parts[1].strip()
    return result


def _eq_map(lines: list[str]) -> dict[str, str]:
    """把 `key=value` 行解析为字典。"""
    result: dict[str, str] = {}
    for line in lines:
        if "=" in line:
            key, _, val = line.partition("=")
            result[key.strip().lower()] = val.strip()
    return result


def _int(value, default: int = 0) -> int:
    """文本转整数，失败返回默认值。"""
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


def _parse_perms(lines: list[str]) -> dict[str, dict[str, str]]:
    """解析 `stat -c '%a %U:%G %n'` 行为 {路径: {"perm": 权限, "owner": 属主:属组}}。"""
    result: dict[str, dict[str, str]] = {}
    for line in lines:
        parts = line.split(None, 2)
        if len(parts) == 3:
            result[parts[2]] = {"perm": parts[0], "owner": parts[1]}
    return result


def _sudo_members(lines: list[str]) -> list[str]:
    """取 sudo / wheel / admin 组成员（`---grp-sudo` 标记后的所有 group 行）。"""
    members: list[str] = []
    started = False
    for line in lines:
        if line.startswith("---"):
            started = True
            continue
        if not started:
            continue
        parts = line.split(":")
        if len(parts) >= 4:
            members.extend(m for m in parts[3].split(",") if m)
    return sorted(set(members))


def _sudo_rules(lines: list[str]) -> list[str]:
    """去掉 `---grp-sudo` 标记与其后组信息行，返回 sudoers 授权规则行。"""
    rules: list[str] = []
    for line in lines:
        if line.startswith("---"):
            break
        rules.append(line)
    return rules


def _first_line(text: str) -> str:
    """返回第一行非空文本。"""
    return next(iter(_lines(text)), "")


def _item(did, domain, clause, title, status, evidence, advice, risk=RISK_LOW) -> dict:
    """构造一条检查项结果。"""
    return {
        "id": did,
        "domain": domain,
        "clause": clause,
        "title": title,
        "status": status,
        "evidence": evidence,
        "advice": advice,
        "risk": risk,
    }


def _ev_has(ctx: dict, *keys: str) -> bool:
    """判断等保证据段是否已采集（脚本输出对应段标记即视为已采集）。"""
    ev_keys = ctx.get("ev_keys") or set()
    return any(key in ev_keys for key in keys)


# ---------------------------------------------------------------------------
# 判定上下文
# ---------------------------------------------------------------------------


def _build_ctx(facts: dict) -> dict:
    """把 facts 与等保证据（facts['dengbao_evidence']）整理成判定上下文。"""
    ev = facts.get("dengbao_evidence") or {}

    def ev_lines(key: str) -> list[str]:
        return _lines(ev.get(key, ""))

    listeners = facts.get("listeners") or []
    public_ports = sorted(
        {
            int(item["port"])
            for item in listeners
            if item.get("port") is not None and str(item.get("bind", "")).strip() in ("0.0.0.0", "::", "*")
        }
    )
    sudoers = ev_lines("sudoers")
    dangerous = ev_lines("dangerous_svc")
    dmap = _eq_map(dangerous)
    shadow_raw = ev_lines("shadow_empty") + ev_lines("shadow_age") + ev_lines("shadow_alg")
    ctx = {
        "facts": facts,
        "facts_keys": set(facts.keys()),
        "ev_keys": set(ev.keys()),
        "shadow_unreadable": any(x == "__UNREADABLE__" for x in shadow_raw),
        "sshd": facts.get("sshd") or {},
        "firewall": facts.get("firewall") or {},
        "users": facts.get("users") or [],
        "listeners": listeners,
        "backups": facts.get("backups") or [],
        "certs": facts.get("certs") or [],
        "cron_d": facts.get("cron_d") or [],
        "timers_text": facts.get("timers") or "",
        "fail2ban": str(facts.get("fail2ban") or "unknown"),
        "os": facts.get("os") or {},
        "login_defs": _kv(ev_lines("login_defs")),
        "pam_auth": "\n".join(ev_lines("pam_auth")),
        "pam_pw": "\n".join(ev_lines("pam_pw")),
        "pwquality": "\n".join(ev_lines("pwquality")),
        "faillock": "\n".join(ev_lines("faillock")),
        "shadow_empty": [x for x in ev_lines("shadow_empty") if x != "__UNREADABLE__"],
        "uid0": ev_lines("uid0"),
        "shadow_age": [ln.split("||") for ln in ev_lines("shadow_age") if ln.count("||") >= 3],
        "shadow_alg": [x for x in ev_lines("shadow_alg") if x != "__UNREADABLE__"],
        "sudoers": sudoers,
        "sudo_rules": _sudo_rules(sudoers),
        "sudo_members": _sudo_members(sudoers),
        "perms": _parse_perms(ev_lines("perms")),
        "auditd": _eq_map(ev_lines("auditd")),
        "logging_lines": ev_lines("logging"),
        "logging": _eq_map(ev_lines("logging")),
        "tmout": ev_lines("tmout"),
        "mfa": ev_lines("mfa"),
        "updates": _eq_map(ev_lines("updates")),
        "malware": ev_lines("malware"),
        "crypto": ev_lines("crypto"),
        "integrity": ev_lines("integrity"),
        "remote_log": ev_lines("remote_log"),
        "monitor": ev_lines("monitor"),
        "dangerous": dangerous,
        "dangerous_state": {k: v for k, v in dmap.items() if k in ("telnet", "rsh")},
        "dangerous_pkgs": [ln.split("=", 1)[1] for ln in dangerous if ln.startswith("pkg=")],
        "pkg_count": (ev_lines("pkg_count") or ["0"])[0],
    }
    ctx["public_ports"] = public_ports
    ctx["exposed_high"] = [p for p in public_ports if p in HIGH_RISK_PORTS]
    return ctx


# ---------------------------------------------------------------------------
# 各控制域判定
# ---------------------------------------------------------------------------


def _check_identity(ctx: dict) -> list[dict]:
    """身份鉴别域（DB-01 ~ DB-07）。"""
    sshd = ctx["sshd"]
    users = ctx["users"]
    uid0_names = [x.split(":")[0] for x in ctx["uid0"]]
    items: list[dict] = []

    # DB-01 身份标识唯一性
    if not ctx["uid0"]:
        status, evidence = STATUS_MANUAL, "未采集到 /etc/passwd 的 UID=0 账户信息。"
    elif ctx["shadow_unreadable"]:
        status, evidence = STATUS_MANUAL, "未读取到 /etc/shadow（权限不足），无法核查空口令账户与 UID=0 状态。"
    else:
        ok = set(uid0_names) == {"root"} and not ctx["shadow_empty"]
        status = STATUS_OK if ok else STATUS_NO
        names = "、".join(str(u.get("name", "")) for u in users) or "无"
        evidence = (
            f"UID=0 账户：{'、'.join(uid0_names) or '无'}；/etc/shadow 空口令账户 {len(ctx['shadow_empty'])} 个；"
            f"普通用户 {len(users)} 个（{names}）。"
        )
    items.append(
        _item(
            "DB-01", "identity", "8.1.4.1 a)", "身份标识唯一性", status, evidence,
            "保持 UID=0 账户唯一，定期核查空口令账户。",
        )
    )

    # DB-02 口令复杂度策略
    pam_pw = ctx["pam_pw"]
    pwquality = ctx["pwquality"]
    has_pwquality = ("pam_pwquality" in pam_pw) or ("pam_cracklib" in pam_pw)
    has_class = any(k in pwquality for k in ("minclass", "dcredit", "ucredit", "lcredit", "ocredit"))
    if not pam_pw:
        status, evidence = STATUS_MANUAL, "未采集到 /etc/pam.d/common-password（或 system-auth）。"
    elif has_pwquality and has_class:
        status = STATUS_OK
        evidence = f"已启用 pam_pwquality 且配置复杂度参数：{_first_line(pwquality)}。"
    elif has_pwquality or pwquality:
        status = STATUS_PART
        evidence = "已配置 pam_pwquality/pwquality.conf，但未同时具备复杂度类别参数（minclass/dcredit 等）。"
    else:
        status = STATUS_NO
        evidence = (
            "common-password 未启用 pam_pwquality/pam_cracklib；"
            "/etc/security/pwquality.conf 为空或未配置复杂度参数。"
        )
    items.append(
        _item(
            "DB-02", "identity", "8.1.4.1 a)", "口令复杂度策略", status, evidence,
            "在 /etc/pam.d/common-password 加入 pam_pwquality，并配置 minlen≥12、minclass=3（大小写/数字/特殊字符）。",
            RISK_HIGH,
        )
    )

    # DB-03 口令定期更换
    ld = ctx["login_defs"]
    if not ld:
        status, evidence = STATUS_MANUAL, "未采集到 /etc/login.defs 的口令策略配置。"
    else:
        pmax = _int(ld.get("pass_max_days"), 99999)
        pmin = _int(ld.get("pass_min_days"), 0)
        if pmax <= 0:
            status = STATUS_NO
        elif pmax <= PASSWORD_MAX_DAYS_OK and pmin >= 1:
            status = STATUS_OK
        elif pmax <= PASSWORD_MAX_DAYS_PART:
            status = STATUS_PART
        else:
            status = STATUS_NO
        age_text = f"用户口令最大有效期 {ctx['shadow_age'][0][2]} 天。" if ctx["shadow_age"] else ""
        evidence = (
            f"/etc/login.defs：PASS_MAX_DAYS={ld.get('pass_max_days', '未配置')}、"
            f"PASS_MIN_DAYS={ld.get('pass_min_days', '未配置')}、"
            f"PASS_WARN_AGE={ld.get('pass_warn_age', '未配置')}；{age_text}"
        )
    items.append(
        _item(
            "DB-03", "identity", "8.1.4.1 a)", "口令定期更换", status, evidence,
            "设置 PASS_MAX_DAYS≤90、PASS_MIN_DAYS≥1、PASS_WARN_AGE≥7，并对存量账户执行 chage -M 90。",
            RISK_MID,
        )
    )

    # DB-04 登录失败处理
    pam_auth = ctx["pam_auth"]
    has_faillock = ("pam_faillock" in pam_auth) or ("pam_tally2" in pam_auth)
    if not pam_auth:
        status, evidence = STATUS_MANUAL, "未采集到 /etc/pam.d/common-auth（或 system-auth）。"
    elif has_faillock:
        status = STATUS_OK
        evidence = "common-auth 已启用 pam_faillock/pam_tally2。" + (
            f"faillock.conf：{_first_line(ctx['faillock'])}。" if ctx["faillock"] else ""
        )
    else:
        status = STATUS_NO
        evidence = (
            "common-auth 未启用 pam_faillock 或 pam_tally2；"
            f"/etc/security/faillock.conf {'有配置' if ctx['faillock'] else '为空'}；"
            f"sshd MaxAuthTries={sshd.get('maxauthtries', '未知')}。"
        )
    items.append(
        _item(
            "DB-04", "identity", "8.1.4.1 b)", "登录失败处理", status, evidence,
            "启用 pam_faillock（deny=5、unlock_time=900）限制连续登录失败，并配置 faillock.conf。",
            RISK_HIGH,
        )
    )

    # DB-05 登录连接超时自动退出
    cavi = str(sshd.get("clientaliveinterval", "0"))
    cavn = str(sshd.get("clientalivecountmax", "3"))
    alive_ok = cavi not in ("", "0") and cavn not in ("", "0")
    tmout = ctx["tmout"]
    if not sshd and not tmout:
        status, evidence = STATUS_MANUAL, "未采集到 sshd 配置与 TMOUT 设置。"
    else:
        status = STATUS_OK if (alive_ok or tmout) else STATUS_NO
        evidence = (
            f"sshd ClientAliveInterval={cavi}、ClientAliveCountMax={cavn}；"
            + (f"已设置 TMOUT：{tmout[0]}" if tmout else "/etc/profile 等未设置 TMOUT。")
        )
    items.append(
        _item(
            "DB-05", "identity", "8.1.4.1 b)", "登录连接超时自动退出", status, evidence,
            "sshd 设置 ClientAliveInterval 300、ClientAliveCountMax 3；/etc/profile 增加 TMOUT=900。",
            RISK_MID,
        )
    )

    # DB-06 远程管理通道加密
    plaintext = ctx["dangerous_pkgs"] or [k for k, v in ctx["dangerous_state"].items() if v == "active"]
    if not sshd and not ctx["dangerous"]:
        status, evidence = STATUS_MANUAL, "未采集到 sshd 配置与明文远程服务信息。"
    else:
        status = STATUS_OK if not plaintext else STATUS_NO
        evidence = (
            f"远程管理使用 SSH（port {sshd.get('port', '未知')}，PubkeyAuthentication="
            f"{sshd.get('pubkeyauthentication', '未知')}）；明文远程服务："
            + (f"存在 {'、'.join(plaintext)}" if plaintext else "未安装/未运行 telnetd、rsh-server 等")
            + "。"
        )
    items.append(
        _item(
            "DB-06", "identity", "8.1.4.1 c)", "远程管理通道加密", status, evidence,
            "保持仅通过 SSH 远程管理，禁用 telnet/rsh 等明文协议。",
        )
    )

    # DB-07 双因子组合鉴别
    mfa = ctx["mfa"]
    if not _ev_has(ctx, "mfa"):
        status, evidence = STATUS_MANUAL, "未采集到 /etc/pam.d 的 MFA 组件检查结果。"
    else:
        status = STATUS_OK if mfa else STATUS_NO
        evidence = (
            "已检测到 MFA 组件：" + "、".join(mfa) if mfa else
            "未在 /etc/pam.d 检测到 pam_google_authenticator / pam_oath / pam_duo / pam_u2f 等 MFA 组件；"
            f"PasswordAuthentication={sshd.get('passwordauthentication', '未知')}。"
        )
    items.append(
        _item(
            "DB-07", "identity", "8.1.4.1 d)", "双因子组合鉴别", status, evidence,
            "为 SSH 或管理后台启用 MFA（如 Google Authenticator），实现口令+动态令牌/证书组合鉴别。",
            RISK_MID,
        )
    )
    return items


def _check_access(ctx: dict) -> list[dict]:
    """访问控制域（DB-08 ~ DB-14）。"""
    sshd = ctx["sshd"]
    users = ctx["users"]
    uid0_names = [x.split(":")[0] for x in ctx["uid0"]]
    names = [str(u.get("name", "")) for u in users]
    items: list[dict] = []

    # DB-08 账户和权限分配
    if not users:
        status, evidence = STATUS_MANUAL, "未采集到普通用户清单。"
    else:
        status = STATUS_OK
        evidence = "普通用户：" + "、".join(
            f"{u.get('name', '')}(uid {u.get('uid', '')})" for u in users
        ) + "。"
    items.append(
        _item(
            "DB-08", "access", "8.1.4.2 a)", "账户和权限分配",
            status, evidence,
            "按岗位需要分配账户，避免多人共用同一账户。",
        )
    )

    # DB-09 默认账户处理
    if not ctx["uid0"]:
        status, evidence = STATUS_MANUAL, "未采集到 /etc/passwd 的账户信息。"
    elif ctx["shadow_unreadable"]:
        status, evidence = STATUS_MANUAL, "未读取到 /etc/shadow（权限不足），无法核查空口令账户。"
    else:
        suspicious = sorted(set(names) & DEFAULT_ACCOUNT_NAMES)
        ok = not suspicious and not ctx["shadow_empty"] and set(uid0_names) == {"root"}
        status = STATUS_OK if ok else STATUS_NO
        evidence = (
            f"普通账户：{'、'.join(names) or '无'}；可疑默认账户：{'、'.join(suspicious) or '未发现'}；"
            f"UID=0 仅 {'、'.join(uid0_names) or '无'}；空口令账户 {len(ctx['shadow_empty'])} 个。"
        )
    items.append(
        _item(
            "DB-09", "access", "8.1.4.2 b)", "默认账户处理", status, evidence,
            "确认 root 等默认账户口令为强口令，禁用或改名不需要的默认账户。",
            RISK_MID,
        )
    )

    # DB-10 多余、过期账户清理
    if not ctx["shadow_age"]:
        status, evidence = STATUS_MANUAL, "未采集到 /etc/shadow 的账户有效期字段。"
    else:
        today_days = (datetime.now(timezone.utc).date() - EPOCH_DAYS).days
        expired = [
            row[0] for row in ctx["shadow_age"] if len(row) >= 4 and row[3].isdigit() and int(row[3]) < today_days
        ]
        status = STATUS_OK if not expired else STATUS_NO
        evidence = (
            f"核查 {len(ctx['shadow_age'])} 个口令账户的有效期字段；"
            f"已过期账户 {len(expired)} 个（{'、'.join(expired) or '无'}）。"
        )
    items.append(
        _item(
            "DB-10", "access", "8.1.4.2 c)", "多余、过期账户清理", status, evidence,
            "建立账户定期复核机制，员工离职/调岗及时停用账户。",
        )
    )

    # DB-11 最小权限与权限分离
    if not ctx["sudoers"]:
        status, evidence = STATUS_MANUAL, "未采集到 /etc/sudoers 授权配置。"
    else:
        members = ctx["sudo_members"]
        status = STATUS_PART if members else STATUS_OK
        evidence = (
            f"sudo 组成员 {len(members)} 个（{'、'.join(members) or '无'}）；"
            f"sudoers 授权规则 {len(ctx['sudo_rules'])} 条；未发现独立的审计/安全管理账户（三员分离需人工确认）。"
        )
    items.append(
        _item(
            "DB-11", "access", "8.1.4.2 d)", "最小权限与权限分离", status, evidence,
            "拆分为系统管理员、审计管理员、安全管理员三类账户，按最小权限授权并启用审计。",
            RISK_MID,
        )
    )

    # DB-12 root 远程登录
    root_login = str(sshd.get("permitrootlogin") or "").lower()
    if not root_login:
        status, evidence = STATUS_MANUAL, "未采集到 sshd 的 PermitRootLogin 配置。"
    else:
        if root_login == "no":
            status = STATUS_OK
        elif root_login in ("without-password", "prohibit-password", "forced-commands-only"):
            status = STATUS_PART
        else:
            status = STATUS_NO
        evidence = (
            f"sshd PermitRootLogin={sshd.get('permitrootlogin', '未知')}、PasswordAuthentication="
            f"{sshd.get('passwordauthentication', '未知')}、X11Forwarding={sshd.get('x11forwarding', '未知')}。"
        )
    items.append(
        _item(
            "DB-12", "access", "8.1.4.2 b) / 8.1.4.4 b)", "root 远程登录", status, evidence,
            "建议 PermitRootLogin=no、PasswordAuthentication=no、X11Forwarding=no，改用普通账号 + sudo。",
            RISK_MID,
        )
    )

    # DB-13 关键文件访问权限
    perms = ctx["perms"]
    if not perms:
        status, evidence = STATUS_MANUAL, "未采集到关键文件权限信息。"
    else:
        missing = [path for path in REQUIRED_PERMS if path not in perms]
        bad: list[str] = []
        for path, allowed in REQUIRED_PERMS.items():
            info = perms.get(path)
            if not info:
                continue
            mode = info.get("perm", "")
            owner = info.get("owner", "")
            if mode not in allowed:
                bad.append(f"{path} 权限 {mode}（应为 {'/'.join(sorted(allowed))}）")
            if owner.split(":")[0] != "root":
                bad.append(f"{path} 属主 {owner}（应为 root）")
        if bad:
            status = STATUS_NO
        elif missing:
            status = STATUS_MANUAL
        else:
            status = STATUS_OK
        host_key_info = perms.get("/etc/ssh/ssh_host_ed25519_key") or perms.get("/etc/ssh/ssh_host_rsa_key")
        host_key = host_key_info.get("perm", "未检测") if host_key_info else "未检测"
        sshd_cfg_perm = perms.get("/etc/ssh/sshd_config", {}).get("perm", "未检测")
        evidence = (
            f"/etc/shadow {perms.get('/etc/shadow', {}).get('perm', '未检测')}、"
            f"/etc/passwd {perms.get('/etc/passwd', {}).get('perm', '未检测')}、"
            f"/etc/sudoers {perms.get('/etc/sudoers', {}).get('perm', '未检测')}、"
            f"SSH 主机私钥 {host_key}；/etc/ssh/sshd_config {sshd_cfg_perm}。"
            + (f"不符合：{'；'.join(bad)}。" if bad else "")
            + (f"未采集到：{'、'.join(missing)}。" if missing else "")
        )
    items.append(
        _item(
            "DB-13", "access", "8.1.4.2 f)", "关键文件访问权限", status, evidence,
            "将 /etc/shadow 设为 640、/etc/sudoers 设为 440、/etc/ssh/sshd_config 收紧为 600 root:root，"
            "系统文件改动后复核属主与权限。",
            RISK_HIGH,
        )
    )

    # DB-14 口令存储摘要算法
    algos = [line.split()[-1] for line in ctx["shadow_alg"] if line.split()]
    if not algos:
        status, evidence = STATUS_MANUAL, "未采集到 /etc/shadow 口令摘要算法。"
    else:
        status = STATUS_OK if all(a in SHADOW_ALG_LABELS for a in algos) else STATUS_NO
        described = "、".join(f"${a}$（{SHADOW_ALG_LABELS.get(a, '未知算法')}）" for a in algos)
        evidence = f"/etc/shadow 口令摘要算法：{described}。"
    items.append(
        _item(
            "DB-14", "access", "8.1.4.2 f)", "口令存储摘要算法", status, evidence,
            "保持 SHA-256/SHA-512/yescrypt 等强摘要算法，禁止 MD5/DES。",
            RISK_HIGH,
        )
    )
    return items


def _check_audit(ctx: dict) -> list[dict]:
    """安全审计域（DB-15 ~ DB-18）。"""
    ax = ctx["auditd"]
    audit_state = ax.get("state", "unknown")
    audit_enabled = ax.get("enabled", "unknown")
    audit_rules_raw = str(ax.get("rules", ""))
    audit_rules = _int(audit_rules_raw, 0)
    audit_rules_known = audit_rules_raw.strip().isdigit()
    audit_state_known = audit_state not in ("", "unknown")
    log = ctx["logging"]
    rsyslog = log.get("rsyslog", "unknown")
    journald = log.get("journald", "unknown")
    items: list[dict] = []

    # DB-15 启用安全审计功能
    if not ax or not audit_state_known:
        status, evidence = STATUS_MANUAL, "未采集到 auditd 运行状态。"
    else:
        status = STATUS_OK if audit_state == "active" else STATUS_NO
        evidence = (
            f"auditd 状态：{audit_state}（{audit_enabled}）；auditctl 规则 {audit_rules_raw or '未知'}；"
            f"systemd-journald：{journald}。"
        )
    items.append(
        _item(
            "DB-15", "audit", "8.1.4.3 a)", "启用安全审计功能", status, evidence,
            "安装并启用 auditd，开启对登录、提权、权限变更等重要行为的审计。",
            RISK_HIGH,
        )
    )

    # DB-16 审计规则覆盖重要行为
    if not ax or not audit_rules_known:
        status, evidence = STATUS_MANUAL, "未采集到 auditctl 规则数量（命令不可用或权限不足）。"
    else:
        status = STATUS_OK if audit_rules >= AUDIT_RULES_MIN else STATUS_NO
        evidence = f"auditctl -l 规则数：{audit_rules} 条" + (
            "，未覆盖 /etc/passwd、/etc/shadow、/etc/sudoers 等关键文件。" if audit_rules < AUDIT_RULES_MIN else "。"
        )
    items.append(
        _item(
            "DB-16", "audit", "8.1.4.3 b)", "审计规则覆盖重要行为", status, evidence,
            "配置 audit 规则：监视 /etc/passwd、/etc/shadow、/etc/sudoers、/etc/ssh/sshd_config 及 sudo 提权命令。",
            RISK_HIGH,
        )
    )

    # DB-17 审计记录保护与留存
    if not ctx["logging_lines"]:
        status, evidence = STATUS_MANUAL, "未采集到日志服务状态与留存配置。"
    else:
        persist = bool(log.get("journal_dir"))
        logrotate = _int(log.get("logrotate"), 0)
        jconf = [ln for ln in ctx["logging_lines"]
                 if "=" in ln and ln.split("=", 1)[0].strip() in ("Storage", "SystemMaxUse", "MaxRetentionSec")]
        status = STATUS_PART if (persist and logrotate > 0) else STATUS_NO
        remote_text = "已配置远程日志" if ctx["remote_log"] else "未配置远程日志"
        evidence = (
            f"journald 持久化：{'是' if persist else '否'}（{'; '.join(jconf) or '默认配置'}）；"
            f"/var/log 权限 {log.get('varlog', '未知')}；logrotate 配置 {logrotate} 份；"
            f"rsyslog {rsyslog}；{remote_text}。"
        )
    items.append(
        _item(
            "DB-17", "audit", "8.1.4.3 c)", "审计记录保护与留存", status, evidence,
            "启用 rsyslog 持久化并设置日志保留期限，重要日志同步至集中日志服务器，防止本地日志被删除/覆盖。",
            RISK_MID,
        )
    )

    # DB-18 审计进程保护
    if not ax or not audit_state_known:
        status, evidence = STATUS_MANUAL, "未采集到 auditd 运行状态。"
    else:
        status = STATUS_NO if audit_state != "active" else STATUS_OK
        if status == STATUS_NO:
            evidence = f"auditd {audit_state}；rsyslog {rsyslog}；未发现独立的审计进程保护组件。"
        else:
            evidence = f"auditd active；rsyslog {rsyslog}。"
    items.append(
        _item(
            "DB-18", "audit", "8.1.4.3 d)", "审计进程保护", status, evidence,
            "启用 auditd/rsyslog 并限制其管理权限，保证审计进程不被未授权中断。",
            RISK_MID,
        )
    )
    return items


def _check_intrusion(ctx: dict) -> list[dict]:
    """入侵防范域（DB-19 ~ DB-24）。"""
    sshd = ctx["sshd"]
    firewall = ctx["firewall"]
    items: list[dict] = []

    # DB-19 最小安装原则（需人工确认）
    items.append(
        _item(
            "DB-19", "intrusion", "8.1.4.4 a)", "最小安装原则", STATUS_MANUAL,
            f"已安装软件包 {ctx['pkg_count']} 个；需结合业务确认是否均为必需组件。",
            "梳理软件包清单，卸载与业务无关的组件和应用，关闭不必要的服务。",
        )
    )

    # DB-20 关闭不需要的服务与高危端口
    if not ctx["listeners"]:
        status, evidence = STATUS_MANUAL, "未采集到监听端口信息。"
    else:
        exposed = ctx["exposed_high"]
        status = STATUS_OK if not exposed else STATUS_NO
        plaintext = "、".join(ctx["dangerous_pkgs"]) if ctx["dangerous_pkgs"] else "未安装 telnetd/rsh-server 等"
        evidence = (
            f"对外（0.0.0.0/::）监听端口：{ctx['public_ports'] or '无'}；"
            f"暴露的高危端口：{exposed or '无'}；明文远程服务：{plaintext}。"
        )
    items.append(
        _item(
            "DB-20", "intrusion", "8.1.4.4 b)", "关闭不需要的服务与高危端口", status, evidence,
            "保持仅对必需端口放行，数据库等内部服务仅绑定回环地址。",
        )
    )

    # DB-21 管理终端接入范围限制
    if not sshd and not firewall.get("probed"):
        status, evidence = STATUS_MANUAL, "未采集到 sshd 配置与防火墙状态。"
    else:
        allow_users = sshd.get("allowusers") or sshd.get("allowgroups")
        status = STATUS_OK if allow_users else STATUS_NO
        evidence = (
            f"sshd AllowUsers/AllowGroups：{allow_users or '未配置'}；"
            f"主机防火墙{'已启用' if firewall.get('active') else '未启用'}。"
        )
    items.append(
        _item(
            "DB-21", "intrusion", "8.1.4.4 c)", "管理终端接入范围限制", status, evidence,
            "在 sshd 配置 AllowUsers/AllowGroups 或使用防火墙仅允许运维网段访问 22 端口。",
            RISK_HIGH,
        )
    )

    # DB-22 漏洞发现与修补
    upd = ctx["updates"]
    if not _ev_has(ctx, "updates") or not str(upd.get("upgradable", "")).strip().isdigit():
        status, evidence = STATUS_MANUAL, "未采集到系统更新状态（apt/dnf 不可用或未采集）。"
        upg_count = 0
    else:
        upg_count = _int(upd.get("upgradable"), 0)
        auto = upd.get("unattended", "unknown")
        status = STATUS_PART if auto == "active" else STATUS_NO
        evidence = (
            f"自动更新服务：{'active（自动安全更新）' if auto == 'active' else auto}；"
            f"可升级的软件包 {upg_count} 项；内核 {(ctx['os'].get('kernel') or '未知')}。"
        )
    items.append(
        _item(
            "DB-22", "intrusion", "8.1.4.4 e)", "漏洞发现与修补", status, evidence,
            f"先评估再升级现有 {upg_count} 项可升级包，并确认无人值守安全更新正常生效。",
            RISK_MID,
        )
    )

    # DB-23 入侵检测与报警
    fb = ctx["fail2ban"].lower()
    hids = [m for m in ctx["monitor"] if any(k in m.lower() for k in ("ossec", "wazuh"))]
    if fb in ("", "unknown"):
        status, evidence = STATUS_MANUAL, "未采集到 fail2ban 状态与 HIDS 信息。"
    else:
        status = STATUS_OK if fb == "active" else STATUS_NO
        hids_text = "、".join(hids) if hids else "未检测到"
        evidence = f"fail2ban 状态：{ctx['fail2ban']}；主机入侵检测（HIDS）：{hids_text}。"
    items.append(
        _item(
            "DB-23", "intrusion", "8.1.4.4 f)", "入侵检测与报警", status, evidence,
            "安装并启用 fail2ban 防暴力破解；部署 HIDS/主机防病毒并接入告警。",
            RISK_HIGH,
        )
    )

    # DB-24 主机防火墙
    if not firewall.get("probed"):
        status, evidence = STATUS_MANUAL, "未采集到防火墙探测结果。"
    else:
        status = STATUS_OK if firewall.get("active") else STATUS_NO
        evidence = (
            f"ufw={firewall.get('ufw') or '未安装'}、firewalld={firewall.get('firewalld') or '未安装'}、"
            f"iptables 规则 {firewall.get('iptables_rules', 0)} 条、nft tables {firewall.get('nft_tables', 0)} 个。"
        )
    items.append(
        _item(
            "DB-24", "intrusion", "8.1.4.4 b) / 8.1.3", "主机防火墙（边界访问控制）", status, evidence,
            "启用 ufw 或 firewalld，默认拒绝入站，仅放行 22/80/443 等必需端口。",
            RISK_HIGH,
        )
    )
    return items


def _check_malware(ctx: dict) -> list[dict]:
    """恶意代码防范域（DB-25）。"""
    if not _ev_has(ctx, "malware"):
        return [
            _item(
                "DB-25", "malware", "8.1.4.5", "恶意代码防范", STATUS_MANUAL,
                "未采集到防恶意代码软件检查结果。",
                "安装 ClamAV 或其他 EDR 方案并保持病毒库定时更新，定期全盘扫描。",
                RISK_MID,
            )
        ]
    mal_kv = _eq_map(ctx["malware"])
    tools = [line for line in ctx["malware"] if line.startswith("/")]
    active = [key for key, val in mal_kv.items() if val == "active" and key.startswith("clamav")]
    if active:
        status = STATUS_OK
        evidence = f"已安装防恶意代码软件：{'、'.join(tools) or '未知'}；运行中：{'、'.join(active)}。"
    elif tools:
        status = STATUS_NO
        evidence = (
            f"已安装 {'、'.join(tools)}，但服务未运行（clamav-daemon={mal_kv.get('clamav_daemon', 'unknown')}、"
            f"clamav-freshclam={mal_kv.get('clamav_freshclam', 'unknown')}）。"
        )
    else:
        status = STATUS_NO
        evidence = (
            "未安装 clamscan/clamdscan/freshclam 等防恶意代码软件，clamav-daemon/freshclam 未运行；"
            "未检测到 EDR/主动免疫组件。"
        )
    return [
        _item(
            "DB-25", "malware", "8.1.4.5", "恶意代码防范", status, evidence,
            "安装 ClamAV 或其他 EDR 方案并保持病毒库定时更新，定期全盘扫描。",
            RISK_MID,
        )
    ]


def _check_trust(_ctx: dict) -> list[dict]:
    """可信验证域（DB-26，需人工确认）。"""
    return [
        _item(
            "DB-26", "trust", "8.1.4.6", "可信验证", STATUS_MANUAL,
            "TPM / IMA 等可信验证组件无法通过只读命令确认，需人工核查是否部署可信计算。",
            "如业务要求，可启用 UEFI Secure Boot / IMA 度量并接入可信验证平台。",
            RISK_MID,
        )
    ]


def _check_integrity(ctx: dict) -> list[dict]:
    """数据完整性域（DB-27 ~ DB-28）。"""
    certs = ctx["certs"]
    plain_http = 80 in ctx["public_ports"]
    if not ctx["listeners"]:
        db27_status, db27_evidence = STATUS_MANUAL, "未采集到监听端口信息。"
    else:
        db27_status = STATUS_PART if plain_http else STATUS_OK
        db27_evidence = (
            f"SSH 提供远程管理加密传输；TLS 证书 {len(certs)} 张；"
            f"80 端口{'对外监听（建议 301 跳转 HTTPS）' if plain_http else '未对外监听'}。"
        )
    items = [
        _item(
            "DB-27", "integrity", "8.1.4.7 a)", "数据传输完整性", db27_status, db27_evidence,
            "全站启用 HTTPS 并 301 跳转，禁用明文 HTTP 访问。",
            RISK_MID,
        )
    ]
    integrity = ctx["integrity"]
    if not _ev_has(ctx, "integrity"):
        db28_status, db28_evidence = STATUS_MANUAL, "未采集到完整性校验工具检查结果。"
    else:
        db28_status = STATUS_OK if integrity else STATUS_NO
        db28_evidence = ("已安装完整性校验工具：" + "、".join(integrity)) if integrity \
            else "未安装 aide / debsums 等完整性校验工具，无定期完整性校验任务。"
    items.append(
        _item(
            "DB-28", "integrity", "8.1.4.7 b)", "数据存储完整性",
            db28_status, db28_evidence,
            "部署 AIDE 定期校验重要文件完整性，并将校验结果纳入告警。",
            RISK_MID,
        )
    )
    return items


def _check_confidential(ctx: dict) -> list[dict]:
    """数据保密性域（DB-29 ~ DB-30）。"""
    sshd = ctx["sshd"]
    certs = ctx["certs"]
    if not sshd and not certs:
        db29_status, db29_evidence = STATUS_MANUAL, "未采集到 sshd 配置与 TLS 证书信息。"
    else:
        db29_status = STATUS_OK if certs else STATUS_PART
        db29_evidence = f"SSH（port {sshd.get('port', '未知')}）" + (
            f" + HTTPS/TLS（{len(certs)} 张证书）构成加密传输通道。" if certs
            else " 提供加密远程管理；未检测到 TLS 证书。"
        )
    items = [
        _item(
            "DB-29", "confidential", "8.1.4.8 a)", "数据传输保密性", db29_status, db29_evidence,
            "保持加密传输，禁用 SSLv3/TLS1.0/1.1，仅启用 TLS1.2+。",
        )
    ]
    luks = [line for line in ctx["crypto"] if "crypto_LUKS" in line or "LUKS" in line]
    if not _ev_has(ctx, "crypto"):
        db30_status, db30_evidence = STATUS_MANUAL, "未采集到磁盘加密信息（lsblk 不可用或未采集）。"
    else:
        db30_status = STATUS_OK if luks else STATUS_NO
        db30_evidence = ("检测到加密分区：" + "；".join(luks)) if luks else "lsblk 未发现 LUKS/dm-crypt 加密分区。"
    items.append(
        _item(
            "DB-30", "confidential", "8.1.4.8 b)", "数据存储保密性",
            db30_status, db30_evidence,
            "对存放敏感数据的磁盘/分区启用 LUKS 全盘加密，密钥单独保管。",
            RISK_MID,
        )
    )
    return items


def _backup_timers(timers_text: str) -> list[str]:
    """从 `systemctl list-timers` 文本中筛出备份相关的 timer 名称（排除系统内置 timer）。"""
    found = sorted(set(re.findall(r"[\w@.\-]+\.timer", timers_text or "")))
    system_prefixes = ("dpkg-", "man-db", "systemd-", "apt-", "e2scrub")
    return [
        name
        for name in found
        if ("backup" in name.lower() or "dump" in name.lower()) and not name.startswith(system_prefixes)
    ]


def _check_backup(ctx: dict) -> list[dict]:
    """数据备份恢复域（DB-31 ~ DB-33）。"""
    if "backups" not in ctx["facts_keys"]:
        db31_status, db31_evidence = STATUS_MANUAL, "未采集到备份目录与定时任务信息。"
    else:
        backups = ctx["backups"]
        timers = _backup_timers(ctx["timers_text"])
        if backups:
            db31_status = STATUS_PART
            db31_evidence = (
                f"/opt/backups 备份项 {len(backups)} 个（{'、'.join(backups[:4])}）；"
                f"备份相关 timer：{'、'.join(timers) or '未检测到'}；cron.d 任务 {len(ctx['cron_d'])} 个。"
            )
        else:
            db31_status = STATUS_NO
            db31_evidence = "未在 /opt/backups 检测到备份文件；备份相关 timer：" + (
                "、".join(timers) or "未检测到"
            ) + "。"
    items = [
        _item(
            "DB-31", "backup", "8.1.4.9 a)", "本地数据备份与恢复", db31_status, db31_evidence,
            "将各业务应用数据、配置文件纳入统一备份策略，并定期做恢复演练。",
            RISK_MID,
        ),
        _item(
            "DB-32", "backup", "8.1.4.9 b)", "异地实时备份", STATUS_MANUAL,
            "单机只读巡检无法确认异地/网络备份配置，需人工核查备份策略与远端备份目标。",
            "增加异机/异地备份通道，重要数据同步至独立备份服务器。",
            RISK_MID,
        ),
        _item(
            "DB-33", "backup", "8.1.4.9 c)", "重要系统热冗余", STATUS_MANUAL,
            "单机只读巡检无法确认集群/热备部署形态，需人工核查高可用架构。",
            "核心业务可考虑双机热备/负载均衡，保证高可用。",
            RISK_MID,
        ),
    ]
    return items


def _check_center(ctx: dict) -> list[dict]:
    """安全管理中心域（DB-34 ~ DB-35）。"""
    remote_log = ctx["remote_log"]
    monitor = ctx["monitor"]
    if not _ev_has(ctx, "remote_log") and not _ev_has(ctx, "monitor"):
        db34_status, db34_evidence = STATUS_MANUAL, "未采集到远程日志转发与集中监测 agent 信息。"
    else:
        db34_status = STATUS_OK if (remote_log and monitor) else STATUS_NO
        db34_evidence = (
            f"远程日志转发：{'已配置' if remote_log else '未配置'}；"
            f"集中监测 agent：{'、'.join(monitor) if monitor else '未检测到'}。"
        )
    items = [
        _item(
            "DB-34", "center", "8.1.5 d)", "集中管控（日志/监测）", db34_status, db34_evidence,
            "配置 rsyslog 远程日志服务器，部署监控/日志集中采集分析平台（如 Zabbix/ELK）。",
            RISK_MID,
        ),
        _item(
            "DB-35", "center", "8.1.5 a) b)", "系统管理与审计管理分离", STATUS_MANUAL,
            f"管理账户（sudo/wheel 组）：{'、'.join(ctx['sudo_members']) or '无'}；"
            f"三员（系统管理员/安全管理员/审计管理员）分离需人工核查，"
            f"审计能力见安全审计域（auditd {ctx['auditd'].get('state', 'unknown')}）。",
            "建立三员（系统管理员/安全管理员/审计管理员）分立的管理账号与审计机制。",
            RISK_MID,
        ),
    ]
    return items


def _check_manual(_ctx: dict) -> list[dict]:
    """其他层面（DB-36 ~ DB-40，主机侧无法自动核查，列为待人工确认）。"""
    return [
        _item(
            "DB-36", "manual", "8.1.1", "安全物理环境", STATUS_MANUAL,
            "机房、门禁、防盗、防火、防雷、温湿度等物理环境控制：主机侧无法自动核查。",
            "由机房/物业侧提供物理环境合规证明，人工核查。",
        ),
        _item(
            "DB-37", "manual", "8.1.2", "安全通信网络", STATUS_MANUAL,
            "网络架构、带宽冗余、通信传输等网络设备侧控制：主机侧无法自动核查。",
            "核查网络拓扑、交换/路由设备配置，人工核查。",
        ),
        _item(
            "DB-38", "manual", "8.1.3", "安全区域边界", STATUS_MANUAL,
            "边界防护、访问控制、入侵防范、恶意代码防范等边界设备控制：主机侧无法自动核查。",
            "核查边界防火墙/IPS/WAF 策略，人工核查。",
        ),
        _item(
            "DB-39", "manual", "8.1.6–8.1.10", "安全管理制度/机构/人员/建设/运维", STATUS_MANUAL,
            "管理制度、管理机构、人员安全、建设与运维管理等：制度类文档，需人工核查。",
            "按等保测评要求准备制度文件与记录，人工核查。",
        ),
        _item(
            "DB-40", "manual", "8.1.4.10 / 8.1.4.11", "剩余信息保护与个人信息保护",
            STATUS_MANUAL,
            "鉴别信息/敏感数据的存储空间清除、个人信息采集与授权使用：需应用层确认。",
            "确认应用系统对个人信息的最小化采集与加密存储，人工核查。",
        ),
    ]


# ---------------------------------------------------------------------------
# 总入口与汇总
# ---------------------------------------------------------------------------


def evaluate(facts: dict) -> list[dict]:
    """根据 facts（含 dengbao_evidence）生成全部 40 条检查项。"""
    ctx = _build_ctx(facts)
    items: list[dict] = []
    for checker in (
        _check_identity,
        _check_access,
        _check_audit,
        _check_intrusion,
        _check_malware,
        _check_trust,
        _check_integrity,
        _check_confidential,
        _check_backup,
        _check_center,
        _check_manual,
    ):
        items.extend(checker(ctx))
    return items


def summarize(items: list[dict]) -> dict:
    """汇总检查项：总数、四档计数、合规率（符合 / 可判定项）与高风险不符合/部分符合项数。"""
    counts = {STATUS_OK: 0, STATUS_PART: 0, STATUS_NO: 0, STATUS_MANUAL: 0}
    for item in items:
        status = item.get("status", STATUS_MANUAL)
        counts[status] = counts.get(status, 0) + 1
    judgeable = counts[STATUS_OK] + counts[STATUS_PART] + counts[STATUS_NO]
    rate = round(counts[STATUS_OK] / judgeable * 100, 1) if judgeable else 0.0
    high_risk = sum(
        1 for item in items if item.get("risk") == RISK_HIGH and item.get("status") in (STATUS_NO, STATUS_PART)
    )
    return {"total": len(items), "counts": counts, "rate": rate, "high_risk": high_risk}


def summary_sentence(summary: dict) -> str:
    """生成追加到报告摘要末尾的等保自评一句话。"""
    counts = summary.get("counts") or {}
    return (
        f" 等保三级 2.0 主机侧自评：符合 {counts.get(STATUS_OK, 0)} 项、"
        f"部分符合 {counts.get(STATUS_PART, 0)} 项、不符合 {counts.get(STATUS_NO, 0)} 项、"
        f"待人工确认 {counts.get(STATUS_MANUAL, 0)} 项。"
    )


# ---------------------------------------------------------------------------
# 报告章节块装配
# ---------------------------------------------------------------------------

_INTRO_TEXT = (
    "本章依据 GB/T 22239-2019《信息安全技术 网络安全等级保护基本要求》第三级安全通用要求（8.1），"
    "对主机侧可自动核查的控制点进行合规判定；结论分「符合 / 部分符合 / 不符合 / 待人工确认」四档。"
    "物理环境、网络架构、管理制度等非主机侧控制点列为待人工确认。本结果为 SSH 只读采集的自评，"
    "不构成测评机构的正式测评结论。"
)


def build_blocks(items: list[dict]) -> list[dict]:
    """把检查项装配成报告章节块（仅使用既有 kv / table / note 块类型）。"""
    summary = summarize(items)
    counts = summary["counts"]
    total = summary["total"]
    manual = counts.get(STATUS_MANUAL, 0)
    blocks: list[dict] = [
        {"type": "note", "level": "", "text": _INTRO_TEXT},
        {
            "type": "kv",
            "items": [
                ["依据标准", STANDARD],
                ["检查项", f"{total} 项（自动判定 {total - manual} 项 · 待人工确认 {manual} 项）"],
                [STATUS_OK, str(counts.get(STATUS_OK, 0))],
                [STATUS_PART, str(counts.get(STATUS_PART, 0))],
                [STATUS_NO, str(counts.get(STATUS_NO, 0))],
                ["合规率（符合 / 可判定项）", f"{summary['rate']:.1f}%"],
                ["高风险不符合/部分符合项", f"{summary['high_risk']} 项"],
            ],
        },
    ]

    # 控制域统计表
    stat_rows: list[list[str]] = []
    for key, label in DOMAINS:
        domain_items = [i for i in items if i["domain"] == key]
        if not domain_items:
            continue
        c = {s: 0 for s in (STATUS_OK, STATUS_PART, STATUS_NO, STATUS_MANUAL)}
        for item in domain_items:
            c[item["status"]] = c.get(item["status"], 0) + 1
        stat_rows.append(
            [label, str(len(domain_items)), str(c[STATUS_OK]), str(c[STATUS_PART]),
             str(c[STATUS_NO]), str(c[STATUS_MANUAL])]
        )
    blocks.append(
        {
            "type": "table",
            "head": ["控制域", "检查项", "符合", "部分符合", "不符合", "待人工确认"],
            "rows": stat_rows,
        }
    )

    # 按控制域明细
    for key, label in DOMAINS:
        domain_items = [i for i in items if i["domain"] == key]
        if not domain_items:
            continue
        blocks.append({"type": "note", "level": "", "text": f"▍{label}（{len(domain_items)} 项）"})
        blocks.append(
            {
                "type": "table",
                "head": ["编号", "控制条款 / 控制点", "判定", "证据（采集值）", "整改建议"],
                "rows": [
                    [i["id"], f"{i['clause']} {i['title']}", i["status"], i["evidence"], i["advice"]]
                    for i in domain_items
                ],
            }
        )

    blocks.append(
        {
            "type": "note",
            "level": "warn",
            "text": (
                f"以上共 {total} 项检查：符合 {counts.get(STATUS_OK, 0)} 项、部分符合 {counts.get(STATUS_PART, 0)} 项、"
                f"不符合 {counts.get(STATUS_NO, 0)} 项、待人工确认 {manual} 项；可判定项合规率 {summary['rate']:.1f}%。"
                "建议优先整改判定为「不符合」且风险为「高」的控制点。"
            ),
        }
    )
    return blocks
