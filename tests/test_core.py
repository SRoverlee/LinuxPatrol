"""
Author: SRover Lee
Date: 2026-12-30
Language: Python
Development Environment: VSCode + Claude Code + LongCat-2.6-Flash-Preview
Description: 核心逻辑测试（脚本式）
    1. 表单校验、报告命名
    2. OS 族识别、报告模型 16 章
    3. HTML / Markdown / JSON 渲染
    4. 内存 TTL 存储、等保三级 2.0 合规判定
"""

from __future__ import annotations

import sys
import time
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from inspect_web.core import dengbao, renderers  # noqa: E402
from inspect_web.core.errors import InputValidationError  # noqa: E402
from inspect_web.core.os_detect import build_os_info, classify_family, parse_os_release  # noqa: E402
from inspect_web.core.report_builder import CST, build_basename, build_report  # noqa: E402
from inspect_web.core.ssh_runner import SshRunner  # noqa: E402
from inspect_web.services.inspection_service import validate_inspection  # noqa: E402
from inspect_web.services.store import MemoryReportStore  # noqa: E402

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


def expect_error(name: str, fn) -> None:
    """断言调用抛出 InputValidationError。"""
    try:
        fn()
    except InputValidationError:
        check(name, True)
    else:
        check(name, False)


def sample_dengbao_evidence() -> dict:
    """构造一份等保三级证据（对应测试服务器 2026-12-30 实测形态）。"""
    return {
        "login_defs": "UMASK 022\nPASS_MAX_DAYS 99999\nPASS_MIN_DAYS 0\nPASS_WARN_AGE 7\nENCRYPT_METHOD SHA512",
        "pam_auth": "auth [success=1 default=ignore] pam_unix.so nullok\nauth requisite pam_deny.so",
        "pam_pw": "password [success=1 default=ignore] pam_unix.so obscure yescrypt",
        "pwquality": "",
        "faillock": "",
        "shadow_empty": "",
        "uid0": "root:0",
        "shadow_age": "operator||20795||99999||",
        "shadow_alg": "1 6",
        "sudoers": (
            "Defaults env_reset\nroot ALL=(ALL:ALL) ALL\n%admin ALL\n%sudo ALL=(ALL:ALL) ALL\n"
            "---grp-sudo\nsudo:x:27:operator"
        ),
        "perms": (
            "640 root:shadow /etc/shadow\n644 root:root /etc/passwd\n440 root:root /etc/sudoers\n"
            "644 root:root /etc/ssh/sshd_config\n600 root:root /etc/ssh/ssh_host_rsa_key"
        ),
        "auditd": "state=inactive\nenabled=not-found\nrules=0",
        "logging": (
            "rsyslog=inactive\njournald=active\njournal_dir=9f3b2256c2a14d7e8f0b1a2c3d4e5f60\n"
            "SystemMaxUse=500M\nlogrotate=10\nvarlog=755 root:root"
        ),
        "tmout": "",
        "mfa": "",
        "updates": "upgradable=50\nunattended=active",
        "malware": "clamav_daemon=inactive\nclamav_freshclam=inactive",
        "crypto": "sda1\nsda2 ext4",
        "integrity": "",
        "remote_log": "",
        "monitor": "",
        "dangerous_svc": "telnet=inactive\nrsh=inactive",
        "pkg_count": "794",
    }


def sample_facts() -> dict:
    """构造一份测试用 facts。"""
    return {
        "hostname": "demo-host",
        "ips": ["10.0.0.5"],
        "gateway": "10.0.0.1",
        "virt": "vmware",
        "uptime_seconds": 123456.0,
        "date": "2026-12-30 10:00:00 +0800",
        "login_user": "root",
        "timezone": "+0800",
        "ntp_sync": "yes",
        "ntp_server": "ntp.aliyun.com",
        "locale": "C.UTF-8",
        "uname": "6.8.0 x86_64",
        "package_mgr": "apt",
        "os": {
            "family": "debian",
            "family_label": "Debian 系",
            "pretty": "Ubuntu 24.04.5 LTS",
            "version": "24.04",
            "kernel": "6.8.0",
            "arch": "x86_64",
            "package_manager": "apt",
            "package_manager_hint": "apt-get",
        },
        "cpu": {"Model name": "Intel Xeon", "Socket(s)": "1"},
        "nproc": 4,
        "mem": {
            "total_mb": 7963,
            "used_mb": 814,
            "available_mb": 7008,
            "swap_total_mb": 4095,
            "swap_used_mb": 0,
        },
        "load": "0.09 0.07 0.05",
        "disks": [
            {
                "fs": "/dev/sda2",
                "type": "ext4",
                "size": "251G",
                "used": "13G",
                "avail": "231G",
                "use_pct": 6,
                "mount": "/",
            }
        ],
        "lsblk": "",
        "runtimes": [{"name": "python3", "path": "/usr/bin/python3", "version": "3.12.3"}],
        "devtools": [],
        "opt_dirs": ["apps"],
        "opt_tools": [],
        "opt_apps": ["b7rota"],
        "venvs": [],
        "env_files": [
            {"path": "/opt/apps/b7rota/conf/x.env", "perm": "-rw-------", "keys": ["SCHEDULE_HOST"]}
        ],
        "interfaces": [{"name": "ens160", "state": "UP", "addrs": "10.0.0.5/24"}],
        "iface_raw": "",
        "routes": ["default via 10.0.0.1"],
        "resolv": ["nameserver 223.5.5.5"],
        "listeners": [
            {"port": 22, "bind": "0.0.0.0", "process": "sshd", "pid": 1},
            {"port": 80, "bind": "0.0.0.0", "process": "nginx", "pid": 2},
            {"port": 443, "bind": "0.0.0.0", "process": "nginx", "pid": 2},
            {"port": 3306, "bind": "127.0.0.1", "process": "mysqld", "pid": 3},
        ],
        "container_tools": [],
        "docker_ps": [],
        "nginx_sites": ["/etc/nginx/conf.d/apps.conf"],
        "nginx_directives": ["server_name demo;"],
        "certs": [
            {
                "path": "/etc/x.crt",
                "subject": "CN=demo",
                "not_after": "Dec 30 12:00:00 2036 GMT",
                "san": "DNS:demo",
            }
        ],
        "db": {"ports": [], "services": {}, "versions": []},
        "services_running": [{"name": "nginx.service", "desc": "nginx"}],
        "services_failed": [],
        "services_enabled": ["nginx.service"],
        "timers": "mysql-backup.timer",
        "cron_d": [],
        "crontab": "",
        "backups": ["/opt/backups/mysql"],
        "sshd": {
            "port": "22",
            "permitrootlogin": "without-password",
            "passwordauthentication": "yes",
            "pubkeyauthentication": "yes",
            "maxauthtries": "6",
            "x11forwarding": "yes",
            "clientaliveinterval": "0",
            "clientalivecountmax": "3",
        },
        "fail2ban": "inactive",
        "users": [{"name": "operator", "uid": "1000", "home": "/home/operator", "shell": "/bin/bash"}],
        "apparmor": "enabled",
        "selinux": "",
        "sudo_cmd": "/usr/bin/sudo",
        "firewall": {
            "ufw": "", "firewalld": "", "iptables_rules": 0, "nft_tables": 0, "active": False, "probed": True,
        },
        "has_sudo": True,
        "dengbao_evidence": sample_dengbao_evidence(),
        "collect_errors": [],
    }


def test_validation() -> None:
    """表单校验。"""
    ok = validate_inspection(
        {"address": "192.0.2.10", "port": "22", "username": "root", "password": "x", "project": ""}
    )
    check("合法 IPv4", ok["address"] == "192.0.2.10" and ok["port"] == 22)

    ok2 = validate_inspection(
        {"address": "host.example.com", "username": "root", "password": "x"}
    )
    check("合法主机名 + 默认端口", ok2["port"] == 22)

    def bad(**kw) -> None:
        """构造一份合法表单后覆盖字段，断言校验失败。"""
        base = {"address": "1.1.1.1", "username": "u", "password": "p", "project": ""}
        base.update(kw)
        expect_error(name, lambda: validate_inspection(base))

    name = "空地址"
    bad(address="")
    name = "地址非法"
    bad(address="bad host!")
    name = "端口越界"
    bad(port=70000)
    name = "端口非数字"
    bad(port="abc")
    name = "端口为布尔"
    bad(port=True)
    name = "端口为浮点"
    bad(port=22.9)
    name = "用户名为空"
    bad(username=" ")
    name = "用户名含空白"
    bad(username="a b")
    name = "密码为空"
    bad(password="")
    name = "项目名过长"
    bad(project="x" * 61)


def test_basename() -> None:
    """报告命名规则。"""
    t = datetime(2026, 12, 30, 10, 30, 0, tzinfo=CST)
    check("有项目名", build_basename("联想测试服务器", "host", t) == "联想测试服务器-20261230-103000")
    check("无项目名", build_basename("", "myhost", t) == "myhost巡检报告-20261230-103000")
    check("项目名清洗", build_basename("a/b:c", "host", t) == "abc-20261230-103000")


def test_os_detect() -> None:
    """OS 族识别。"""
    ubuntu = parse_os_release('PRETTY_NAME="Ubuntu 24.04.5 LTS"\nID=ubuntu\nVERSION_ID="24.04"')
    check("Ubuntu → debian", classify_family(ubuntu) == "debian")
    rocky = parse_os_release('NAME="Rocky Linux"\nID="rocky"\nVERSION_ID="9.4"')
    check("Rocky → rhel", classify_family(rocky) == "rhel")
    arch = parse_os_release("NAME=Arch\nID=arch\n")
    check("Arch → arch", classify_family(arch) == "arch")
    suse = parse_os_release("NAME=openSUSE\nID=opensuse-tumbleweed\n")
    check("SUSE → suse", classify_family(suse) == "suse")
    check("FreeBSD → bsd", classify_family({}, "FreeBSD") == "bsd")
    check("openEuler → rhel", classify_family(parse_os_release("ID=openEuler\n")) == "rhel")
    check("短关键字不误判", classify_family(parse_os_release("ID=solus\nNAME=Solus\n")) != "rhel")
    info = build_os_info(
        {"PRETTY_NAME": "Ubuntu 24.04.5 LTS", "ID": "ubuntu", "VERSION_ID": "24.04"},
        "Linux 6.8.0 x86_64",
        "apt",
    )
    check("build_os_info 标签", info.family_label == "Debian 系" and info.package_manager == "apt")
    info2 = build_os_info({}, "Linux 5.15 x86_64", "")
    check("缺 PRETTY_NAME 回退", info2.pretty == "Linux")


def test_report_model() -> None:
    """报告模型：16 章、统计卡、结论、等保审核。"""
    facts = sample_facts()
    rep = build_report(
        facts,
        address="10.0.0.5",
        port=22,
        username="root",
        project="演示项目",
        generated_at=datetime(2026, 12, 30, 10, 30, 0, tzinfo=CST),
        duration=1.234,
    )
    check("16 章", len(rep["sections"]) == 16)
    check("章节编号", [s["num"] for s in rep["sections"]] == list(range(1, 17)))
    check("统计卡 6 格", len(rep["stats"]) == 6)
    check("风险统计", rep["stats"][5]["k"] == "风险项" and rep["stats"][5]["v"] == str(rep["summary"]["total"]))
    check("摘要非空", bool(rep["summary"]["text"]))
    check("basename", rep["meta"]["basename"] == "演示项目-20261230-103000")
    # 防火墙未启用 / fail2ban 未运行 / SSH 22+密码登录 → 至少 3 条
    check("结论规则生效", len(rep["conclusions"]) >= 3)
    check("第 15 章为等保审核", rep["sections"][14]["title"] == "等保三级 2.0 合规审核")
    check("等保字段完整", rep["dengbao"]["total"] == 40 and sum(rep["dengbao"]["counts"].values()) == 40)
    check("摘要含等保自评", "等保三级 2.0 主机侧自评" in rep["summary"]["text"])
    sec16 = rep["sections"][15]
    check("第 16 章含结论块", any(b["type"] == "conclusions" for b in sec16["blocks"]))


def test_renderers() -> None:
    """三种格式渲染。"""
    rep = build_report(
        sample_facts(),
        address="10.0.0.5",
        port=22,
        username="root",
        project="演示项目",
        generated_at=datetime(2026, 12, 30, 10, 30, 0, tzinfo=CST),
        duration=0.5,
    )
    md = renderers.report_to_markdown(rep)
    check("md 含标题", md.startswith("# 演示项目"))
    check("md 含 16 章", md.count("\n## ") == 17)  # 概览 + 16 章
    check("md 无钴蓝风格字样", "钴蓝风格" not in md)

    js = renderers.report_to_json(rep)
    check("json 可解析", '"sections"' in js and '"meta"' in js)

    html = renderers.report_to_html(rep)
    check("html 文档完整", html.startswith("<!DOCTYPE html>") and "</html>" in html)
    check("html 内联样式", "--brand-600" in html and "<style>" in html)
    check("html 含 16 章", html.count('class="card sec"') == 16)
    check("html 无钴蓝风格字样", "钴蓝风格" not in html)
    check("html 无「项目：」", "项目：" not in html)


def test_store() -> None:
    """内存 TTL 存储。"""
    store = MemoryReportStore(ttl_minutes=60)
    rid = store.save({"meta": {"hostname": "demo"}})
    check("保存后可读", store.get(rid) is not None)
    check("非法 ID 返回 None", store.get("../etc") is None and store.get("zzz") is None)
    check("剩余时间接近 3600", 3590 <= store.remaining_seconds(rid) <= 3600)

    # 手动把过期时间拨到过去，验证读取即删除
    store._records[rid]["expires"] = time.time() - 1
    check("过期后读取返回 None", store.get(rid) is None)
    check("过期记录已删除", store.count() == 0)

    store2 = MemoryReportStore(ttl_minutes=1)
    rid2 = store2.save({"a": 1})
    store2._records[rid2]["expires"] = time.time() - 5
    check("cleanup 删除过期", store2.cleanup() == 1 and store2.count() == 0)

    # 超出 max_records 时淘汰最旧记录
    store3 = MemoryReportStore(ttl_minutes=60, max_records=2)
    first = store3.save({"n": 1})
    store3._records[first]["created"] = time.time() - 10
    second = store3.save({"n": 2})
    third = store3.save({"n": 3})
    check("超上限淘汰最旧", store3.count() == 2 and store3.get(first) is None and store3.get(third) is not None)
    check("次旧仍在", store3.get(second) is not None)


def test_dengbao() -> None:
    """等保三级 2.0 判定：项数、控制域、阈值口径与缺证据降级。"""
    facts = sample_facts()
    items = dengbao.evaluate(facts)
    summary = dengbao.summarize(items)
    check("等保 40 项", len(items) == 40)
    check("检查项编号唯一", len({i["id"] for i in items}) == 40)
    check("四档计数之和", sum(summary["counts"].values()) == 40)
    check("控制域 11 个", len({i["domain"] for i in items}) == 11)
    check("高/中/低风险均有", {i["risk"] for i in items} == {"高", "中", "低"})

    status_map = {i["id"]: i["status"] for i in items}
    check("DB-02 口令复杂度不符合", status_map["DB-02"] == dengbao.STATUS_NO)
    check("DB-04 登录失败处理不符合", status_map["DB-04"] == dengbao.STATUS_NO)
    check("DB-12 root 远程登录部分符合", status_map["DB-12"] == dengbao.STATUS_PART)
    check("DB-13 关键文件权限不符合", status_map["DB-13"] == dengbao.STATUS_NO)
    check("DB-14 摘要算法符合", status_map["DB-14"] == dengbao.STATUS_OK)
    check("DB-24 主机防火墙不符合", status_map["DB-24"] == dengbao.STATUS_NO)
    check("DB-36 物理环境待人工", status_map["DB-36"] == dengbao.STATUS_MANUAL)

    # 阈值口径：PASS_MAX_DAYS 90 且 MIN_DAYS≥1 → 符合；180 → 部分符合
    ev = facts["dengbao_evidence"]
    facts_ok = dict(facts, dengbao_evidence=dict(ev, login_defs="PASS_MAX_DAYS 90\nPASS_MIN_DAYS 1"))
    ok_map = {i["id"]: i["status"] for i in dengbao.evaluate(facts_ok)}
    check("DB-03 90 天符合", ok_map["DB-03"] == dengbao.STATUS_OK)
    facts_part = dict(facts, dengbao_evidence=dict(ev, login_defs="PASS_MAX_DAYS 180\nPASS_MIN_DAYS 0"))
    part_map = {i["id"]: i["status"] for i in dengbao.evaluate(facts_part)}
    check("DB-03 180 天部分符合", part_map["DB-03"] == dengbao.STATUS_PART)

    # 合规率 = 符合 / 可判定项（总项数 − 待人工确认）
    c = summary["counts"]
    judgeable = c[dengbao.STATUS_OK] + c[dengbao.STATUS_PART] + c[dengbao.STATUS_NO]
    check("合规率口径", summary["rate"] == round(c[dengbao.STATUS_OK] / judgeable * 100, 1))

    # 证据缺失时降级为待人工确认（不静默判不符合）
    empty = {k: v for k, v in facts.items() if k != "dengbao_evidence"}
    empty_map = {i["id"]: i["status"] for i in dengbao.evaluate(empty)}
    check("缺证据 DB-01 待人工", empty_map["DB-01"] == dengbao.STATUS_MANUAL)
    check("缺证据 DB-03 待人工", empty_map["DB-03"] == dengbao.STATUS_MANUAL)

    # P0 修复回归：完全空证据时 40 项全部待人工确认
    bare = dengbao.evaluate({"dengbao_evidence": {}, "sshd": {}, "listeners": []})
    check("空证据全 40 项待人工", all(i["status"] == dengbao.STATUS_MANUAL for i in bare))

    # P0 修复回归：DB-32/33/35 改为待人工确认
    check("DB-32 待人工", status_map["DB-32"] == dengbao.STATUS_MANUAL)
    check("DB-33 待人工", status_map["DB-33"] == dengbao.STATUS_MANUAL)
    check("DB-35 待人工", status_map["DB-35"] == dengbao.STATUS_MANUAL)

    # P0 修复回归：/etc/shadow 不可读时 DB-01/DB-09 降级待人工
    unreadable = dict(ev, shadow_empty="__UNREADABLE__", shadow_age="__UNREADABLE__", shadow_alg="__UNREADABLE__")
    unreadable_map = {i["id"]: i["status"] for i in dengbao.evaluate(dict(facts, dengbao_evidence=unreadable))}
    check("shadow 不可读 DB-01 待人工", unreadable_map["DB-01"] == dengbao.STATUS_MANUAL)
    check("shadow 不可读 DB-09 待人工", unreadable_map["DB-09"] == dengbao.STATUS_MANUAL)

    # P0 修复回归：权限过宽（666）判不符合且风险高
    bad_ev = dict(ev, perms=ev["perms"].replace("640 root:shadow /etc/shadow", "666 root:shadow /etc/shadow"))
    bad_item = [i for i in dengbao.evaluate(dict(facts, dengbao_evidence=bad_ev)) if i["id"] == "DB-13"][0]
    check("DB-13 666 不符合且高风险", bad_item["status"] == dengbao.STATUS_NO and bad_item["risk"] == "高")

    # P0 修复回归：auditctl 规则不可用（unavailable）时 DB-16 待人工
    audit_ev = dict(ev, auditd="state=unknown\nenabled=unknown\nrules=unavailable")
    audit_map = {i["id"]: i["status"] for i in dengbao.evaluate(dict(facts, dengbao_evidence=audit_ev))}
    check("auditctl unavailable DB-16 待人工", audit_map["DB-16"] == dengbao.STATUS_MANUAL)

    # P0 修复回归：wheel 组管理员计入 sudo 成员
    wheel_ev = dict(ev, sudoers="root ALL=(ALL:ALL) ALL\n---grp-sudo\nwheel:x:10:operator")
    wheel_map = {i["id"]: i["status"] for i in dengbao.evaluate(dict(facts, dengbao_evidence=wheel_ev))}
    wheel_item = [i for i in dengbao.evaluate(dict(facts, dengbao_evidence=wheel_ev)) if i["id"] == "DB-11"][0]
    check("wheel 组计入管理员", wheel_map["DB-11"] == dengbao.STATUS_PART and "operator" in wheel_item["evidence"])

    # 报告块装配
    blocks = dengbao.build_blocks(items)
    check("等保块含 kv 与表", blocks[0]["type"] == "note" and blocks[1]["type"] == "kv" and any(
        b["type"] == "table" for b in blocks))
    check("等保块汇总文案", "可判定项合规率" in blocks[-1]["text"])


def test_ssh_runner_helpers() -> None:
    """SSH 执行器辅助逻辑：PTY 输出规整与密码回显剔除。"""
    cleaned = SshRunner._clean_pty_output("pw123\r\nuid=0(root)\r\n", "pw123")
    check("PTY 输出去 CRLF", cleaned == "uid=0(root)\n")
    check("PTY 无密码残留", "pw123" not in cleaned)
    same = SshRunner._clean_pty_output("hello\r\n", "")
    check("无密码时不误删", same == "hello\n")


def main() -> None:
    """运行全部核心测试。"""
    print("== test_core ==")
    test_validation()
    test_basename()
    test_os_detect()
    test_report_model()
    test_renderers()
    test_store()
    test_dengbao()
    test_ssh_runner_helpers()
    print(f"通过 {PASSED} 项，失败 {FAILED} 项")
    if FAILED:
        sys.exit(1)


if __name__ == "__main__":
    main()
