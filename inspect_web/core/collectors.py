"""
Author: SRover Lee
Date: 2026-12-30
Language: Python
Development Environment: VSCode + Claude Code + LongCat-2.6-Flash-Preview
Description: 16 章巡检采集器：所有命令均为只读，按发行版族做降级兼容
    1. 通过 SSH 执行分段探测脚本并解析成 facts 字典
    2. 兼容 RHEL / Debian / Arch / SUSE / BSD 系（工具缺失时自动回退）
    3. 采集失败不中断，缺失项以空值或「未检测」呈现
"""

from __future__ import annotations

import re
import shlex
from dataclasses import asdict

from .os_detect import OsInfo, build_os_info, parse_os_release

# 分段标记：echo '===NAME'
_MARKER_RE = re.compile(r"(?m)^===([A-Z0-9_]+)\s*$")
_PROC_RE = re.compile(r'\("([^"]+)",pid=(\d+)')


def split_blocks(text: str) -> dict[str, str]:
    """把 `===NAME` 分隔的脚本输出切成 {小写名: 文本}。"""
    parts = _MARKER_RE.split(text or "")
    out: dict[str, str] = {}
    for i in range(1, len(parts) - 1, 2):
        out[parts[i].lower()] = parts[i + 1].strip("\n").strip()
    return out


# ---------------------------------------------------------------------------
# 探测脚本（纯 POSIX sh，2>/dev/null 容错；缺失命令不会导致整体失败）
# ---------------------------------------------------------------------------

_BASE_SCRIPT = r"""
echo '===HOSTNAME'; hostname 2>/dev/null || uname -n 2>/dev/null
echo '===IPS'; (hostname -I 2>/dev/null || ip -4 -o addr show scope global 2>/dev/null | awk '{print $4}' | cut -d/ -f1) | tr ' ' '\n' | grep -v '^$' | head -10
echo '===GATEWAY'; ip route 2>/dev/null | awk '/^default/{print $3; exit}'
echo '===VIRT'; systemd-detect-virt 2>/dev/null || echo unknown
echo '===UPTIME'; cat /proc/uptime 2>/dev/null | awk '{print $1}'
echo '===DATE'; date '+%Y-%m-%d %H:%M:%S %Z' 2>/dev/null
echo '===USER'; id -un 2>/dev/null
echo '===TIMEZONE'; TZ=$(timedatectl show -p Timezone --value 2>/dev/null | head -1); [ -z "$TZ" ] && TZ=$(cat /etc/timezone 2>/dev/null | head -1); echo "$TZ"
echo '===NTPSYNC'; timedatectl show -p NTPSynchronized --value 2>/dev/null | head -1
echo '===NTPSERVER'; timedatectl show-timesync --property=ServerName --value 2>/dev/null | head -1
echo '===LOCALE'; echo "${LANG:-unknown}"
echo '===OS_RELEASE'; cat /etc/os-release 2>/dev/null || cat /etc/redhat-release 2>/dev/null
echo '===UNAME'; uname -srm 2>/dev/null
echo '===PACKAGE_MGR'; for c in dpkg rpm pacman zypper apk pkg; do command -v $c >/dev/null 2>&1 && echo $c && break; done
"""

_HARDWARE_SCRIPT = r"""
echo '===CPU'; (lscpu 2>/dev/null | grep -E '^(Architecture|Model name|CPU\(s\)|Thread\(s\) per core|Core\(s\) per socket|Socket\(s\))') || (grep -m1 'model name' /proc/cpuinfo 2>/dev/null)
echo '===NPROC'; nproc 2>/dev/null || grep -c ^processor /proc/cpuinfo 2>/dev/null
echo '===MEM'; if command -v free >/dev/null 2>&1; then free -m | head -3; else head -5 /proc/meminfo 2>/dev/null; fi
echo '===LOAD'; cat /proc/loadavg 2>/dev/null || uptime 2>/dev/null
echo '===DF'; if df -hT >/dev/null 2>&1; then df -hT | head -20; else df -h 2>/dev/null | head -20; fi
echo '===LSBLK'; lsblk -o NAME,SIZE,TYPE,MOUNTPOINT 2>/dev/null | head -20
"""

_RUNTIME_SCRIPT = r"""
echo '===RUNTIMES'
for c in python3 python nginx git mysql mysqld mariadb redis-server curl wget vim jq htop tmux node npm docker podman; do
  command -v "$c" >/dev/null 2>&1 || continue
  if [ "$c" = "nginx" ]; then
    v=$(nginx -v 2>&1 | head -1 | tr -d '\r')
  else
    v=$("$c" --version 2>&1 | head -1 | tr -d '\r')
    [ -z "$v" ] && v=$("$c" -version 2>&1 | head -1 | tr -d '\r')
  fi
  printf '%s||%s||%s\n' "$c" "$(command -v "$c")" "$v"
done
if command -v java >/dev/null 2>&1; then
  printf 'java||%s||%s\n' "$(command -v java)" "$(java -version 2>&1 | head -1 | tr -d '\r')"
fi
"""

_DEVTOOLS_SCRIPT = r"""
echo '===DEVTOOLS'
for c in gcc g++ make cmake mvn go rustc php composer; do
  command -v "$c" >/dev/null 2>&1 || continue
  if [ "$c" = "go" ]; then
    v=$(go version 2>&1 | head -1 | tr -d '\r')
  else
    v=$("$c" --version 2>&1 | head -1 | tr -d '\r')
    [ -z "$v" ] && v=$("$c" -version 2>&1 | head -1 | tr -d '\r')
  fi
  printf '%s||%s||%s\n' "$c" "$(command -v "$c")" "$v"
done
echo '===OPT_DIRS'; ls -1 /opt 2>/dev/null | head -30
echo '===OPT_TOOLS'; ls -1 /opt/tools 2>/dev/null | head -20
echo '===OPT_APPS'; ls -1 /opt/apps 2>/dev/null | head -30
echo '===VENVS'; ls -d /opt/apps/*/venv /opt/*/venv 2>/dev/null | head -20
"""

_ENV_SCRIPT = r"""
echo '===ENV_FILES'
ls -1 /opt/apps/*/conf/*.env /opt/*/conf/*.env /etc/*.env 2>/dev/null | head -30
for f in $(ls -1 /opt/apps/*/conf/*.env /opt/*/conf/*.env /etc/*.env 2>/dev/null | head -30); do
  echo "---FILE $f"
  ls -l "$f" 2>/dev/null | awk '{print $1, $3, $4}'
  grep -vE '^[[:space:]]*(#|$)' "$f" 2>/dev/null | sed -n 's/^[[:space:]]*\([A-Za-z_][A-Za-z0-9_]*\)=.*/\1/p' | head -80
done
"""

_NETWORK_SCRIPT = r"""
echo '===IFACE'; ip -br addr 2>/dev/null | head -20 || ifconfig 2>/dev/null | head -40
echo '===ROUTE'; ip route 2>/dev/null | head -10
echo '===RESOLV'; grep -vE '^[[:space:]]*(#|$)' /etc/resolv.conf 2>/dev/null | head -10
echo '===LISTEN'; (ss -tlnp 2>/dev/null || netstat -tlnp 2>/dev/null) | head -80
"""

_CONTAINER_SCRIPT = r"""
echo '===CONTAINER_TOOLS'
for c in docker podman nerdctl containerd ctr kubectl; do command -v $c >/dev/null 2>&1 && printf '%s||%s\n' "$c" "$(command -v $c)"; done
echo '===DOCKER_PS'
docker ps --format '{{.Names}}||{{.Image}}||{{.Status}}' 2>/dev/null | head -20
"""

_NGINX_SCRIPT = r"""
echo '===NGINX_SITES'
ls -1 /etc/nginx/conf.d/*.conf /etc/nginx/sites-enabled/* 2>/dev/null | head -30
echo '===NGINX_DIRECTIVES'
grep -hE '^[[:space:]]*(server_name|listen|proxy_pass|ssl_certificate|ssl_certificate_key)[[:space:]]' /etc/nginx/conf.d/*.conf /etc/nginx/sites-enabled/* 2>/dev/null | head -60
echo '===NGINX_SSL'
ls -1 /etc/nginx/ssl/*.crt /opt/apps/_shared/ssl/*.crt 2>/dev/null | head -20
"""

_DB_SCRIPT = r"""
echo '===DB_PORTS'; (ss -tlnp 2>/dev/null || netstat -tlnp 2>/dev/null) | grep -E ':(3306|5432|6379|27017)[[:space:]]' | head -10
echo '===DB_SERVICES'
for s in mysql mariadb postgresql redis-server mongod; do systemctl is-active $s >/dev/null 2>&1 && printf '%s||active\n' "$s"; done
echo '===DB_VERSIONS'
command -v mysql >/dev/null 2>&1 && mysql --version 2>/dev/null | head -1
command -v psql >/dev/null 2>&1 && psql --version 2>/dev/null | head -1
command -v redis-server >/dev/null 2>&1 && redis-server --version 2>/dev/null | head -1
"""

_SERVICE_SCRIPT = r"""
echo '===RUNNING'; systemctl list-units --type=service --state=running --no-legend --no-pager 2>/dev/null | head -40
echo '===FAILED'; systemctl --failed --no-legend --no-pager 2>/dev/null | head -20
echo '===ENABLED'; systemctl list-unit-files --state=enabled --no-legend --no-pager 2>/dev/null | head -40
"""

_SCHEDULE_SCRIPT = r"""
echo '===TIMERS'; systemctl list-timers --no-legend --no-pager 2>/dev/null | head -20
echo '===CRON_D'; ls -1 /etc/cron.d 2>/dev/null | head -20
echo '===CRONTAB'; crontab -l 2>/dev/null | head -20
echo '===BACKUPS'; ls -1 /opt/backups 2>/dev/null | head -20
"""

_SECURITY_SCRIPT = r"""
echo '===SSHD'; (sshd -T 2>/dev/null | grep -iE '^(port|permitrootlogin|passwordauthentication|pubkeyauthentication|maxauthtries|x11forwarding|permitemptypasswords|clientaliveinterval|clientalivecountmax|allowusers|allowgroups|logingracetime)[[:space:]]' | head -20) || (grep -iE '^[[:space:]]*(Port|PermitRootLogin|PasswordAuthentication|PubkeyAuthentication|MaxAuthTries|X11Forwarding|PermitEmptyPasswords|ClientAliveInterval|ClientAliveCountMax|AllowUsers|AllowGroups|LoginGraceTime)[[:space:]]' /etc/ssh/sshd_config 2>/dev/null | head -20)
echo '===FAIL2BAN'; systemctl is-active fail2ban 2>/dev/null || true
echo '===USERS'; awk -F: '$3>=1000 && $3<65534 {print $1"||"$3"||"$6"||"$7}' /etc/passwd 2>/dev/null | head -20
echo '===AA'; [ -r /sys/module/apparmor/parameters/enabled ] && cat /sys/module/apparmor/parameters/enabled 2>/dev/null || echo unavailable
echo '===SELINUX'; getenforce 2>/dev/null || echo unavailable
echo '===SUDO'; command -v sudo >/dev/null 2>&1 && echo yes || echo no
"""

# 等保三级主机侧证据采集（只读；sudo 提权执行）
_DENGBAO_SCRIPT = r"""
echo '===LOGIN_DEFS'
grep -E '^[[:space:]]*(PASS_MAX_DAYS|PASS_MIN_DAYS|PASS_WARN_AGE|PASS_MIN_LEN|ENCRYPT_METHOD|UMASK)' /etc/login.defs 2>/dev/null
echo '===PAM_AUTH'
grep -hvE '^[[:space:]]*(#|$)' /etc/pam.d/common-auth /etc/pam.d/system-auth 2>/dev/null | head -30
echo '===PAM_PW'
grep -hvE '^[[:space:]]*(#|$)' /etc/pam.d/common-password /etc/pam.d/system-auth 2>/dev/null | head -30
echo '===PWQUALITY'
grep -hvE '^[[:space:]]*(#|$)' /etc/security/pwquality.conf 2>/dev/null | head -20
echo '===FAILLOCK'
grep -hvE '^[[:space:]]*(#|$)' /etc/security/faillock.conf 2>/dev/null | head -20
echo '===SHADOW_EMPTY'
if [ -r /etc/shadow ]; then awk -F: '($2==""){print $1}' /etc/shadow 2>/dev/null; else echo '__UNREADABLE__'; fi
echo '===UID0'
awk -F: '$3==0{print $1":"$3}' /etc/passwd 2>/dev/null
echo '===SHADOW_AGE'
if [ -r /etc/shadow ]; then awk -F: '($2 ~ /^\$/) {print $1"||"$3"||"$5"||"$8}' /etc/shadow 2>/dev/null | head -30; else echo '__UNREADABLE__'; fi
echo '===SHADOW_ALG'
if [ -r /etc/shadow ]; then awk -F: '($2 ~ /^\$/) {split($2,a,"$"); print a[2]}' /etc/shadow 2>/dev/null | sort | uniq -c; else echo '__UNREADABLE__'; fi
echo '===SUDOERS'
grep -rhvE '^[[:space:]]*(#|$)' /etc/sudoers /etc/sudoers.d/ 2>/dev/null | head -20
echo '---grp-sudo'
getent group sudo wheel admin 2>/dev/null
echo '===PERMS'
stat -c '%a %U:%G %n' /etc/shadow /etc/passwd /etc/sudoers /etc/ssh/sshd_config /etc/ssh/ssh_host_rsa_key /etc/ssh/ssh_host_ed25519_key 2>/dev/null
echo '===AUDITD'
printf 'state=%s\n' "$(systemctl is-active auditd 2>/dev/null || echo unknown)"
printf 'enabled=%s\n' "$(systemctl is-enabled auditd 2>/dev/null || echo unknown)"
if command -v auditctl >/dev/null 2>&1 && [ "$(id -u)" = "0" ]; then printf 'rules=%s\n' "$(auditctl -l 2>/dev/null | wc -l)"; else printf 'rules=unavailable\n'; fi
echo '===LOGGING'
printf 'rsyslog=%s\n' "$(systemctl is-active rsyslog 2>/dev/null || echo unknown)"
printf 'journald=%s\n' "$(systemctl is-active systemd-journald 2>/dev/null || echo unknown)"
printf 'journal_dir=%s\n' "$(ls /var/log/journal 2>/dev/null | head -1)"
grep -hE '^[[:space:]]*(Storage|SystemMaxUse|MaxRetentionSec)' /etc/systemd/journald.conf 2>/dev/null
printf 'logrotate=%s\n' "$(ls /etc/logrotate.d 2>/dev/null | wc -l)"
printf 'varlog=%s\n' "$(stat -c '%a %U:%G' /var/log 2>/dev/null)"
echo '===TMOUT'
grep -rhn 'TMOUT' /etc/profile /etc/profile.d/ /etc/bash.bashrc 2>/dev/null | head -5
echo '===MFA'
grep -rlE 'pam_google_authenticator|pam_oath|pam_duo|pam_u2f' /etc/pam.d 2>/dev/null | head -5
echo '===UPDATES'
if command -v apt >/dev/null 2>&1; then
  printf 'upgradable=%s\n' "$(apt list --upgradable 2>/dev/null | grep -c upgradable)"
  printf 'unattended=%s\n' "$(systemctl is-active unattended-upgrades 2>/dev/null || echo unknown)"
elif command -v dnf >/dev/null 2>&1; then
  printf 'upgradable=%s\n' "$(dnf -q check-update 2>/dev/null | grep -c '^[a-zA-Z0-9]')"
  printf 'unattended=%s\n' "$(systemctl is-active dnf-automatic 2>/dev/null || echo unknown)"
else
  printf 'upgradable=unavailable\nunattended=unknown\n'
fi
echo '===MALWARE'
command -v clamscan clamdscan freshclam 2>/dev/null
printf 'clamav_daemon=%s\n' "$(systemctl is-active clamav-daemon 2>/dev/null || echo unknown)"
printf 'clamav_freshclam=%s\n' "$(systemctl is-active clamav-freshclam 2>/dev/null || echo unknown)"
echo '===CRYPTO'
lsblk -f 2>/dev/null | awk '{print $1, $2, $3}'
echo '===INTEGRITY'
command -v aide debsums 2>/dev/null
echo '===REMOTE_LOG'
grep -rhnE '^[[:space:]]*[^#].*@@?' /etc/rsyslog.conf /etc/rsyslog.d/ 2>/dev/null | head -5
echo '===MONITOR'
systemctl list-units --type=service --state=running --no-legend 2>/dev/null | awk '{print $1}' | grep -iE 'zabbix|prometheus|node_exporter|netdata|telegraf|datadog|monit|ossec|wazuh' | head -5
echo '===DANGEROUS_SVC'
printf 'telnet=%s\n' "$(systemctl is-active telnet.socket 2>/dev/null || echo unknown)"
printf 'rsh=%s\n' "$(systemctl is-active rsh.socket 2>/dev/null || echo unknown)"
dpkg -l 2>/dev/null | awk '/^ii/ && $2 ~ /^(telnetd|rsh-server|tftp-server|xinetd)$/ {print "pkg="$2}' | head -5
echo '===PKG_COUNT'
if command -v dpkg >/dev/null 2>&1; then dpkg -l 2>/dev/null | grep -c '^ii'; elif command -v rpm >/dev/null 2>&1; then rpm -qa 2>/dev/null | wc -l; else echo 0; fi
"""

_FIREWALL_SCRIPT = (
    "if command -v ufw >/dev/null 2>&1; then echo UFW; ufw status 2>/dev/null | head -3; fi; "
    "if command -v firewall-cmd >/dev/null 2>&1; then echo FIREWALLD; firewall-cmd --state 2>/dev/null; fi; "
    "if command -v iptables >/dev/null 2>&1; then echo IPTABLES; iptables -S 2>/dev/null | grep -cE '^-(A|I) '; fi; "
    "if command -v nft >/dev/null 2>&1; then echo NFT; nft list tables 2>/dev/null | wc -l; fi; "
    "echo PROBE_DONE"
)


# ---------------------------------------------------------------------------
# 解析工具
# ---------------------------------------------------------------------------


def _first_line(text: str) -> str:
    """返回第一行非空文本。"""
    for raw in (text or "").splitlines():
        s = raw.strip()
        if s:
            return s
    return ""


def _to_int(text: str) -> int | None:
    """文本转整数，失败返回 None。"""
    try:
        return int(str(text).strip().split()[0])
    except (ValueError, IndexError):
        return None


def parse_cpu(text: str) -> dict[str, str]:
    """解析 lscpu 的「键: 值」输出。"""
    info: dict[str, str] = {}
    for raw in (text or "").splitlines():
        if ":" not in raw:
            continue
        key, _, value = raw.partition(":")
        info[key.strip()] = value.strip()
    return info


def parse_free(text: str) -> dict[str, int]:
    """解析 free -m 输出（含 fallback /proc/meminfo 的前 5 行）。"""
    result: dict[str, int] = {}
    lines = (text or "").splitlines()
    for raw in lines:
        parts = raw.split()
        if not parts:
            continue
        if parts[0] == "Mem:" and len(parts) >= 7:
            result["total_mb"] = _to_int(parts[1]) or 0
            result["used_mb"] = _to_int(parts[2]) or 0
            result["free_mb"] = _to_int(parts[3]) or 0
            result["available_mb"] = _to_int(parts[6]) or 0
        elif parts[0] == "Swap:" and len(parts) >= 3:
            result["swap_total_mb"] = _to_int(parts[1]) or 0
            result["swap_used_mb"] = _to_int(parts[2]) or 0
    if "total_mb" not in result:
        # fallback：/proc/meminfo 的 MemTotal / MemFree / MemAvailable（kB → MB）
        info: dict[str, int] = {}
        for raw in lines:
            if ":" not in raw:
                continue
            key, _, value = raw.partition(":")
            kb = _to_int(value) or 0
            if key.strip() in ("MemTotal", "MemFree", "MemAvailable", "SwapTotal", "SwapFree"):
                info[key.strip()] = kb // 1024
        if info:
            result["total_mb"] = info.get("MemTotal", 0)
            result["free_mb"] = info.get("MemFree", 0)
            result["available_mb"] = info.get("MemAvailable", info.get("MemFree", 0))
            result["used_mb"] = max(0, result["total_mb"] - result.get("available_mb", 0))
    return result


def parse_df(text: str) -> list[dict]:
    """解析 df -hT / df -h 输出，返回挂载点列表。"""
    rows: list[dict] = []
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("Filesystem") or line.startswith("文件系统"):
            continue
        parts = line.split()
        if len(parts) < 5:
            continue
        pct_idx = next((i for i, p in enumerate(parts) if p.endswith("%") and p[:-1].isdigit()), None)
        if pct_idx is None or pct_idx < 3:
            continue
        size = parts[pct_idx - 3] if pct_idx >= 3 else ""
        used = parts[pct_idx - 2]
        avail = parts[pct_idx - 1]
        fs_type = parts[1] if pct_idx >= 5 else ""
        mount = " ".join(parts[pct_idx + 1 :])
        rows.append(
            {
                "fs": parts[0],
                "type": fs_type,
                "size": size,
                "used": used,
                "avail": avail,
                "use_pct": int(parts[pct_idx][:-1]),
                "mount": mount or "/",
            }
        )
    return rows


def parse_triple_lines(text: str) -> list[dict]:
    """解析 `name||path||version` 形式的三段行。"""
    rows: list[dict] = []
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        parts = line.split("||")
        while len(parts) < 3:
            parts.append("")
        rows.append({"name": parts[0].strip(), "path": parts[1].strip(), "version": parts[2].strip()})
    return rows


def parse_env_files(text: str) -> list[dict]:
    """解析 `---FILE path` 分段的 env 文件键名列表（只保留键名，不含值）。"""
    files: list[dict] = []
    current: dict | None = None
    for raw in (text or "").splitlines():
        line = raw.rstrip()
        if line.startswith("---FILE "):
            current = {"path": line[len("---FILE ") :].strip(), "perm": "", "keys": []}
            files.append(current)
        elif current is not None and line.strip():
            if not current["perm"] and (line.startswith("-") or line.startswith("d")):
                current["perm"] = line.strip()
            elif re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", line.strip()):
                current["keys"].append(line.strip())
    return files


def parse_interfaces(text: str) -> list[dict]:
    """解析 `ip -br addr` 输出；解析失败时原样返回空列表。"""
    rows: list[dict] = []
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        parts = line.split(None, 2)
        if len(parts) < 2:
            continue
        rows.append({"name": parts[0], "state": parts[1], "addrs": parts[2] if len(parts) > 2 else ""})
    return rows


def parse_listeners(text: str) -> list[dict]:
    """解析 ss -tlnp / netstat -tlnp 输出，返回端口监听列表。"""
    rows: list[dict] = []
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line:
            continue
        parts = line.split()
        if not parts:
            continue
        if parts[0].upper() == "LISTEN" and len(parts) >= 4:
            local = parts[3]
        elif parts[0].startswith("tcp") and len(parts) >= 4:
            local = parts[3]
        else:
            continue
        port = _port_of(local)
        if port is None:
            continue
        host = local.rpartition(":")[0].strip("[]") or "*"
        match = _PROC_RE.search(line)
        if match:
            process, pid = match.group(1), int(match.group(2))
        else:
            last = parts[-1]
            if "/" in last:
                pid_str, _, process = last.partition("/")
                pid = _to_int(pid_str) or 0
            else:
                process, pid = "", 0
        rows.append({"port": port, "bind": host, "process": process, "pid": pid})
    rows.sort(key=lambda r: (r["port"], r["bind"]))
    return rows


def _port_of(token: str) -> int | None:
    """从 `0.0.0.0:80` 这类 token 中取出端口号。"""
    _, _, port = token.rpartition(":")
    return _to_int(port) if port.isdigit() else None


def parse_units(text: str) -> list[dict]:
    """解析 systemctl list-units 的输出。"""
    units: list[dict] = []
    for raw in (text or "").splitlines():
        line = raw.strip().lstrip("●").strip()
        if not line:
            continue
        parts = line.split(None, 4)
        if len(parts) < 5 or not parts[0].endswith(".service"):
            continue
        units.append({"name": parts[0], "desc": parts[4].strip()})
    return units


def parse_failed_units(text: str) -> list[str]:
    """解析 systemctl --failed 输出，返回失败单元名列表。"""
    result: list[str] = []
    for raw in (text or "").splitlines():
        line = raw.strip().lstrip("●").strip()
        if not line:
            continue
        token = next((part for part in line.split() if part.endswith(".service")), "")
        if token:
            result.append(token)
    return result


def parse_sshd(text: str) -> dict[str, str]:
    """解析 sshd -T / sshd_config 的配置项（键统一小写）。"""
    result: dict[str, str] = {}
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) == 2:
            result[parts[0].lower()] = parts[1].strip()
    return result


def parse_certs(runner, paths_text: str) -> list[dict]:
    """对每个 .crt 路径读取 subject / notAfter / SAN。"""
    certs: list[dict] = []
    for raw in (paths_text or "").splitlines():
        path = raw.strip()
        if not path:
            continue
        quoted = shlex.quote(path)
        out = runner.run(
            f"openssl x509 -in {quoted} -noout -subject -enddate 2>/dev/null; "
            f"openssl x509 -in {quoted} -noout -text 2>/dev/null | grep -A1 'Subject Alternative Name' | tail -1"
        )
        subject = ""
        not_after = ""
        san = ""
        lines = [x.strip() for x in (out or "").splitlines() if x.strip()]
        for i, line in enumerate(lines):
            if line.lower().startswith("subject"):
                subject = line.split("=", 1)[-1].strip() if "=" in line else line
            elif line.lower().startswith("notafter"):
                not_after = line.split("=", 1)[-1].strip() if "=" in line else line
            elif "DNS:" in line or "IP Address:" in line:
                san = line
        certs.append({"path": path, "subject": subject, "not_after": not_after, "san": san})
    return certs


# ---------------------------------------------------------------------------
# 总入口
# ---------------------------------------------------------------------------


def collect_facts(runner) -> dict:
    """执行完整巡检采集，返回 facts 字典（所有值均为纯数据，无对象引用）。"""
    facts: dict = {"collect_errors": []}

    # 先采集安全 / 防火墙 / 等保证据：总时长预算有限时，优先保证关键安全数据完整
    security = split_blocks(runner.run_elevated(_SECURITY_SCRIPT, timeout=25.0))
    firewall_text = runner.run_elevated(_FIREWALL_SCRIPT, timeout=15.0)
    dengbao_text = runner.run_elevated(_DENGBAO_SCRIPT, timeout=25.0)

    base = split_blocks(runner.run(_BASE_SCRIPT, timeout=20.0))
    hw = split_blocks(runner.run(_HARDWARE_SCRIPT, timeout=25.0))
    runtime = split_blocks(runner.run(_RUNTIME_SCRIPT, timeout=25.0))
    dev = split_blocks(runner.run(_DEVTOOLS_SCRIPT, timeout=25.0))
    env = split_blocks(runner.run(_ENV_SCRIPT, timeout=20.0))
    net = split_blocks(runner.run_elevated(_NETWORK_SCRIPT, timeout=25.0))
    containers = split_blocks(runner.run(_CONTAINER_SCRIPT, timeout=15.0))
    nginx = split_blocks(runner.run(_NGINX_SCRIPT, timeout=20.0))
    db = split_blocks(runner.run(_DB_SCRIPT, timeout=20.0))
    services = split_blocks(runner.run(_SERVICE_SCRIPT, timeout=20.0))
    schedule = split_blocks(runner.run(_SCHEDULE_SCRIPT, timeout=20.0))

    # ---- 主机身份 / 操作系统 ----
    facts["hostname"] = _first_line(base.get("hostname", ""))
    facts["ips"] = [x.strip() for x in base.get("ips", "").splitlines() if x.strip()]
    facts["gateway"] = _first_line(base.get("gateway", ""))
    facts["virt"] = _first_line(base.get("virt", "")) or "unknown"
    facts["uptime_seconds"] = _to_float(base.get("uptime", ""))
    facts["date"] = _first_line(base.get("date", ""))
    facts["login_user"] = _first_line(base.get("user", ""))
    facts["timezone"] = _first_line(base.get("timezone", ""))
    facts["ntp_sync"] = _first_line(base.get("ntpsync", ""))
    facts["ntp_server"] = _first_line(base.get("ntpserver", ""))
    facts["locale"] = _first_line(base.get("locale", ""))
    facts["uname"] = _first_line(base.get("uname", ""))
    facts["package_mgr"] = _first_line(base.get("package_mgr", ""))

    os_release_text = base.get("os_release", "")
    os_release = parse_os_release(os_release_text)
    os_info: OsInfo = build_os_info(
        os_release, facts["uname"], facts["package_mgr"]
    )
    facts["os"] = asdict(os_info)

    # ---- 硬件资源 ----
    facts["cpu"] = parse_cpu(hw.get("cpu", ""))
    facts["nproc"] = _to_int(hw.get("nproc", ""))
    facts["mem"] = parse_free(hw.get("mem", ""))
    facts["load"] = " ".join(_first_line(hw.get("load", "")).split()[:3])
    facts["disks"] = parse_df(hw.get("df", ""))
    facts["lsblk"] = hw.get("lsblk", "")

    # ---- 软件运行时 / 开发环境 ----
    facts["runtimes"] = parse_triple_lines(runtime.get("runtimes", ""))
    facts["devtools"] = parse_triple_lines(dev.get("devtools", ""))
    facts["opt_dirs"] = _lines(dev.get("opt_dirs", ""))
    facts["opt_tools"] = _lines(dev.get("opt_tools", ""))
    facts["opt_apps"] = _lines(dev.get("opt_apps", ""))
    facts["venvs"] = _lines(dev.get("venvs", ""))

    # ---- 环境变量（仅键名） ----
    facts["env_files"] = parse_env_files(env.get("env_files", ""))

    # ---- 网络 ----
    facts["interfaces"] = parse_interfaces(net.get("iface", ""))
    facts["iface_raw"] = net.get("iface", "")
    facts["routes"] = _lines(net.get("route", ""))
    facts["resolv"] = _lines(net.get("resolv", ""))
    facts["listeners"] = parse_listeners(net.get("listen", ""))

    # ---- 容器与虚拟化 ----
    facts["container_tools"] = _lines(containers.get("container_tools", ""))
    facts["docker_ps"] = _lines(containers.get("docker_ps", ""))

    # ---- Nginx / TLS ----
    facts["nginx_sites"] = _lines(nginx.get("nginx_sites", ""))
    facts["nginx_directives"] = _lines(nginx.get("nginx_directives", ""))
    facts["certs"] = parse_certs(runner, nginx.get("nginx_ssl", ""))

    # ---- 数据库 ----
    facts["db"] = {
        "ports": parse_listeners(db.get("db_ports", "")),
        "services": _parse_service_states(db.get("db_services", "")),
        "versions": _lines(db.get("db_versions", "")),
    }

    # ---- 已部署服务 / 调度 / 备份 ----
    facts["services_running"] = parse_units(services.get("running", ""))
    facts["services_failed"] = parse_failed_units(services.get("failed", ""))
    facts["services_enabled"] = _lines(services.get("enabled", ""))

    facts["timers"] = schedule.get("timers", "")
    facts["cron_d"] = _lines(schedule.get("cron_d", ""))
    facts["crontab"] = schedule.get("crontab", "")
    facts["backups"] = _lines(schedule.get("backups", ""))

    # ---- 安全现状 ----
    facts["sshd"] = parse_sshd(security.get("sshd", ""))
    facts["fail2ban"] = _first_line(security.get("fail2ban", "")) or "unknown"
    facts["users"] = _parse_users(security.get("users", ""))
    facts["apparmor"] = _first_line(security.get("aa", ""))
    facts["selinux"] = _first_line(security.get("selinux", ""))
    facts["sudo_cmd"] = _first_line(security.get("sudo", ""))
    facts["firewall"] = _parse_firewall(firewall_text)
    facts["dengbao_evidence"] = split_blocks(dengbao_text)

    facts["has_sudo"] = bool(getattr(runner, "has_sudo", False))
    facts["host_key_fingerprint"] = getattr(runner, "host_key_fingerprint", "")
    facts["use_pty"] = bool(getattr(runner, "use_pty", False))
    if getattr(runner, "timed_out", False):
        facts["collect_errors"].append("巡检总时长上限已到，部分项目未采集")
    if getattr(runner, "command_timeout_hit", False):
        facts["collect_errors"].append("部分命令执行超时，对应采集项可能不完整")
    return facts


def _to_float(text: str) -> float | None:
    """文本转浮点数，失败返回 None。"""
    try:
        return float(str(text).strip().split()[0])
    except (ValueError, IndexError):
        return None


def _lines(text: str) -> list[str]:
    """按行拆分并去掉空行。"""
    return [x.strip() for x in (text or "").splitlines() if x.strip()]


def _parse_service_states(text: str) -> dict[str, str]:
    """解析 `name||active` 形式。"""
    result: dict[str, str] = {}
    for raw in (text or "").splitlines():
        if "||" in raw:
            name, _, state = raw.partition("||")
            if name.strip():
                result[name.strip()] = state.strip()
    return result


def _parse_users(text: str) -> list[dict]:
    """解析 `name||uid||home||shell` 行。"""
    users: list[dict] = []
    for raw in (text or "").splitlines():
        parts = raw.split("||")
        if len(parts) >= 4:
            users.append(
                {"name": parts[0].strip(), "uid": parts[1].strip(), "home": parts[2].strip(), "shell": parts[3].strip()}
            )
    return users


def _parse_firewall(text: str) -> dict:
    """解析防火墙探测脚本输出，判断是否存在有效防护。"""
    result = {"ufw": "", "firewalld": "", "iptables_rules": 0, "nft_tables": 0, "active": False, "probed": False}
    section = ""
    for raw in (text or "").splitlines():
        line = raw.strip()
        if line == "PROBE_DONE":
            result["probed"] = True
            continue
        if line in ("UFW", "FIREWALLD", "IPTABLES", "NFT"):
            section = line
            continue
        if not line:
            continue
        if section == "UFW":
            if not result["ufw"] and line.lower().startswith("status:"):
                result["ufw"] = line
        elif section == "FIREWALLD":
            if not result["firewalld"]:
                result["firewalld"] = line
        elif section == "IPTABLES":
            result["iptables_rules"] = _to_int(line) or 0
        elif section == "NFT":
            result["nft_tables"] = _to_int(line) or 0

    ufw_active = "active" in result["ufw"].lower() and "inactive" not in result["ufw"].lower()
    fwd_active = result["firewalld"].lower().strip() == "running"
    result["active"] = bool(ufw_active or fwd_active or result["iptables_rules"] > 0 or result["nft_tables"] > 0)
    return result
