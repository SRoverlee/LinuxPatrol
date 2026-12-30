"""
Author: SRover Lee
Date: 2026-12-30
Language: Python
Development Environment: VSCode + Claude Code + LongCat-2.6-Flash-Preview
Description: SSH 只读命令执行器：封装 paramiko 连接、sudo 提权与超时预算
    1. 密码认证 + 自动接受主机密钥
    2. 连接超时 / 单命令超时 / 整台主机总时长三重预算
    3. sudo 用表单密码经 stdin 传给 `sudo -S`，失败自动回退普通权限
"""

from __future__ import annotations

import base64
import hashlib
import shlex
import socket
import time

import paramiko

from .errors import AuthenticationError, SshConnectError

# 单条命令 stdout 读取上限（字节），防止被巡检主机持续输出拖垮内存
MAX_OUTPUT_BYTES = 1024 * 1024


class SshRunner:
    """对单台主机执行只读命令的 SSH 执行器。"""

    def __init__(
        self,
        host: str,
        port: int,
        username: str,
        password: str,
        connect_timeout: float = 5.0,
        command_timeout: float = 10.0,
        total_timeout: float = 90.0,
    ) -> None:
        """保存连接参数与超时预算。"""
        self.host = host
        self.port = port
        self.username = username
        self._password = password
        self.connect_timeout = connect_timeout
        self.command_timeout = command_timeout
        self.total_timeout = total_timeout
        self.client: paramiko.SSHClient | None = None
        self.deadline = 0.0
        self.has_sudo = False
        self.timed_out = False
        self.command_timeout_hit = False
        self.host_key_fingerprint = ""
        self.use_pty = False

    def connect(self) -> None:
        """建立 SSH 连接（已记录的 known_hosts 主机密钥会被校验），并尝试启用 sudo。"""
        client = paramiko.SSHClient()
        try:
            client.load_system_host_keys()
        except Exception:  # noqa: BLE001 - 无 known_hosts 文件不影响连接
            pass
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        try:
            client.connect(
                hostname=self.host,
                port=self.port,
                username=self.username,
                password=self._password,
                timeout=self.connect_timeout,
                banner_timeout=self.connect_timeout,
                auth_timeout=self.connect_timeout,
                allow_agent=False,
                look_for_keys=False,
            )
        except paramiko.AuthenticationException as exc:
            client.close()
            raise AuthenticationError("SSH 认证失败：用户名或密码错误") from exc
        except socket.timeout as exc:
            client.close()
            raise SshConnectError(f"SSH 连接超时（{self.connect_timeout:g} 秒）") from exc
        except (paramiko.SSHException, OSError) as exc:
            client.close()
            raise SshConnectError(f"SSH 连接失败：{exc}") from exc

        self.client = client
        self.host_key_fingerprint = self._fingerprint(client)
        self.deadline = time.monotonic() + self.total_timeout
        self._detect_pty()
        self.has_sudo = self._probe_sudo()

    def _detect_pty(self) -> None:
        """探测目标主机是否存在「非交互 shell 守卫」：无 PTY 时命令静默无输出，需改用 PTY。"""
        _, out = self._exec("echo __HOSTINSPECT_PROBE__", 5.0)
        if "__HOSTINSPECT_PROBE__" in out:
            return
        self.use_pty = True
        _, out_pty = self._exec("echo __HOSTINSPECT_PROBE__", 5.0)
        if "__HOSTINSPECT_PROBE__" not in out_pty:
            self.use_pty = False

    @staticmethod
    def _fingerprint(client: paramiko.SSHClient) -> str:
        """取远端主机密钥的 SHA256 指纹（供报告展示、人工比对）。"""
        try:
            transport = client.get_transport()
            key = transport.get_remote_server_key() if transport is not None else None
            if key is None:
                return ""
            digest = hashlib.sha256(key.asbytes()).digest()
            return "SHA256:" + base64.b64encode(digest).decode().rstrip("=")
        except Exception:  # noqa: BLE001 - 取指纹失败不影响巡检
            return ""

    def close(self) -> None:
        """关闭 SSH 连接（幂等）。"""
        if self.client is not None:
            try:
                self.client.close()
            except Exception:  # noqa: BLE001 - 关闭连接失败不影响结果
                pass
            self.client = None

    def _remaining(self) -> float:
        """剩余总时长预算（秒）。"""
        return self.deadline - time.monotonic()

    def _exec(
        self, command: str, timeout: float, with_password: bool = False
    ) -> tuple[int, str]:
        """底层执行：返回 (退出码, stdout 文本)；任何异常都降级为空结果。"""
        if self.client is None:
            return -1, ""
        remaining = self._remaining()
        if remaining <= 0.5:
            self.timed_out = True
            return -1, ""
        limit = max(0.5, min(timeout, remaining))
        try:
            stdin, stdout, stderr = self.client.exec_command(
                command, timeout=limit, get_pty=self.use_pty
            )
        except Exception:  # noqa: BLE001 - 通道异常不中断巡检
            return -1, ""
        if with_password:
            try:
                stdin.write(self._password + "\n")
                stdin.flush()
            except Exception:  # noqa: BLE001 - 写入失败按无权限处理
                pass
        channel = stdout.channel
        try:
            channel.settimeout(limit)
            out = self._read_limited(channel, limit).decode("utf-8", "replace")
            if self.use_pty:
                out = self._clean_pty_output(out, self._password if with_password else "")
            rc = channel.recv_exit_status() if channel.exit_status_ready() else -1
        except socket.timeout:
            if self._remaining() <= 0.5:
                self.timed_out = True
            else:
                self.command_timeout_hit = True
            return -1, ""
        except Exception:  # noqa: BLE001 - 读取失败按空结果处理
            return -1, ""
        finally:
            try:
                channel.close()
            except Exception:  # noqa: BLE001
                pass
        try:
            stderr.close()
        except Exception:  # noqa: BLE001
            pass
        return rc, out

    @staticmethod
    def _clean_pty_output(text: str, password: str = "") -> str:
        """PTY 输出规整：CRLF → LF，并剔除 sudo 密码回显行（按整行匹配）。"""
        out = text.replace("\r\n", "\n").replace("\r", "\n")
        if password:
            out = "\n".join(line for line in out.split("\n") if line.strip() != password.strip())
        return out

    @staticmethod
    def _read_limited(channel, timeout: float) -> bytes:
        """分块读取 stdout（上限 MAX_OUTPUT_BYTES），同时排空 stderr 避免远端写阻塞。"""
        chunks: list[bytes] = []
        total = 0
        deadline = time.monotonic() + timeout
        while True:
            if channel.recv_ready():
                data = channel.recv(65536)
                if data:
                    chunks.append(data)
                    total += len(data)
                    if total >= MAX_OUTPUT_BYTES:
                        break
                    continue
            if channel.recv_stderr_ready():
                channel.recv_stderr(65536)
                continue
            if channel.exit_status_ready():
                # 退出后再尝试读尽缓冲区（避免残留 stdout 丢失）
                while channel.recv_ready() and total < MAX_OUTPUT_BYTES:
                    data = channel.recv(65536)
                    if not data:
                        break
                    chunks.append(data)
                    total += len(data)
                break
            if time.monotonic() > deadline:
                raise socket.timeout()
            time.sleep(0.02)
        return b"".join(chunks)[:MAX_OUTPUT_BYTES]

    def run(self, command: str, timeout: float | None = None) -> str:
        """以当前用户执行只读命令，返回 stdout 文本（失败也会尽量返回已输出内容）。"""
        _, out = self._exec(command, timeout or self.command_timeout)
        return out

    def sudo(self, command: str, timeout: float | None = None) -> str:
        """用 sudo 执行只读命令；无 sudo 权限时返回空串。"""
        if not self.has_sudo:
            return ""
        wrapped = f"sudo -S -p '' sh -c {shlex.quote(command)}"
        _, out = self._exec(wrapped, timeout or self.command_timeout, with_password=True)
        return out

    def _probe_sudo(self) -> bool:
        """探测表单密码能否用于 sudo（成功返回 True）。"""
        rc, _ = self._exec("sudo -S -p '' true", 5.0, with_password=True)
        return rc == 0

    def run_elevated(self, command: str, timeout: float | None = None) -> str:
        """优先 sudo 执行，失败或无权限时回退普通权限。"""
        if self.has_sudo:
            out = self.sudo(command, timeout)
            if out.strip():
                return out
        return self.run(command, timeout)
