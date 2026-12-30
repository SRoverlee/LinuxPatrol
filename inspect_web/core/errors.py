"""
Author: SRover Lee
Date: 2026-12-30
Language: Python
Development Environment: VSCode + Claude Code + LongCat-2.6-Flash-Preview
Description: 巡检业务异常定义（消息统一简体中文）
    1. 输入校验、SSH 连接、认证、报告过期等异常
    2. 所有异常继承 InspectionError，便于路由层统一处理
"""


class InspectionError(ValueError):
    """巡检业务错误基类。"""


class InputValidationError(InspectionError):
    """表单输入校验失败。"""


class SshConnectError(InspectionError):
    """SSH 连接失败（网络不可达、超时等）。"""


class AuthenticationError(SshConnectError):
    """SSH 认证失败（用户名或密码错误）。"""


class QueueTimeoutError(InspectionError):
    """并发巡检已满，排队等待超时。"""


class ReportNotFoundError(InspectionError):
    """巡检报告不存在或已过期。"""
