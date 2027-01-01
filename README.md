# 四叶主机巡检工具（LinuxPatrol）

**简体中文** | [English](README.en.md) | [日本語](README.ja.md)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB.svg)](https://www.python.org/)
[![Tests](https://img.shields.io/badge/tests-83%2B38%20passed-brightgreen.svg)](#测试)

通过 SSH 只读命令对 Linux / BSD 主机做一次巡检，自动生成 16 章结构化巡检报告（含等保三级 2.0 合规审核），支持 HTML / Markdown / JSON 下载，并可在报告页一键打印 / 另存为 PDF。

![演示界面](演示界面.jpeg)

## 目录

- [功能特性](#功能特性)
- [快速开始](#快速开始)
- [环境变量](#环境变量)
- [接口一览](#接口一览)
- [报告结构](#报告结构)
- [项目结构](#项目结构)
- [测试](#测试)
- [部署参考](#部署参考)
- [安全与隐私](#安全与隐私)
- [已知限制](#已知限制)
- [文档](#文档)
- [许可证](#许可证)

## 功能特性

- **网页表单巡检**：输入 `IP 地址 / 主机名`、`用户名`、`密码`（必填），`项目名`、`SSH 端口`（选填，默认 22），点击即刻巡检。
- **16 章结构化报告**：顶部概览统计卡 + 可折叠章节明细，浏览器查看，或下载 HTML / Markdown / JSON。
- **等保三级 2.0 合规审核**：依据 GB/T 22239-2019 第三级 安全通用要求（8.1），40 个检查项 / 11 个控制域，四档判定（符合 / 部分符合 / 不符合 / 待人工确认）+ 风险等级 + 证据（采集值）+ 整改建议；判定阈值集中在 `inspect_web/core/dengbao.py` 顶部常量。
- **规则化巡检结论**：不调用 LLM，按高 / 中 / 低分级给出结论与建议。
- **跨发行版兼容**：RHEL 系、Debian 系、Arch 系、SUSE 系、BSD 系；按 `/etc/os-release` + `uname` 判族，工具缺失自动回退（`ss`→`netstat`、`ip`→`ifconfig` 等），采不到标「未检测」。
- **非交互 shell 守卫兼容**：目标主机 `.bashrc` 若在无 PTY 时静默退出（典型守卫），执行器会自动探测并改用 PTY 执行，同时对 PTY 回显的 sudo 密码做剔除。
- **浏览器打印 / 另存 PDF**：报告页与独立 HTML 均提供「打印 / 存为 PDF」按钮（`window.print()` + `@media print`），不依赖服务端 Chrome。
- **内存 TTL 存储**：结果只保存在进程内存，默认 60 分钟后自动清除，过期访问返回 404。
- **钴蓝风格界面**：统一样式 token，报告页 / 独立 HTML 共用同一套 CSS。

## 快速开始

```bash
git clone https://github.com/SRoverlee/LinuxPatrol.git
cd Linux主机巡检工具

# 国内镜像（访问 GitHub 较慢时可用）
# git clone https://gitee.com/srover/LinuxPatrol.git

python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

开发运行：

```bash
.venv/bin/python app.py            # 默认监听 http://127.0.0.1:8090（等价于 python -m inspect_web serve）
```

生产运行（waitress）：

```bash
.venv/bin/waitress-serve --host=127.0.0.1 --port=8090 --threads=4 app:app
```

开发调试：`HOSTINSPECT_DEBUG=1 .venv/bin/python app.py`（改用 Flask 开发服务器）。

浏览器打开 <http://127.0.0.1:8090/> 填写表单即可巡检；`GET /healthz` 返回 `{"ok": true, "service": "hostinspect-web"}`。

### 命令行（CLI）

不经过网页，直接在命令行巡检并输出报告（与 Web / REST API 共用同一套采集与报告逻辑）：

```bash
# 输出 Markdown 到标准输出
.venv/bin/python -m inspect_web inspect \
  --address 192.0.2.10 --user operator --password-stdin --project 演示项目 --format md

# 从标准输入读密码（避免密码留在命令行历史中）
printf '%s\n' "$SSH_PASSWORD" | .venv/bin/python -m inspect_web inspect \
  --address 192.0.2.10 --user operator --password-stdin \
  --project 演示项目 --format html -o report.html

# 启动 Web 服务（等价于 python app.py / waitress-serve）
.venv/bin/python -m inspect_web serve --host 127.0.0.1 --port 8090
```

| 参数 | 说明 |
| --- | --- |
| `--address` | 目标主机 IP / 主机名（必填） |
| `--port` | SSH 端口（默认 22） |
| `--user` | SSH 用户名（必填） |
| `--password` / `--password-stdin` | SSH 密码；也可用环境变量 `HOSTINSPECT_PASSWORD` |
| `--project` | 项目名（用于报告标题与文件名） |
| `--format` | 输出格式：`md`（默认）/ `html` / `json` |
| `-o, --output` | 输出文件路径（缺省输出到标准输出） |

退出码：`0` 成功；`1` 巡检失败（输入校验、SSH 认证 / 连接失败等）；`2` 用法或配置错误。

## 环境变量

所有配置都可通过 `HOSTINSPECT_` 前缀环境变量覆盖：

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `HOSTINSPECT_HOST` | `127.0.0.1` | 监听地址 |
| `HOSTINSPECT_PORT` | `8090` | 监听端口（1–65535） |
| `HOSTINSPECT_DEBUG` | `0` | 调试模式（`1/true/yes/on` 开启） |
| `HOSTINSPECT_SECRET_KEY` | 随机 | Flask `SECRET_KEY`，未配置时每次启动随机生成 |
| `HOSTINSPECT_RESULT_TTL_MINUTES` | `60` | 报告保留分钟数（1–1440） |
| `HOSTINSPECT_MAX_CONCURRENT` | `2` | 最大并发巡检数（1–8） |
| `HOSTINSPECT_SSH_CONNECT_TIMEOUT` | `5.0` | SSH 连接超时（秒） |
| `HOSTINSPECT_SSH_COMMAND_TIMEOUT` | `10.0` | 单条命令超时（秒） |
| `HOSTINSPECT_INSPECT_TOTAL_TIMEOUT` | `90.0` | 单台主机巡检总时长上限（秒） |
| `HOSTINSPECT_RATE_LIMIT_PER_MINUTE` | `10` | `/api/inspect` 每客户端 IP 每分钟限流次数（0 关闭） |
| `HOSTINSPECT_QUEUE_TIMEOUT` | `10.0` | 并发已满时排队等待秒数（超时返回 429） |
| `HOSTINSPECT_MAX_RESULTS` | `200` | 内存中最多保留的报告条数（超出淘汰最旧） |
| `HOSTINSPECT_PASSWORD` | 空 | CLI `inspect` 的 SSH 密码（`--password` / `--password-stdin` 优先） |

## 接口一览

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| `GET` | `/` | 首页巡检表单 |
| `POST` | `/api/inspect` | 提交巡检（JSON：`address`、`port`、`username`、`password`、`project`），返回 `id`、`url`、`report_url`、`summary`、`elapsed` |
| `GET` | `/reports/<rid>` | 报告页（钴蓝风格，16 章） |
| `GET` | `/reports/<rid>/download/<fmt>` | 下载报告：`html` / `md` / `json` |
| `GET` | `/api/reports/<rid>` | 以 JSON 返回报告内容（与 `json` 下载同内容） |
| `GET` | `/healthz` / `/api/healthz` | 健康检查 |

常见错误码：`400` 输入校验失败；`401` SSH 认证失败；`404` 报告不存在或已过期 / 不支持的格式；`413` 请求体过大（上限 64 KB）；`429` 触发限流或并发排队超时；`502` 连接目标主机失败；`500` 未预期错误。

## 报告结构

顶部概览统计卡 + 16 章可折叠明细：

1. 主机与身份
2. 操作系统与时间
3. 硬件资源
4. 软件运行时
5. 开发环境
6. 应用环境变量
7. 网络环境
8. 容器与虚拟化
9. Nginx 与 TLS
10. 数据库
11. 已部署服务
12. 端口总览
13. 定时任务与备份
14. 安全现状
15. 等保三级 2.0 合规审核
16. 巡检结论与建议

报告命名：有项目名 → `{项目名}-{YYYYMMDD}-{HHMMSS}`；无项目名 → `{主机名}巡检报告-{YYYYMMDD}-{HHMMSS}`（时间取 Asia/Shanghai）。各下载格式共用同一基本名。

## 项目结构

```
Linux主机巡检工具/
├── app.py                       # 应用入口（开发运行 / WSGI 加载 app）
├── requirements.txt             # Flask / Werkzeug / Jinja2 / waitress / paramiko
├── pyproject.toml               # ruff 检查配置
├── LICENSE                      # MIT
├── README.md / README.en.md / README.ja.md
├── docs/                        # 需求文档 / 方案设计 / 功能实现文档 / 校验与审查报告
├── inspect_web/
│   ├── __init__.py              # create_app、安全响应头、后台清理线程
│   ├── config.py                # Settings、环境变量加载
│   ├── routes.py                # 页面与 API 路由
│   ├── cli.py                   # 命令行入口（inspect / serve）
│   ├── __main__.py              # python -m inspect_web 入口
│   ├── core/
│   │   ├── errors.py            # 自定义异常
│   │   ├── os_detect.py         # 发行版族识别
│   │   ├── ssh_runner.py        # paramiko 执行器（密码认证 + sudo 回退 + PTY 自适应）
│   │   ├── collectors.py        # 16 章只读采集与解析（含等保证据）
│   │   ├── conclusions.py       # 规则化巡检结论
│   │   ├── dengbao.py           # 等保三级 2.0 规则判定与章节块装配
│   │   ├── report_builder.py    # 报告数据模型（HTML/MD/JSON 共用）
│   │   └── renderers.py         # HTML / Markdown / JSON 渲染（PDF 由浏览器打印生成）
│   ├── services/
│   │   ├── store.py             # 内存 TTL 报告存储
│   │   └── inspection_service.py# 输入校验 + 巡检编排
│   ├── templates/               # base / index / report / report_standalone / error
│   └── static/css/ js/          # cobalt.css（钴蓝 token）+ app.css + app.js
└── tests/
    ├── test_core.py             # 核心逻辑测试（83 项）
    ├── test_web.py              # Web 接口测试（43 项）
    └── test_cli.py              # 命令行测试（9 项）
```

## 测试

```bash
.venv/bin/python -W ignore tests/test_core.py
.venv/bin/python -W ignore tests/test_web.py
.venv/bin/python -W ignore tests/test_cli.py
```

- `test_core.py`：输入校验、报告命名、OS 族识别、报告模型（16 章）、渲染、内存存储、等保三级 2.0 判定与阈值口径、SSH 辅助逻辑。
- `test_web.py`：首页 / 健康检查、输入校验错误码、完整巡检链路（打桩采集）、HTML/MD/JSON 下载与打印按钮、PDF 下线 404、结果过期 404、安全响应头、限流 / 413 / 401 / 429、前缀净化、`/api/reports/<rid>` 与 `/api/healthz`。
- `test_cli.py`：`inspect` 三种输出格式与 `-o` 写文件、`--password-stdin` / 环境变量取密码、失败退出码 1、用法错误退出码 2。

代码检查（可选）：

```bash
ruff check .        # 配置见 pyproject.toml（line-length 120，排除 .venv / instance / docs）
```

## 部署参考

- 反向代理子路径示例（nginx）：

```nginx
location /LinuxPatrol/ {
    proxy_pass http://127.0.0.1:8091/;
    proxy_set_header Host              $host;
    proxy_set_header X-Real-IP         $remote_addr;
    proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
    proxy_set_header X-Forwarded-Prefix /LinuxPatrol;
    client_max_body_size 2m;
    proxy_read_timeout 330s;
}
location = /LinuxPatrol { return 301 /LinuxPatrol/; }
```

应用侧使用 `ProxyFix`，会自动识别 `X-Forwarded-Prefix` 并生成带前缀的链接（注意：应用会校验前缀格式，非法值会被忽略）。

- systemd 单元示例：

```ini
[Unit]
Description=LinuxPatrol 主机巡检工具
After=network.target

[Service]
Type=simple
User=www-data
WorkingDirectory=/opt/linuxpatrol/app
EnvironmentFile=/opt/linuxpatrol/conf/linuxpatrol.env
ExecStart=/opt/linuxpatrol/venv/bin/waitress-serve --host=127.0.0.1 --port=8091 --threads=4 app:app
Restart=on-failure
NoNewPrivileges=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
```

- 排障：
  - 子路径 404 / 静态资源 404：确认 nginx 配置了 `proxy_set_header X-Forwarded-Prefix`，且应用使用 `ProxyFix`。
  - 端口占用：`ss -lntp | grep 8091`；可用 `HOSTINSPECT_PORT` 改端口并同步 nginx 上游。
  - 服务日志：`journalctl -u linuxpatrol -n 100 --no-pager`；健康检查 `curl http://127.0.0.1:8091/healthz`。

## 安全与隐私

- 巡检全部使用只读命令，不修改目标主机配置。
- 密码只在本次 SSH 连接的内存中使用，不写日志、不落盘；sudo 密码经 stdin 传入（不出现在命令行）。
- 环境变量只采键名、不采值；报告不包含密码等敏感信息。
- 报告结果仅保存在进程内存，到期自动清除，进程重启即丢失。
- 请求体上限 64 KB；`/api/inspect` 按客户端 IP 限流；地址校验拒绝回环 / 链路本地 / 未指定地址。
- 响应头：`X-Content-Type-Options: nosniff`、`X-Frame-Options: SAMEORIGIN`、`Referrer-Policy: no-referrer`；`/reports/` 与 `/api/` 前缀响应 `Cache-Control: no-store`。

## 已知限制

- 仅支持类 Linux / BSD 系统（依赖 POSIX shell 命令）。
- PDF 由浏览器打印生成（报告页「打印 / 存为 PDF」按钮 → 浏览器打印对话框另存），服务端不提供 `/download/pdf` 直链，也不依赖 Chrome。
- 普通权限采不到的项标注「无权限 / 未检测」，不中断巡检。
- 页面不做登录鉴权（内网工具定位），请勿直接暴露公网。
- 报告仅存内存，服务重启后未过期报告也会丢失。

## 文档

| 文档 | 说明 |
| --- | --- |
| [需求文档](docs/需求文档-四叶主机巡检工具.md) | 功能需求、非功能需求、验收标准与已知限制 |
| [方案设计：等保三级 2.0 审核内容](docs/方案设计-等保三级2.0审核内容.md) | 40 项检查项清单、证据采集与判定口径 |
| [方案设计：PDF 生成方案](docs/方案设计-PDF生成方案.md) | 浏览器打印方案选型与对比 |
| [功能实现文档](docs/功能实现文档-等保三级审核与浏览器打印.md) | 模块结构、实现细节、测试与部署说明 |
| [功能实现文档：CLI 与 API](docs/功能实现文档-CLI与API.md) | 命令行入口、REST API 查询接口的实现、测试与兼容性说明 |
| [校验报告](docs/校验报告-等保审核与浏览器打印.md) | 第一性原理自检、对抗式审查与量化评分 |
| [对抗式审查报告](docs/审查报告-20261230.md) | 代码与文档审查发现及修复记录 |

## 许可证

本项目基于 [MIT License](LICENSE) 开源。欢迎 issue / PR。

---

如有问题或建议，请提交 Issue 或 PR。
