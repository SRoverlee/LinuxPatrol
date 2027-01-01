# LinuxPatrol — ホスト点検ツール

[简体中文](README.md) | [English](README.en.md) | **日本語**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB.svg)](https://www.python.org/)
[![Tests](https://img.shields.io/badge/tests-83%2B38%20passed-brightgreen.svg)](#テスト)

SSH の読み取り専用コマンドで Linux / BSD ホストを点検し、16 章構成の点検レポート（GB/T 22239-2019 レベル 3 相当のコンプライアンスチェックを含む）を自動生成します。HTML / Markdown / JSON でのダウンロードに対応し、レポート画面からワンクリックで印刷・PDF 保存もできます。

![デモ画面](演示界面.jpeg)

## 目次

- [機能](#機能)
- [クイックスタート](#クイックスタート)
- [環境変数](#環境変数)
- [API エンドポイント](#api-エンドポイント)
- [レポート構成](#レポート構成)
- [プロジェクト構成](#プロジェクト構成)
- [テスト](#テスト)
- [デプロイ参考](#デプロイ参考)
- [セキュリティとプライバシー](#セキュリティとプライバシー)
- [既知の制限](#既知の制限)
- [ドキュメント](#ドキュメント)
- [ライセンス](#ライセンス)

## 機能

- **Web フォームで点検**：`IP アドレス / ホスト名`、`ユーザー名`、`パスワード`（必須）と、任意の `プロジェクト名`、`SSH ポート`（既定 22）を入力して点検開始。
- **16 章構成の構造化レポート**：上部に概要統計カード、各章は折りたたみ表示。ブラウザで確認、または HTML / Markdown / JSON でダウンロード。
- **レベル 3 コンプライアンスチェック**：GB/T 22239-2019 第 3 級 安全通用要求（8.1）に基づき、40 チェック項目・11 制御ドメインを 4 段階評価（適合 / 一部適合 / 不適合 / 人手確認）＋リスクレベル＋根拠（取得値）＋是正案で判定。しきい値は `inspect_web/core/dengbao.py` 冒頭の定数で集中管理。
- **ルールベースの結論**：LLM は使わず、高 / 中 / 低に分類した結論と推奨事項を生成。
- **ディストリビューション互換**：RHEL 系、Debian 系、Arch 系、SUSE 系、BSD 系に対応。`/etc/os-release` と `uname` でファミリを判定し、ツールが無い場合は自動フォールバック（`ss`→`netstat`、`ip`→`ifconfig` など）。取得できない項目は「未検出」と表示。
- **非対話シェルガード対応**：対象ホストの `.bashrc` が PTY 無しで黙って終了する設定（ガード）の場合、自動的に PTY モードへ切り替えて実行し、PTY にエコーされた sudo パスワードは出力から除去します。
- **ブラウザ印刷 / PDF 保存**：レポート画面と単体 HTML の両方に「印刷 / PDF 保存」ボタン（`window.print()` + `@media print`）を用意。サーバー側の Chrome は不要です。
- **メモリ TTL 保存**：結果はプロセスメモリのみに保持し、既定では 60 分後に自動削除。期限切れのリンクは 404 を返します。
- **コバルトブルーの UI**：共通のデザイントークンでレポート画面と単体 HTML を統一。

## クイックスタート

```bash
git clone https://github.com/SRoverlee/LinuxPatrol.git
cd Linux主机巡检工具

# 中国国内ミラー（GitHub への接続が遅い場合に利用）
# git clone https://gitee.com/srover/LinuxPatrol.git

python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

開発用：

```bash
.venv/bin/python app.py            # 既定で http://127.0.0.1:8090 をリッスン（python -m inspect_web serve と同等）
```

本番用（waitress）：

```bash
.venv/bin/waitress-serve --host=127.0.0.1 --port=8090 --threads=4 app:app
```

デバッグ：`HOSTINSPECT_DEBUG=1 .venv/bin/python app.py`（Flask 開発サーバーを使用）。

ブラウザで <http://127.0.0.1:8090/> を開き、フォームを送信すると点検が開始されます。`GET /healthz` は `{"ok": true, "service": "hostinspect-web"}` を返します。

### コマンドライン（CLI）

Web / REST API と同じ収集・レポートロジックをコマンドラインから直接実行できます：

```bash
# Markdown を標準出力へ
.venv/bin/python -m inspect_web inspect \
  --address 192.0.2.10 --user operator --password-stdin --project demo --format md

# 標準入力からパスワードを読む（シェル履歴に残さない）
printf '%s\n' "$SSH_PASSWORD" | .venv/bin/python -m inspect_web inspect \
  --address 192.0.2.10 --user operator --password-stdin \
  --project demo --format html -o report.html

# Web サービスを起動（python app.py / waitress-serve と同等）
.venv/bin/python -m inspect_web serve --host 127.0.0.1 --port 8090
```

| オプション | 説明 |
| --- | --- |
| `--address` | 対象ホストの IP / ホスト名（必須） |
| `--port` | SSH ポート（既定 22） |
| `--user` | SSH ユーザー名（必須） |
| `--password` / `--password-stdin` | SSH パスワード。環境変数 `HOSTINSPECT_PASSWORD` も可 |
| `--project` | プロジェクト名（レポートのタイトルとファイル名に使用） |
| `--format` | 出力形式：`md`（既定）/ `html` / `json` |
| `-o, --output` | 出力ファイルパス（省略時は標準出力） |

終了コード：`0` 成功；`1` 点検失敗（入力検証、SSH 認証 / 接続失敗など）；`2` 使い方または設定の誤り。

## 環境変数

すべての設定は `HOSTINSPECT_` プレフィックスの環境変数で上書きできます：

| 変数 | 既定値 | 説明 |
| --- | --- | --- |
| `HOSTINSPECT_HOST` | `127.0.0.1` | バインドアドレス |
| `HOSTINSPECT_PORT` | `8090` | バインドポート（1–65535） |
| `HOSTINSPECT_DEBUG` | `0` | デバッグモード（`1/true/yes/on` で有効） |
| `HOSTINSPECT_SECRET_KEY` | ランダム | Flask `SECRET_KEY`（未指定時は起動ごとに自動生成） |
| `HOSTINSPECT_RESULT_TTL_MINUTES` | `60` | レポート保持時間（分、1–1440） |
| `HOSTINSPECT_MAX_CONCURRENT` | `2` | 同時点検の最大数（1–8） |
| `HOSTINSPECT_SSH_CONNECT_TIMEOUT` | `5.0` | SSH 接続タイムアウト（秒） |
| `HOSTINSPECT_SSH_COMMAND_TIMEOUT` | `10.0` | コマンドごとのタイムアウト（秒） |
| `HOSTINSPECT_INSPECT_TOTAL_TIMEOUT` | `90.0` | 1 ホストあたりの点検総時間上限（秒） |
| `HOSTINSPECT_RATE_LIMIT_PER_MINUTE` | `10` | `/api/inspect` のクライアント IP ごとのレート制限（回/分、0 で無効） |
| `HOSTINSPECT_QUEUE_TIMEOUT` | `10.0` | 同時実行が満杯の際の待機時間（超過で 429） |
| `HOSTINSPECT_MAX_RESULTS` | `200` | メモリに保持するレポート数の上限（超過時は最古を削除） |
| `HOSTINSPECT_PASSWORD` | 空 | CLI `inspect` の SSH パスワード（`--password` / `--password-stdin` が優先） |

## API エンドポイント

| メソッド | パス | 説明 |
| --- | --- | --- |
| `GET` | `/` | 点検フォームのトップページ |
| `POST` | `/api/inspect` | 点検開始（JSON：`address`、`port`、`username`、`password`、`project`）。`id`、`url`、`report_url`、`summary`、`elapsed` を返す |
| `GET` | `/reports/<rid>` | レポート画面（16 章） |
| `GET` | `/reports/<rid>/download/<fmt>` | レポートダウンロード：`html` / `md` / `json` |
| `GET` | `/api/reports/<rid>` | レポート内容を JSON で返す（`json` ダウンロードと同じ内容） |
| `GET` | `/healthz` / `/api/healthz` | ヘルスチェック |

主なエラーコード：`400` 入力検証エラー；`401` SSH 認証失敗；`404` レポートが存在しない / 期限切れ / 未対応フォーマット；`413` リクエストボディが大きすぎる（上限 64 KB）；`429` レート制限またはキュー待ちタイムアウト；`502` 対象ホストへ接続できない；`500` 想定外のエラー。

## レポート構成

上部に概要統計カード、以下 16 章の折りたたみ構成：

1. ホストと識別情報
2. OS と時刻
3. ハードウェア
4. ソフトウェアランタイム
5. 開発ツール
6. アプリケーション環境変数
7. ネットワーク
8. コンテナと仮想化
9. Nginx と TLS
10. データベース
11. デプロイ済みサービス
12. ポート概要
13. タイマーとバックアップ
14. セキュリティ現状
15. レベル 3 コンプライアンスチェック
16. 点検の結論と推奨事項

レポート名：プロジェクト名あり → `{プロジェクト名}-{YYYYMMDD}-{HHMMSS}`；なし → `{ホスト名}巡检报告-{YYYYMMDD}-{HHMMSS}`（時刻は Asia/Shanghai）。各ダウンロード形式で基本名は共通です。

## プロジェクト構成

```
Linux主机巡检工具/
├── app.py                       # エントリポイント（開発サーバー / WSGI）
├── requirements.txt             # Flask / Werkzeug / Jinja2 / waitress / paramiko
├── pyproject.toml               # ruff 設定
├── LICENSE                      # MIT
├── README.md / README.en.md / README.ja.md
├── docs/                        # 要件定義・設計・実装・検証・レビュー資料
├── inspect_web/
│   ├── __init__.py              # create_app、セキュリティヘッダー、バックグラウンド削除スレッド
│   ├── config.py                # Settings と環境変数読み込み
│   ├── routes.py                # ページと API のルーティング
│   ├── cli.py                   # コマンドライン入口（inspect / serve）
│   ├── __main__.py              # python -m inspect_web 入口
│   ├── core/
│   │   ├── errors.py            # カスタム例外
│   │   ├── os_detect.py         # ディストリビューションファミリ判定
│   │   ├── ssh_runner.py        # paramiko 実行器（パスワード認証 + sudo フォールバック + PTY 自動検出）
│   │   ├── collectors.py        # 16 章の読み取り専用収集・解析（コンプライアンス根拠を含む）
│   │   ├── conclusions.py       # ルールベースの点検結論
│   │   ├── dengbao.py           # レベル 3 ルール判定と章ブロック生成
│   │   ├── report_builder.py    # レポートモデル（HTML/MD/JSON 共用）
│   │   └── renderers.py         # HTML / Markdown / JSON レンダリング（PDF はブラウザ印刷）
│   ├── services/
│   │   ├── store.py             # メモリ TTL レポートストア
│   │   └── inspection_service.py# 入力検証 + 点検オーケストレーション
│   ├── templates/               # base / index / report / report_standalone / error
│   └── static/css/ js/          # cobalt.css（テーマトークン）+ app.css + app.js
└── tests/
    ├── test_core.py             # コアロジックテスト（83 件）
    ├── test_web.py              # Web API テスト（43 件）
    └── test_cli.py              # コマンドラインテスト（9 件）
```

## テスト

```bash
.venv/bin/python -W ignore tests/test_core.py
.venv/bin/python -W ignore tests/test_web.py
.venv/bin/python -W ignore tests/test_cli.py
```

- `test_core.py`：入力検証、レポート命名、OS ファミリ判定、レポートモデル（16 章）、レンダリング、メモリ保存、レベル 3 判定としきい値、SSH 補助ロジック。
- `test_web.py`：トップページ / ヘルスチェック、入力検証エラーコード、点検フロー全体（収集をスタブ化）、HTML/MD/JSON ダウンロードと印刷ボタン、PDF 404、期限切れ 404、セキュリティヘッダー、レート制限 / 413 / 401 / 429、プレフィックスサニタイズ、`/api/reports/<rid>` と `/api/healthz`。
- `test_cli.py`：`inspect` の 3 出力形式と `-o` ファイル書き出し、`--password-stdin` / 環境変数からのパスワード取得、失敗時終了コード 1、使い方誤り終了コード 2。

Lint（任意）：

```bash
ruff check .        # 設定は pyproject.toml（line-length 120、.venv / instance / docs を除外）
```

## デプロイ参考

- サブパスでのリバースプロキシ例（nginx）：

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

アプリは `ProxyFix` を使用して `X-Forwarded-Prefix` を解釈し、プレフィックス付きの URL を生成します（不正なプレフィックスは無視されます）。

- systemd ユニットの例：

```ini
[Unit]
Description=LinuxPatrol Host Inspection Tool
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

- トラブルシューティング：
  - サブパス 404 / 静的リソース 404：nginx に `proxy_set_header X-Forwarded-Prefix` があるか、アプリが `ProxyFix` を使用しているか確認。
  - ポート使用中：`ss -lntp | grep 8091`。`HOSTINSPECT_PORT` で変更し nginx の上流向き先も更新。
  - ログ：`journalctl -u linuxpatrol -n 100 --no-pager`；ヘルスチェック：`curl http://127.0.0.1:8091/healthz`。

## セキュリティとプライバシー

- 点検コマンドはすべて読み取り専用で、対象ホストを変更しません。
- パスワードは SSH 接続中のメモリでのみ使用し、ログ記録・ディスク保存は行いません。sudo パスワードは標準入力経由で渡します（コマンドラインには現れません）。
- 環境変数はキー名のみ収集し、値は収集しません。レポートに機密情報は含まれません。
- 結果はプロセスメモリのみに保存され、期限後自動削除。再起動で消えます。
- リクエストボディ上限 64 KB；`/api/inspect` はクライアント IP 単位でレート制限；アドレス検証はループバック / リンクローカル / 未指定アドレスを拒否します。
- レスポンスヘッダー：`X-Content-Type-Options: nosniff`、`X-Frame-Options: SAMEORIGIN`、`Referrer-Policy: no-referrer`；`/reports/` と `/api/` は `Cache-Control: no-store`。

## 既知の制限

- Linux / BSD 系のみ対応（POSIX シェルコマンドに依存）。
- PDF はブラウザ印刷で生成（レポート画面の「印刷 / PDF 保存」ボタン → 印刷ダイアログで PDF として保存）。サーバー側の `/download/pdf` は無く、Chrome も不要です。
- 通常権限で取得できない項目は「権限なし / 未検出」と表示し、点検自体は完了します。
- ログイン認証なし（社内ネットワーク向け）。公衆インターネットへの直接公開はしないでください。
- レポートはメモリ保存のみのため、再起動すると未期限切れのレポートも失われます。

## ドキュメント

| ドキュメント | 内容 |
| --- | --- |
| [要件定義](docs/需求文档-四叶主机巡检工具.md) | 機能要件・非機能要件・受入基準・既知の制限 |
| [設計：レベル 3 チェック](docs/方案设计-等保三级2.0审核内容.md) | 40 チェック項目、根拠収集、判定基準 |
| [設計：PDF 生成](docs/方案设计-PDF生成方案.md) | ブラウザ印刷方式の選定と比較 |
| [実装ドキュメント](docs/功能实现文档-等保三级审核与浏览器打印.md) | モジュール構成、実装詳細、テスト、デプロイ |
| [実装ドキュメント：CLI と API](docs/功能实现文档-CLI与API.md) | コマンドライン入口、REST API クエリエンドポイント、テスト、互換性 |
| [検証レポート](docs/校验报告-等保审核与浏览器打印.md) | 自己レビュー、敵対的レビュー、定量評価 |
| [敵対的レビュー](docs/审查报告-20261230.md) | コード・ドキュメントレビュー所見と修正記録 |

## ライセンス

本プロジェクトは [MIT License](LICENSE) で公開されています。Issue / PR を歓迎します。

---

ご質問やご提案は Issue または PR でお知らせください。
