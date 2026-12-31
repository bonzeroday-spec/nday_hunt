---
name: nday-hunt
description: 1day/nday CVE 情报 → 免费资产测绘 → 指纹/nuclei 验证 → SQLite → 评分排序的目标清单
whenToUse: 当你想按 CVE / 产品 / 漏洞类型找相似目标，或在没有 FOFA 付费 API 的情况下做 Nday 测绘、落库并产出“值得打”清单时
---

# nday-hunt

把“一个 CVE 或一类漏洞”变成“一份带证据、按优先级排序的目标清单”。

## 准备

```bash
python3 nday_hunt.py status
```

依赖：`curl`（必需）、`nuclei`、`httpx`、`subfinder`（后两者建议安装），模板建议放在 `~/nuclei-templates`。

## 标准流程

### 1. 同步情报

```bash
python3 nday_hunt.py sync --days 14
```

只拉一个 CVE：

```bash
python3 nday_hunt.py sync --sources nvd --cve CVE-2024-XXXX
```

### 2. 找候选（免费源）

```bash
python3 nday_hunt.py find --cve CVE-2024-XXXX --domain example.com --sources auto --limit 200
```

可用源：

- `ct`：crt.sh 证书透明（按域名）
- `subfinder`：被动子域枚举
- `urlscan`：urlscan.io 免费搜索 API
- `ddg`：DuckDuckGo / Bing 网页检索
- `platforms`：ZoomEye / Quake / Hunter（配置 key 后启用）
- `url`：手工候选（`--url`，可重复）

按产品 / 漏洞类型：

```bash
python3 nday_hunt.py find --product "某OA" --sources auto
python3 nday_hunt.py find --class rce --sources auto
```

### 3. nuclei 验证

```bash
python3 nday_hunt.py match --run <run_id>
```

也支持指定模板：`--template path/to/template.yaml`。

### 4. 输出清单

```bash
python3 nday_hunt.py top --run <run_id> --limit 20 --out runs/nday-hunt/top.md
```

输出 Markdown 表格 + `top.json`（目标 URL、CVE、等级、置信度、评分、依据、下一步）。

### 一键

```bash
python3 nday_hunt.py hunt --cve CVE-2024-XXXX --domain example.com --top 20
```

## 数据与配置

- 数据目录：`~/.nday-hunt`（可用 `NDAY_HUNT_HOME` 覆盖）
- 数据库：`~/.nday-hunt/nday.db`
- 配置：`~/.nday-hunt/config.json`（见 `config.example.json`）
- 环境变量：`ZOOMEYE_KEY`、`QUAKE_KEY`、`HUNTER_KEY`、`NVD_API_KEY`、`URLSCAN_KEY`、`HTTPS_PROXY`

## 注意

- 主动流量（httpx / nuclei）默认走 `HTTPS_PROXY`；本机/内网地址自动直连。
- 免费平台额度有限，查询结果会缓存 24 小时。
- 命中后的正式落库请接入你自己的资产库/漏洞库；`nday.db` 是线索库。
- 本技能仅用于授权的红队演练、安全研究与教育用途；不得用于任何违法或未授权行为。详见仓库根目录 `DISCLAIMER.md`。
