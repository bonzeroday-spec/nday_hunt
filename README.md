# nday-hunt

**把“一个 CVE / 一类漏洞”变成“一份带证据、按优先级排序的目标清单”。**

`nday-hunt` 是一个轻量的 1day/nday 测绘与验证工具：

[English](README_EN.md) | 中文

```text
CVE 情报（KEV / NVD / EPSS / nuclei-templates）
        │
        ▼
CVE → CPE（vendor / product / version）→ 关键词
        │
        ▼
免费源测绘（crt.sh / subfinder / urlscan / 搜索引擎 / ZoomEye 等免费额度）
        │
        ▼
httpx 指纹 → nuclei 模板验证 → SQLite 落库 → 评分排序 → top 清单
```

不依赖 FOFA 付费 API；单文件 Python 脚本（仅标准库）+ 本机已安装的 ProjectDiscovery 工具。

> **免责声明：** 本项目仅用于授权的红队演练、安全研究和教育用途。使用前请阅读 [DISCLAIMER.md](DISCLAIMER.md)。

---

## 特性

- **CVE-first 反查**：从 NVD 的 CPE 与 nuclei 模板里提取 vendor/product，自动生成测绘关键词。
- **免费源优先**：CISA KEV、NVD、EPSS、nuclei-templates、crt.sh、subfinder、urlscan、DDG/Bing；可选 ZoomEye / Quake / Hunter 免费额度。
- **模板验证**：按 CVE 精确匹配本机 nuclei 模板，命中带 `matched-at` 证据。
- **SQLite 线索库**：CVE、CPE、模板、资产、命中、任务、查询缓存统一落库。
- **评分清单**：按 KEV / EPSS / CVSS / PoC / 模板命中 / 漏洞类型 / 资产属性打分排序。
- **零常驻服务**：无 Web 服务、无额外数据库、无 Python 第三方依赖。
- **可回退**：仅数据和脚本在本地，路径可用环境变量覆盖。

---

## 环境要求

| 组件 | 是否需要 | 说明 |
|---|---|---|
| Python 3.9+ | 必须 | 只用标准库 |
| curl | 必须 | 所有 HTTP 请求（支持 socks5h 代理） |
| nuclei + nuclei-templates | 必须（验证阶段） | 模板建议放 `~/nuclei-templates` |
| httpx | 建议 | 存活探测 + 技术栈指纹 |
| subfinder | 建议 | 被动子域枚举 |

安装示例（macOS / Linux）：

```bash
brew install nuclei httpx subfinder
nuclei -update-templates
```

---

## 快速开始

```bash
# 用本仓库页面的 Code 按钮复制 clone 地址，替换下面的 <YOUR_REPO_URL>
git clone <YOUR_REPO_URL> nday-hunt
cd nday-hunt
chmod +x nday_hunt.py

# 1) 同步漏洞情报（KEV + NVD + EPSS + 本机 nuclei 模板）
python3 nday_hunt.py sync --days 14

# 2) 按 CVE 找相似目标（免费源）
python3 nday_hunt.py find --cve CVE-2024-3400 --domain example.com --sources auto --limit 200

# 3) 用 nuclei 模板验证
python3 nday_hunt.py match --run <run_id>

# 4) 输出“值得打”清单
python3 nday_hunt.py top --run <run_id> --limit 20 --out runs/nday-hunt/top.md

# 或者一键全流程
python3 nday_hunt.py hunt --cve CVE-2024-3400 --domain example.com --top 20
```

按产品 / 漏洞类型找：

```bash
python3 nday_hunt.py find --product "某OA" --sources auto
python3 nday_hunt.py find --class rce --sources auto
```

---

## 子命令

| 命令 | 作用 |
|---|---|
| `sync` | 拉 CISA KEV / NVD / EPSS，索引本机 nuclei 模板 |
| `find` | 按 CVE / 产品 / 漏洞类型生成关键词并从免费源找候选资产 |
| `match` | 按 CVE 选择 nuclei 模板验证候选资产 |
| `top` | 对命中结果打分排序，输出 Markdown + JSON |
| `hunt` | `find` + `match` + `top` 一键执行 |
| `status` | 查看库统计、最近任务、工具与 key 可用性 |
| `selftest` | 本地 fixture 全链路自测（不碰外网） |

查看帮助：

```bash
python3 nday_hunt.py --help
python3 nday_hunt.py find --help
```

---

## 配置

优先级：环境变量 > `~/.nday-hunt/config.json`（或 `NDAY_HUNT_CONFIG` 指定的文件）> 默认值。

```bash
export ZOOMEYE_KEY="..."
export QUAKE_KEY="..."
export HUNTER_KEY="..."
export NVD_API_KEY="..."      # 可选：提高 NVD 速率
export URLSCAN_KEY="..."      # 可选
export HTTPS_PROXY="socks5h://127.0.0.1:9050"   # 代理（建议）
```

`~/.nday-hunt/config.json` 示例（也可直接复制 `config.example.json`）：

```json
{
  "env": {
    "ZOOMEYE_KEY": "",
    "ZOOMEYE_API_BASE": "https://api.zoomeye.ai",
    "QUAKE_KEY": "",
    "HUNTER_KEY": "",
    "NVD_API_KEY": "",
    "URLSCAN_KEY": ""
  }
}
```

其他路径相关变量：

| 变量 | 作用 | 默认 |
|---|---|---|
| `NDAY_HUNT_HOME` | 数据目录（DB / 配置） | `~/.nday-hunt` |
| `NDAY_HUNT_CONFIG` | 配置文件路径 | `~/.nday-hunt/config.json` |
| `NDAY_HUNT_TOOLKIT_DIR` | ProjectDiscovery 工具目录 | `~/.nday-hunt/tools` / PATH |
| `NDAY_HUNT_TEMPLATES_DIR` | nuclei 模板目录 | `~/nuclei-templates` |
| `NDAY_HUNT_UA` | 自定义 User-Agent | 内置 Chrome UA |
| `--db` | SQLite 路径 | `~/.nday-hunt/nday.db` |
| `--runs-dir` | 产物目录 | `./runs/nday-hunt` |
| `--proxy` | 代理地址（`none` 直连，忽略环境代理） | `HTTPS_PROXY` / `HTTP_PROXY` / `ALL_PROXY` |

---

## 免费数据源

### 漏洞情报

| 来源 | 说明 |
|---|---|
| CISA KEV | 在野利用漏洞清单，无需 key |
| NVD API 2.0 | CVE、CPE（vendor/product/version）、CVSS |
| EPSS | 漏洞被利用概率 |
| nuclei-templates | 本机模板索引，CVE ↔ 模板 ↔ 产品 |

### 测绘 / 发现

| 源 | 类型 | 是否需要 key |
|---|---|---|
| crt.sh | 证书透明（按域名） | 否 |
| subfinder | 被动子域枚举 | 否（多源聚合） |
| urlscan.io | 免费搜索 API | 否（可选 key） |
| DDG / Bing | 网页检索 | 否（可能触发反爬） |
| ZoomEye | 空间测绘（`api.zoomeye.ai` v2） | 需要 `ZOOMEYE_KEY`（按额度） |
| Quake（360） | 空间测绘 | 需要 `QUAKE_KEY` |
| Hunter（奇安信） | 空间测绘 | 需要 `HUNTER_KEY` |

说明：

- ZoomEye v2 已使用 `POST https://api.zoomeye.ai/v2/search`（`qbase64`，`API-KEY` 头）。
- urlscan / DDG / 平台查询会缓存到 `source_query` 表（24 小时）；crt.sh 与 subfinder 不走缓存。
- 没有平台 key 时，主要依赖 crt.sh / subfinder / urlscan / 搜索引擎 + 自建主动扫描。
- 使用 `--proxy none` 时会显式禁用环境变量代理，保证直连。

---

## 评分

```text
score = KEV * 30
      + EPSS * 50
      + CVSS * 5
      + PoC * 20
      + 有 nuclei 模板 * 15
      + nuclei 命中（confirmed）* 25
      + 互联网 URL * 5
      + RCE / 未授权 / 上传 / SQLi 类型 * 20
      + 标题/技术栈含 OA、VPN、ERP 等关键词 * 15
```

- `candidate`：httpx 技术栈/标题里命中产品关键词，属于指纹猜测。
- `confirmed`：nuclei 模板命中，带 `matched-at` 证据。
- `top` 按 `(url, cve)` 聚合，`confirmed` 覆盖 `candidate`，按分数降序。

`poc` 字段为预留项；当前版本不会自动回填 PoC 存在性。

---

## 数据库

SQLite 表（默认 `~/.nday-hunt/nday.db`）：

| 表 | 内容 |
|---|---|
| `cves` | CVE、标题、厂商、产品、CVSS、EPSS、KEV、漏洞类型 |
| `cve_products` | NVD CPE：vendor / product / 版本区间 |
| `templates` | 本机 nuclei 模板 ↔ CVE ↔ 产品 |
| `assets` | URL / IP / 端口 / 标题 / 技术栈 |
| `matches` | 资产 × CVE × 模板 × 证据 × 状态 |
| `runs` / `run_assets` | 任务参数、统计、产物目录与关联资产 |
| `source_query` | 免费源查询缓存（含结果 JSON，24h） |

常用查询：

```bash
sqlite3 ~/.nday-hunt/nday.db "select cve, product, cvss, epss, kev from cves order by kev desc, epss desc limit 20;"
sqlite3 ~/.nday-hunt/nday.db "select url, cve, status, evidence from matches join assets on assets.id = matches.asset_id order by matches.id desc limit 20;"
```

---

## 输出示例

`top` 会输出 Markdown 表格（同时写 `top.json`）：

```text
# Nday Hunt — 值得打清单（2026-01-01T00:00:00Z）

| # | 目标 | CVE | 等级 | 置信度 | 评分 | 依据 | 下一步 |
|---|---|---|---|---|---|---|---|
| 1 | https://oa.example.com | CVE-2024-XXXX | critical | confirmed | 209.0 | KEV=1 EPSS=0.90 CVSS=9.8；template @ ... | 直接复核利用 |
```

---

## 自测

```bash
python3 nday_hunt.py selftest
```

会在本地起一个 fixture HTTP 服务、生成临时 DB 和 nuclei 模板，完整跑 `find → httpx → nuclei → match → top`，不访问外网。

---

## 项目结构

```text
nday-hunt/
├── nday_hunt.py                 # 主程序
├── skills/nday-hunt/SKILL.md    # 给 Agent / Skill 系统用的调用说明
├── scripts/uninstall.sh         # 清理本地数据（可选）
├── config.example.json
├── .gitignore
├── LICENSE
├── README.md                    # 中文
├── README_EN.md                 # English
└── DISCLAIMER.md                # 免责声明（中英）
```

Agent 集成：把 `skills/nday-hunt/SKILL.md` 放进你的 Agent skill 目录（例如 `.agents/skills/nday-hunt/SKILL.md`），或把本仓库作为 skill 根目录。

---

## 已知限制

- 免费源的覆盖范围小于 FOFA 付费版；没有平台 key 时主要靠域名种子 + 被动源 + 自建主动扫描。
- DDG / Bing 在部分出口（尤其 Tor）会触发反爬，可能返回 0 结果。
- crt.sh 在代理出口下可能较慢（分钟级）。
- NVD 无 key 时有速率限制（约 5 请求 / 30 秒）。
- nuclei 命中只代表模板层面的响应匹配，利用前仍需人工复核版本、配置和补丁状态。
- `poc` 字段未自动回填。

---

## 免责声明

本项目是面向红队演练与安全研究的工具，仅可在你拥有或已获得明确书面授权的资产上使用。
不得用于任何违法或未经授权的行为。完整声明见 [DISCLAIMER.md](DISCLAIMER.md)。

---

## License

[MIT](LICENSE)
