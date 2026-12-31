# nday-hunt

**Turn a CVE (or a class of vulnerabilities) into an evidence-backed, prioritized target list.**

`nday-hunt` is a lightweight 1day/nday asset-discovery and verification tool:

```text
CVE intelligence (KEV / NVD / EPSS / nuclei-templates)
        │
        ▼
CVE → CPE (vendor / product / version) → keywords
        │
        ▼
Free-source discovery (crt.sh / subfinder / urlscan / search engines / ZoomEye free tier)
        │
        ▼
httpx fingerprint → nuclei template verification → SQLite → scoring → top list
```

No paid FOFA API required. One Python file (standard library only) plus locally
installed ProjectDiscovery tools.

[中文](README.md) | English

> **Disclaimer:** This project is intended for authorized red-team engagements,
> security research, and education only. Read [DISCLAIMER.md](DISCLAIMER.md) before use.

---

## Features

- **CVE-first pivoting**: extracts vendor/product from NVD CPE records and nuclei
  templates to generate discovery keywords automatically.
- **Free sources first**: CISA KEV, NVD, EPSS, nuclei-templates, crt.sh, subfinder,
  urlscan, DuckDuckGo/Bing; optional ZoomEye / Quake / Hunter free tiers.
- **Template verification**: matches the local nuclei template for the exact CVE
  and keeps the `matched-at` evidence.
- **SQLite lead database**: CVEs, CPEs, templates, assets, matches, runs, and query
  cache in one place.
- **Ranked output**: scores by KEV / EPSS / CVSS / PoC / template hit / vulnerability
  class / asset attributes.
- **No long-running services**: no web server, no external database, no Python
  third-party dependencies.
- **Reversible**: scripts and data stay local; paths are environment-overridable.

---

## Requirements

| Component | Required | Notes |
|---|---|---|
| Python 3.9+ | Yes | standard library only |
| curl | Yes | all HTTP requests (supports socks5h proxies) |
| nuclei + nuclei-templates | Yes (verification stage) | templates recommended at `~/nuclei-templates` |
| httpx | Recommended | liveness probing + tech fingerprinting |
| subfinder | Recommended | passive subdomain enumeration |

Install example (macOS / Linux):

```bash
brew install nuclei httpx subfinder
nuclei -update-templates
```

---

## Quick Start

```bash
# Copy the clone URL from the repository's Code button and replace <YOUR_REPO_URL>
git clone <YOUR_REPO_URL> nday-hunt
cd nday-hunt
chmod +x nday_hunt.py

# 1) Sync vulnerability intelligence (KEV + NVD + EPSS + local nuclei templates)
python3 nday_hunt.py sync --days 14

# 2) Find similar targets for a CVE using free sources
python3 nday_hunt.py find --cve CVE-2024-3400 --domain example.com --sources auto --limit 200

# 3) Verify candidates with nuclei templates
python3 nday_hunt.py match --run <run_id>

# 4) Output the ranked target list
python3 nday_hunt.py top --run <run_id> --limit 20 --out runs/nday-hunt/top.md

# Or run the whole chain in one command
python3 nday_hunt.py hunt --cve CVE-2024-3400 --domain example.com --top 20
```

Find by product or vulnerability class:

```bash
python3 nday_hunt.py find --product "Some OA" --sources auto
python3 nday_hunt.py find --class rce --sources auto
```

---

## Subcommands

| Command | Purpose |
|---|---|
| `sync` | Pull CISA KEV / NVD / EPSS and index local nuclei templates |
| `find` | Generate keywords from CVE / product / class and discover candidates from free sources |
| `match` | Select nuclei templates for the CVE and verify candidate assets |
| `top` | Score, rank, and output Markdown + JSON |
| `hunt` | `find` + `match` + `top` in one command |
| `status` | Show DB stats, recent runs, tool and key availability |
| `selftest` | Offline end-to-end self-test with a local fixture |

Help:

```bash
python3 nday_hunt.py --help
python3 nday_hunt.py find --help
```

---

## Configuration

Precedence: environment variables > `~/.nday-hunt/config.json` (or the file named by
`NDAY_HUNT_CONFIG`) > defaults.

```bash
export ZOOMEYE_KEY="..."
export QUAKE_KEY="..."
export HUNTER_KEY="..."
export NVD_API_KEY="..."      # optional: higher NVD rate limit
export URLSCAN_KEY="..."      # optional
export HTTPS_PROXY="socks5h://127.0.0.1:9050"   # proxy (recommended)
```

Example `~/.nday-hunt/config.json` (or copy `config.example.json`):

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

Other path-related variables:

| Variable | Purpose | Default |
|---|---|---|
| `NDAY_HUNT_HOME` | data directory (DB / config) | `~/.nday-hunt` |
| `NDAY_HUNT_CONFIG` | config file path | `~/.nday-hunt/config.json` |
| `NDAY_HUNT_TOOLKIT_DIR` | ProjectDiscovery tools directory | `~/.nday-hunt/tools` / PATH |
| `NDAY_HUNT_TEMPLATES_DIR` | nuclei templates directory | `~/nuclei-templates` |
| `NDAY_HUNT_UA` | custom User-Agent | built-in Chrome UA |
| `--db` | SQLite path | `~/.nday-hunt/nday.db` |
| `--runs-dir` | artifact directory | `./runs/nday-hunt` |
| `--proxy` | proxy URL (`none` = direct, ignores env proxies) | `HTTPS_PROXY` / `HTTP_PROXY` / `ALL_PROXY` |

---

## Free Data Sources

### Vulnerability intelligence

| Source | Description |
|---|---|
| CISA KEV | Known exploited vulnerabilities, no key required |
| NVD API 2.0 | CVE, CPE (vendor/product/version), CVSS |
| EPSS | Exploitation probability |
| nuclei-templates | Local template index, CVE ↔ template ↔ product |

### Discovery

| Source | Type | Key required |
|---|---|---|
| crt.sh | Certificate transparency (by domain) | No |
| subfinder | Passive subdomain enumeration | No (multi-source) |
| urlscan.io | Free search API | No (optional key) |
| DDG / Bing | Web search | No (may hit anti-bot) |
| ZoomEye | Cyberspace search (`api.zoomeye.ai` v2) | `ZOOMEYE_KEY` (quota-based) |
| Quake (360) | Cyberspace search | `QUAKE_KEY` |
| Hunter (Qianxin) | Cyberspace search | `HUNTER_KEY` |

Notes:

- ZoomEye v2 uses `POST https://api.zoomeye.ai/v2/search` (`qbase64`, `API-KEY` header).
- urlscan / DDG / platform queries are cached in the `source_query` table for 24 hours;
  crt.sh and subfinder are not cached.
- Without platform keys, discovery relies on crt.sh / subfinder / urlscan / search
  engines plus your own active scanning.
- `--proxy none` explicitly disables environment proxies for direct connections.

---

## Scoring

```text
score = KEV * 30
      + EPSS * 50
      + CVSS * 5
      + PoC * 20
      + has nuclei template * 15
      + nuclei confirmed * 25
      + internet URL * 5
      + RCE / unauth / upload / SQLi class * 20
      + OA / VPN / ERP keywords in title or tech * 15
```

- `candidate`: product keyword matched in httpx tech/title (fingerprint guess).
- `confirmed`: nuclei template matched, with `matched-at` evidence.
- `top` aggregates by `(url, cve)`; `confirmed` overrides `candidate`, sorted descending.

The `poc` field is reserved; the current version does not auto-populate PoC availability.

---

## Database

SQLite tables (default `~/.nday-hunt/nday.db`):

| Table | Contents |
|---|---|
| `cves` | CVE, title, vendor, product, CVSS, EPSS, KEV, vulnerability class |
| `cve_products` | NVD CPE: vendor / product / version range |
| `templates` | local nuclei template ↔ CVE ↔ product |
| `assets` | URL / IP / port / title / tech stack |
| `matches` | asset × CVE × template × evidence × status |
| `runs` / `run_assets` | task parameters, stats, artifact directory, linked assets |
| `source_query` | free-source query cache (JSON results, 24h) |

Useful queries:

```bash
sqlite3 ~/.nday-hunt/nday.db "select cve, product, cvss, epss, kev from cves order by kev desc, epss desc limit 20;"
sqlite3 ~/.nday-hunt/nday.db "select url, cve, status, evidence from matches join assets on assets.id = matches.asset_id order by matches.id desc limit 20;"
```

---

## Example Output

`top` prints a Markdown table and writes `top.json`:

```text
# Nday Hunt — ranked targets (2026-01-01T00:00:00Z)

| # | Target | CVE | Severity | Confidence | Score | Evidence | Next step |
|---|---|---|---|---|---|---|---|
| 1 | https://oa.example.com | CVE-2024-XXXX | critical | confirmed | 209.0 | KEV=1 EPSS=0.90 CVSS=9.8; template @ ... | Verify and exploit |
```

---

## Self-test

```bash
python3 nday_hunt.py selftest
```

Starts a local fixture HTTP server, creates a temporary DB and nuclei template, and
runs `find → httpx → nuclei → match → top` without any external network access.

---

## Project Structure

```text
nday-hunt/
├── nday_hunt.py                 # main program
├── skills/nday-hunt/SKILL.md    # skill instructions for Agent systems
├── scripts/uninstall.sh         # optional local data cleanup
├── config.example.json
├── .gitignore
├── LICENSE
├── README.md                    # Chinese
├── README_EN.md                 # English
└── DISCLAIMER.md
```

Agent integration: copy `skills/nday-hunt/SKILL.md` into your agent's skill directory
(for example `.agents/skills/nday-hunt/SKILL.md`), or point the skill root at this repo.

---

## Known Limitations

- Free-source coverage is smaller than a paid FOFA plan; without platform keys, it
  relies on domain seeds + passive sources + your own active scanning.
- DDG / Bing may trigger anti-bot measures from some egress IPs (especially Tor) and
  return zero results.
- crt.sh can be slow (minutes) over a proxy.
- NVD without a key is rate-limited (about 5 requests / 30 seconds).
- A nuclei match is a template-level response match; verify version, configuration,
  and patch state manually before exploitation.
- `poc` is not auto-populated.

---

## Disclaimer

This project is a red-team and security-research tool. Use it only on assets you own
or have explicit written authorization to test. Do not use it for any illegal or
unauthorized activity. See [DISCLAIMER.md](DISCLAIMER.md) for the full statement.

---

## License

[MIT](LICENSE)
