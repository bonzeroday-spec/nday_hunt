#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
nday-hunt v1 — 1day/nday 漏洞 → 免费测绘反查 → 指纹/nuclei 验证 → 落库打分 → 值得打清单

只依赖 Python 标准库 + 本机已装的 ProjectDiscovery 工具（subfinder/httpx/nuclei）。

子命令：
  sync    收集 CVE 情报（CISA KEV / NVD / EPSS）并索引本机 nuclei 模板
  find    按 CVE / 产品 / 漏洞类型找候选资产（crt.sh / subfinder / DDG / urlscan / 免费平台额度）
  match   用 nuclei 模板验证候选资产
  top     输出打分排序后的“值得打”清单
  hunt    find + match + top 一键跑
  status  看库状态、工具与 key 可用性
  selftest  本地 fixture 全链路自测（不碰外网）
"""
from __future__ import annotations

import argparse
import base64
import html as html_lib
import http.server
import ipaddress
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import quote, unquote, urlparse, parse_qs

SCRIPT = Path(__file__).resolve()
HOME_DIR = Path(os.environ.get("NDAY_HUNT_HOME") or (Path.home() / ".nday-hunt"))
DEFAULT_DB = HOME_DIR / "nday.db"
DEFAULT_CONFIG = HOME_DIR / "config.json"
UA = os.environ.get("NDAY_HUNT_UA") or "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126 Safari/537.36"

STOPWORDS = {
    "web", "server", "http", "https", "software", "plugin", "application", "system",
    "service", "linux", "windows", "remote", "code", "execution", "vulnerability",
    "authentication", "bypass", "server-side", "request", "forgery", "cross-site",
    "scripting", "information", "disclosure", "permission", "access", "control",
    "management", "interface", "framework", "library", "module", "component",
    "network", "protocol", "version", "before", "through", "allows", "could",
    "attacker", "user", "users", "via", "the", "and", "for", "with",
}

CWE_CLASS = {
    "CWE-78": "rce", "CWE-77": "rce", "CWE-94": "rce", "CWE-917": "rce",
    "CWE-502": "deserialization", "CWE-89": "sqli", "CWE-22": "lfi", "CWE-23": "lfi",
    "CWE-434": "upload", "CWE-306": "unauth", "CWE-288": "unauth", "CWE-862": "unauth",
    "CWE-918": "ssrf", "CWE-79": "xss", "CWE-352": "csrf", "CWE-611": "xxe",
    "CWE-259": "weak-password", "CWE-798": "weak-password",
}

TAG_CLASS = {
    "rce": "rce", "sqli": "sqli", "lfi": "lfi", "upload": "upload", "unauth": "unauth",
    "ssrf": "ssrf", "xxe": "xxe", "deserialization": "deserialization", "xss": "xss",
    "default-login": "weak-password", "default-logins": "weak-password",
}

SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0, "": 0}


# --------------------------------------------------------------------------- #
# small utils
# --------------------------------------------------------------------------- #
def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_config() -> dict:
    p = Path(os.environ.get("NDAY_HUNT_CONFIG") or DEFAULT_CONFIG)
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return {}


def get_key(name: str):
    v = os.environ.get(name)
    if v:
        return v
    cfg = load_config()
    return (cfg.get("env") or {}).get(name) or cfg.get(name) or ""


def toolkit_dir() -> Path:
    env_dir = os.environ.get("NDAY_HUNT_TOOLKIT_DIR")
    if env_dir and Path(env_dir).exists():
        return Path(env_dir)
    cfg = load_config()
    p = cfg.get("toolkitDir")
    if p and Path(p).exists():
        return Path(p)
    return HOME_DIR / "tools"


def find_bin(name: str):
    cfg = load_config()
    tools = cfg.get("tools") or {}
    cand = tools.get(name)
    if cand and Path(cand).exists():
        return str(cand)
    for d in (toolkit_dir(), Path("/opt/homebrew/bin"), Path("/usr/local/bin"), Path("/usr/bin")):
        p = d / name
        if p.exists():
            return str(p)
    return shutil.which(name)


def template_dirs() -> list[Path]:
    cfg = load_config()
    out = []
    env_dir = os.environ.get("NDAY_HUNT_TEMPLATES_DIR")
    if env_dir:
        out.append(Path(env_dir))
    if cfg.get("nucleiTemplatesDir"):
        out.append(Path(cfg["nucleiTemplatesDir"]))
    out += [Path.home() / "nuclei-templates", Path.home() / ".local" / "nuclei-templates"]
    return [p for p in out if p.exists()]


def default_proxy():
    for k in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
        v = os.environ.get(k)
        if v and v.startswith(("socks", "http")):
            return v
    return None


def resolve_proxy(args):
    p = getattr(args, "proxy", None)
    if p is None:
        return default_proxy()
    if str(p).strip().lower() in ("", "none", "direct", "-"):
        return None
    return p


def pd_proxy(p):
    if not p:
        return None
    return p.replace("socks5h://", "socks5://").replace("socks4a://", "socks4://")


def mask_proxy(p):
    if not p:
        return ""
    return re.sub(r"(?<=//)[^/@]+@", "***@", str(p))


def mask_url(u: str) -> str:
    try:
        p = urlparse(u)
        if p.scheme and p.netloc:
            return f"{p.scheme}://{p.netloc}{p.path}" + ("?<redacted>" if p.query else "")
    except Exception:
        pass
    return "<url>"


def is_local_url(u: str) -> bool:
    try:
        host = (urlparse(u).hostname or "").strip("[]").lower()
    except Exception:
        return False
    if host == "localhost":
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    if ip.is_loopback or ip.is_private or ip.is_link_local:
        return True
    try:
        return ip in ipaddress.ip_network("100.64.0.0/10")
    except Exception:
        return False


def looks_like_ip(s: str) -> bool:
    return bool(re.match(r"^\d{1,3}(\.\d{1,3}){3}$", s or ""))


def curl(url: str, method: str = "GET", headers: dict | None = None, data=None,
         timeout: int = 60, proxy: str | None = None, retries: int = 1) -> str:
    """用系统 curl 发请求（原生支持 socks5h，避免 Python 的 SOCKS 依赖）。

    敏感 header 用 0600 临时配置文件（curl -K）传入，避免出现在进程命令行里；
    proxy 为空时显式传 `--proxy ""`，保证 `--proxy none` 真正直连、不吃环境变量代理。
    """
    cmd = ["curl", "-sS", "-L", "--max-time", str(timeout), "-A", UA,
           "--proxy", proxy or ""]
    if method.upper() == "POST":
        cmd += ["-X", "POST"]
        if data is not None:
            body = data if isinstance(data, str) else json.dumps(data)
            cmd += ["-H", "Content-Type: application/json", "--data", body]
    header_file = None
    if headers:
        fd, header_file = tempfile.mkstemp(prefix="nday-hdr-", suffix=".conf")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            for k, v in headers.items():
                val = (str(v).replace("\\", "\\\\").replace('"', '\\"')
                       .replace("\n", "").replace("\r", ""))
                f.write(f'header = "{k}: {val}"\n')
        try:
            os.chmod(header_file, 0o600)
        except OSError:
            pass
        cmd += ["-K", header_file]
    cmd.append(url)
    last = ""
    try:
        for attempt in range(retries + 1):
            try:
                p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 15)
                if p.returncode == 0 and p.stdout.strip():
                    return p.stdout
                last = (p.stderr or "").strip()
            except Exception as e:  # noqa
                last = str(e)
            if attempt < retries:
                time.sleep(2)
        if last:
            print(f"[warn] curl failed: {mask_url(url)} :: {last[:160]}", file=sys.stderr)
        return ""
    finally:
        if header_file:
            try:
                os.unlink(header_file)
            except OSError:
                pass


def sql_in(conn, sql: str, items: list):
    if not items:
        return []
    q = ",".join("?" * len(items))
    return conn.execute(sql.format(q=q), items).fetchall()


# --------------------------------------------------------------------------- #
# db
# --------------------------------------------------------------------------- #
SCHEMA = """
CREATE TABLE IF NOT EXISTS cves (
  cve TEXT PRIMARY KEY, title TEXT DEFAULT '', vendor TEXT DEFAULT '', product TEXT DEFAULT '',
  description TEXT DEFAULT '', cvss REAL, severity TEXT DEFAULT '', epss REAL,
  kev INTEGER DEFAULT 0, ransomware TEXT DEFAULT '', published_at TEXT DEFAULT '',
  class TEXT DEFAULT '', poc INTEGER DEFAULT 0, source TEXT DEFAULT '', updated_at TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS cve_products (
  cve TEXT, vendor TEXT DEFAULT '', product TEXT DEFAULT '', version_start TEXT DEFAULT '',
  version_end TEXT DEFAULT '', criteria TEXT, PRIMARY KEY (cve, criteria)
);
CREATE TABLE IF NOT EXISTS templates (
  template_id TEXT PRIMARY KEY, path TEXT, cve TEXT DEFAULT '', product TEXT DEFAULT '',
  vendor TEXT DEFAULT '', severity TEXT DEFAULT '', name TEXT DEFAULT '',
  tags TEXT DEFAULT '', class TEXT DEFAULT '', mtime REAL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS assets (
  id INTEGER PRIMARY KEY AUTOINCREMENT, url TEXT UNIQUE, host TEXT DEFAULT '',
  ip TEXT DEFAULT '', port INTEGER DEFAULT 0, title TEXT DEFAULT '', tech TEXT DEFAULT '',
  status INTEGER DEFAULT 0, source TEXT DEFAULT '', first_seen TEXT DEFAULT '', last_seen TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS matches (
  id INTEGER PRIMARY KEY AUTOINCREMENT, asset_id INTEGER, cve TEXT DEFAULT '',
  template_id TEXT DEFAULT '', status TEXT DEFAULT 'candidate', evidence TEXT DEFAULT '',
  score REAL DEFAULT 0, run_id INTEGER DEFAULT 0, created_at TEXT DEFAULT '',
  UNIQUE (asset_id, cve, template_id)
);
CREATE TABLE IF NOT EXISTS runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT, cmd TEXT DEFAULT '', started_at TEXT DEFAULT '',
  finished_at TEXT DEFAULT '', params TEXT DEFAULT '{}', stats TEXT DEFAULT '{}',
  artifacts TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS run_assets (
  run_id INTEGER, asset_id INTEGER, PRIMARY KEY (run_id, asset_id)
);
CREATE TABLE IF NOT EXISTS source_query (
  source TEXT, query TEXT, fetched_at TEXT DEFAULT '', count INTEGER DEFAULT 0,
  results TEXT DEFAULT '', PRIMARY KEY (source, query)
);
"""


def connect(db_path) -> sqlite3.Connection:
    p = Path(db_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(p))
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    # 兼容旧库：source_query 没有 results 列时补上
    cols = {r[1] for r in conn.execute("PRAGMA table_info(source_query)")}
    if "results" not in cols:
        conn.execute("ALTER TABLE source_query ADD COLUMN results TEXT DEFAULT ''")
    conn.commit()
    return conn


def cache_get(conn, source: str, query: str, ttl_hours: int = 24):
    r = conn.execute(
        "SELECT fetched_at, results FROM source_query WHERE source = ? AND query = ?",
        (source, query),
    ).fetchone()
    if not r:
        return None
    try:
        t = datetime.strptime(r["fetched_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        if (datetime.now(timezone.utc) - t).total_seconds() > ttl_hours * 3600:
            return None
        return json.loads(r["results"] or "[]")
    except Exception:
        return None


def cache_put(conn, source: str, query: str, results: list):
    conn.execute(
        """INSERT INTO source_query (source, query, fetched_at, count, results)
           VALUES (?, ?, ?, ?, ?)
           ON CONFLICT(source, query) DO UPDATE SET
             fetched_at = excluded.fetched_at, count = excluded.count, results = excluded.results""",
        (source, query, now_iso(), len(results), json.dumps(results, ensure_ascii=False)),
    )


def cached_call(conn, source: str, query: str, fn, ttl_hours: int = 24):
    cached = cache_get(conn, source, query, ttl_hours)
    if cached is not None:
        return cached
    res = fn(query)
    cache_put(conn, source, query, res)
    return res


# --------------------------------------------------------------------------- #
# CVE class / CPE helpers
# --------------------------------------------------------------------------- #
def cwe_to_class(weaknesses: list[str]) -> str:
    for w in weaknesses:
        if w in CWE_CLASS:
            return CWE_CLASS[w]
    return ""


def text_to_class(text: str) -> str:
    t = (text or "").lower()
    if any(k in t for k in ("remote code execution", "command injection", "command execution", "code injection")):
        return "rce"
    if "sql injection" in t:
        return "sqli"
    if any(k in t for k in ("path traversal", "directory traversal", "arbitrary file read", "local file inclusion")):
        return "lfi"
    if "file upload" in t:
        return "upload"
    if any(k in t for k in ("authentication bypass", "unauthorized access", "missing authentication", "no authentication")):
        return "unauth"
    if "deserialization" in t or "deserialisation" in t:
        return "deserialization"
    if "server-side request forgery" in t or "ssrf" in t:
        return "ssrf"
    if "cross-site scripting" in t:
        return "xss"
    if "xml external entity" in t or "xxe" in t:
        return "xxe"
    return ""


def parse_cpe(criteria: str) -> dict | None:
    parts = (criteria or "").split(":")
    if len(parts) < 6:
        return None
    return {
        "part": parts[2], "vendor": parts[3], "product": parts[4], "version": parts[5],
    }


def extract_cvss(cve_obj: dict):
    metrics = cve_obj.get("metrics") or {}
    for k in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        arr = metrics.get(k)
        if arr:
            m = arr[0]
            data = m.get("cvssData") or {}
            return data.get("baseScore"), (data.get("baseSeverity") or m.get("baseSeverity") or "")
    return None, ""


def upsert_nvd_vuln(conn, vuln: dict):
    c = vuln.get("cve") or {}
    cve = c.get("id")
    if not cve:
        return 0
    desc = ""
    for d in c.get("descriptions") or []:
        if d.get("lang") == "en":
            desc = d.get("value") or ""
            break
    weaknesses = []
    for w in c.get("weaknesses") or []:
        for d in w.get("description") or []:
            v = d.get("value") or ""
            if v.startswith("CWE-"):
                weaknesses.append(v)
    cvss, sev = extract_cvss(c)
    cls = cwe_to_class(weaknesses) or text_to_class(desc)
    title = (desc.split(". ")[0] if desc else cve)[:200]
    conn.execute(
        """INSERT INTO cves (cve, title, description, cvss, severity, published_at, class, source, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, 'nvd', ?)
           ON CONFLICT(cve) DO UPDATE SET
             description = CASE WHEN length(excluded.description) > length(cves.description)
                                THEN excluded.description ELSE cves.description END,
             cvss = COALESCE(excluded.cvss, cves.cvss),
             severity = CASE WHEN excluded.severity != '' THEN excluded.severity ELSE cves.severity END,
             published_at = COALESCE(NULLIF(cves.published_at, ''), excluded.published_at),
             class = CASE WHEN cves.class IS NULL OR cves.class = '' THEN excluded.class ELSE cves.class END,
             updated_at = excluded.updated_at""",
        (cve, title, desc, cvss, sev, c.get("published", ""), cls, now_iso()),
    )
    for conf in c.get("configurations") or []:
        for node in conf.get("nodes") or []:
            for cm in node.get("cpeMatch") or []:
                criteria = cm.get("criteria") or ""
                cpe = parse_cpe(criteria)
                if not cpe:
                    continue
                conn.execute(
                    """INSERT OR IGNORE INTO cve_products
                       (cve, vendor, product, version_start, version_end, criteria)
                       VALUES (?, ?, ?, ?, ?, ?)""",
                    (
                        cve, cpe["vendor"], cpe["product"],
                        cm.get("versionStartIncluding") or cm.get("versionStartExcluding") or "",
                        cm.get("versionEndIncluding") or cm.get("versionEndExcluding") or "",
                        criteria,
                    ),
                )
                if cpe["product"]:
                    conn.execute(
                        """UPDATE cves SET vendor = CASE WHEN vendor = '' THEN ? ELSE vendor END,
                                           product = CASE WHEN product = '' THEN ? ELSE product END
                           WHERE cve = ?""",
                        (cpe["vendor"], cpe["product"], cve),
                    )
    # 新格式：NVD 2.0 的 CNA 数据用 affected.affectedData（带 vendor/product/cpes）
    for aff in c.get("affected") or []:
        for ad in aff.get("affectedData") or []:
            vendor = str(ad.get("vendor") or "").strip().lower().replace(" ", "_")
            product = str(ad.get("product") or "").strip().lower().replace(" ", "_")
            version = ""
            for v in ad.get("versions") or []:
                if v.get("status") == "affected" and v.get("version"):
                    version = str(v.get("version"))
                    break
            cpes = ad.get("cpes") or []
            inserted = False
            for criteria in cpes:
                cpe = parse_cpe(criteria)
                if not cpe:
                    continue
                conn.execute(
                    """INSERT OR IGNORE INTO cve_products
                       (cve, vendor, product, version_start, version_end, criteria)
                       VALUES (?, ?, ?, ?, ?, ?)""",
                    (cve, cpe["vendor"], cpe["product"], version, "", criteria),
                )
                inserted = True
                if cpe["product"]:
                    conn.execute(
                        """UPDATE cves SET vendor = CASE WHEN vendor = '' THEN ? ELSE vendor END,
                                           product = CASE WHEN product = '' THEN ? ELSE product END
                           WHERE cve = ?""",
                        (cpe["vendor"], cpe["product"], cve),
                    )
            if not inserted and product:
                conn.execute(
                    """INSERT OR IGNORE INTO cve_products
                       (cve, vendor, product, version_start, version_end, criteria)
                       VALUES (?, ?, ?, ?, '', ?)""",
                    (cve, vendor, product, version, f"affected:{vendor}:{product}"),
                )
                conn.execute(
                    """UPDATE cves SET vendor = CASE WHEN vendor = '' THEN ? ELSE vendor END,
                                       product = CASE WHEN product = '' THEN ? ELSE product END
                       WHERE cve = ?""",
                    (vendor, product, cve),
                )
    return 1


# --------------------------------------------------------------------------- #
# sync
# --------------------------------------------------------------------------- #
def sync_kev(conn, proxy, timeout=90) -> int:
    url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    raw = curl(url, proxy=proxy, timeout=timeout)
    if not raw:
        return 0
    data = json.loads(raw)
    n = 0
    for v in data.get("vulnerabilities") or []:
        cve = (v.get("cveID") or "").strip()
        if not cve:
            continue
        conn.execute(
            """INSERT INTO cves (cve, title, vendor, product, description, kev, ransomware,
                                 published_at, source, updated_at)
               VALUES (?, ?, ?, ?, ?, 1, ?, ?, 'cisa-kev', ?)
               ON CONFLICT(cve) DO UPDATE SET
                 kev = 1,
                 ransomware = CASE WHEN excluded.ransomware != '' THEN excluded.ransomware ELSE cves.ransomware END,
                 title = CASE WHEN cves.title = '' THEN excluded.title ELSE cves.title END,
                 vendor = CASE WHEN cves.vendor = '' THEN excluded.vendor ELSE cves.vendor END,
                 product = CASE WHEN cves.product = '' THEN excluded.product ELSE cves.product END,
                 updated_at = excluded.updated_at""",
            (
                cve, v.get("vulnerabilityName", ""), v.get("vendorProject", ""),
                v.get("product", ""), v.get("shortDescription", ""),
                v.get("knownRansomwareCampaignUse", ""), v.get("dateAdded", ""), now_iso(),
            ),
        )
        n += 1
    return n


def nvd_request(url: str, proxy):
    key = get_key("NVD_API_KEY")
    headers = {"apiKey": key} if key else {}
    raw = curl(url, headers=headers, proxy=proxy, timeout=120)
    if not raw:
        return {}
    try:
        return json.loads(raw)
    except Exception:
        return {}


def sync_nvd(conn, args, proxy) -> int:
    base = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    key = get_key("NVD_API_KEY")
    pause = 0.8 if key else 6.5
    n = 0
    if args.cve:
        ids = [x.strip() for x in args.cve.split(",") if x.strip()]
        for cve in ids:
            data = nvd_request(f"{base}?cveId={quote(cve)}", proxy)
            for v in data.get("vulnerabilities") or []:
                n += upsert_nvd_vuln(conn, v)
            time.sleep(pause)
        return n
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=max(1, args.days))
    fmt = lambda d: d.strftime("%Y-%m-%dT%H:%M:%S.000+00:00")
    start_index = 0
    while True:
        url = (
            f"{base}?pubStartDate={quote(fmt(start))}&pubEndDate={quote(fmt(end))}"
            f"&resultsPerPage=2000&startIndex={start_index}"
        )
        data = nvd_request(url, proxy)
        vulns = data.get("vulnerabilities") or []
        total = int(data.get("totalResults") or 0)
        for v in vulns:
            n += upsert_nvd_vuln(conn, v)
        start_index += len(vulns)
        if not vulns or start_index >= total:
            break
        time.sleep(pause)
    return n


def sync_epss(conn, proxy) -> int:
    rows = conn.execute(
        "SELECT cve FROM cves WHERE epss IS NULL AND cve != '' ORDER BY updated_at DESC LIMIT 400"
    ).fetchall()
    ids = [r["cve"] for r in rows]
    n = 0
    for i in range(0, len(ids), 100):
        batch = ids[i:i + 100]
        url = "https://api.first.org/data/v1/epss?cve=" + quote(",".join(batch))
        raw = curl(url, proxy=proxy, timeout=60)
        if not raw:
            continue
        try:
            data = json.loads(raw)
        except Exception:
            continue
        for item in data.get("data") or []:
            try:
                score = float(item.get("epss"))
            except Exception:
                continue
            conn.execute("UPDATE cves SET epss = ? WHERE cve = ?", (score, item.get("cve")))
            n += 1
    return n


TPL_ID_RE = re.compile(r"(?m)^id:\s*([^\s#]+)")
TPL_CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")
TPL_SEV_RE = re.compile(r"(?m)^\s*severity:\s*(\w+)")
TPL_NAME_RE = re.compile(r"(?m)^\s*name:\s*(.+?)\s*$")
TPL_TAGS_RE = re.compile(r"(?m)^\s*tags:\s*(.+?)\s*$")
TPL_PROD_RE = re.compile(r"(?m)^\s*product:\s*([^\s#]+)")
TPL_VEND_RE = re.compile(r"(?m)^\s*vendor:\s*([^\s#]+)")
TPL_CPE_RE = re.compile(r"cpe:2\.3:[aho*\-]:([^:\s]+):([^:\s]+):")


def parse_template_file(path: Path) -> dict | None:
    try:
        text = path.read_text(errors="ignore")
    except Exception:
        return None
    if "CVE-" not in text:
        return None
    m = TPL_ID_RE.search(text)
    tid = (m.group(1).strip("'\"") if m else path.stem)
    # 优先只取 classification 块里的 cve-id，避免描述/参考链接造成错配
    mcls = re.search(r"(?m)^\s*classification:\s*\n((?:\s+.*\n?){1,20})", text)
    if mcls:
        cves = sorted(set(TPL_CVE_RE.findall(mcls.group(1))))
    else:
        cves = []
    if not cves:
        cves = sorted(set(TPL_CVE_RE.findall(text)))
    if not cves:
        return None
    sev = TPL_SEV_RE.search(text)
    name = TPL_NAME_RE.search(text)
    tags = TPL_TAGS_RE.search(text)
    prod = TPL_PROD_RE.search(text)
    vend = TPL_VEND_RE.search(text)
    cpe = TPL_CPE_RE.search(text)
    vendor = cpe.group(1) if cpe else (vend.group(1).strip("'\"") if vend else "")
    product = cpe.group(2) if cpe else (prod.group(1).strip("'\"") if prod else "")
    tag_txt = tags.group(1).strip() if tags else ""
    cls = ""
    for tk, cv in TAG_CLASS.items():
        if re.search(r"(^|,)\s*" + re.escape(tk) + r"\s*(,|$)", tag_txt):
            cls = cv
            break
    return {
        "template_id": tid,
        "cve": ",".join(cves),
        "product": product,
        "vendor": vendor,
        "severity": (sev.group(1).lower() if sev else ""),
        "name": (name.group(1).strip("'\"") if name else path.stem),
        "tags": tag_txt,
        "class": cls,
    }


def index_templates(conn, args) -> int:
    dirs = [Path(args.templates_dir)] if args.templates_dir else template_dirs()
    root = next((d for d in dirs if d.exists()), None)
    if not root:
        print("[warn] nuclei templates dir not found", file=sys.stderr)
        return 0
    old = {r["path"]: r["mtime"] for r in conn.execute("SELECT path, mtime FROM templates")}
    files = list(root.rglob("*.yaml"))
    n = 0
    for f in files:
        try:
            st = f.stat()
        except Exception:
            continue
        if old.get(str(f)) == st.st_mtime:
            continue
        info = parse_template_file(f)
        if not info:
            continue
        conn.execute(
            """INSERT INTO templates (template_id, path, cve, product, vendor, severity, name, tags, class, mtime)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(template_id) DO UPDATE SET
                 path = excluded.path, cve = excluded.cve, product = excluded.product,
                 vendor = excluded.vendor, severity = excluded.severity, name = excluded.name,
                 tags = excluded.tags, class = excluded.class, mtime = excluded.mtime""",
            (
                info["template_id"], str(f), info["cve"], info["product"], info["vendor"],
                info["severity"], info["name"], info["tags"], info["class"], st.st_mtime,
            ),
        )
        for cve in info["cve"].split(","):
            if info["class"]:
                conn.execute(
                    "UPDATE cves SET class = ? WHERE cve = ? AND (class IS NULL OR class = '')",
                    (info["class"], cve),
                )
            if info["product"]:
                conn.execute(
                    """UPDATE cves SET product = CASE WHEN product = '' THEN ? ELSE product END,
                                       vendor = CASE WHEN vendor = '' THEN ? ELSE vendor END
                       WHERE cve = ?""",
                    (info["product"], info["vendor"], cve),
                )
        n += 1
    return n


def cmd_sync(args):
    conn = connect(args.db)
    proxy = resolve_proxy(args)
    sources = [s.strip() for s in args.sources.split(",") if s.strip()]
    stats = {}
    if "kev" in sources:
        stats["kev"] = sync_kev(conn, proxy)
    if "nvd" in sources:
        stats["nvd"] = sync_nvd(conn, args, proxy)
    if "epss" in sources:
        stats["epss"] = sync_epss(conn, proxy)
    if "templates" in sources:
        if getattr(args, "reindex", False):
            conn.execute("DELETE FROM templates")
            conn.commit()
        stats["templates"] = index_templates(conn, args)
    conn.commit()
    out = {"ok": True, "sources": sources, "stats": stats, "db": str(args.db), "ts": now_iso()}
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


# --------------------------------------------------------------------------- #
# find
# --------------------------------------------------------------------------- #
def resolve_cves(conn, args, proxy) -> list[sqlite3.Row]:
    rows: list[sqlite3.Row] = []
    if args.cve:
        ids = [x.strip() for x in args.cve.split(",") if x.strip()]
        rows = sql_in(conn, "SELECT * FROM cves WHERE cve IN ({q})", ids)
        have = {r["cve"] for r in rows}
        missing = [i for i in ids if i not in have]
        for cve in missing:
            sync_nvd(conn, argparse.Namespace(cve=cve, days=1), proxy)
        if missing:
            rows = sql_in(conn, "SELECT * FROM cves WHERE cve IN ({q})", ids)
    elif args.product:
        like = f"%{args.product}%"
        rows = conn.execute(
            "SELECT * FROM cves WHERE product LIKE ? OR title LIKE ? OR description LIKE ? ORDER BY kev DESC, cvss DESC",
            (like, like, like),
        ).fetchall()
    elif args.klass:
        rows = conn.execute(
            "SELECT * FROM cves WHERE class = ? ORDER BY kev DESC, cvss DESC", (args.klass,)
        ).fetchall()
    return rows


def cve_keywords(conn, cve_row) -> list[str]:
    kws = set()
    for f in ("product", "vendor"):
        v = (cve_row[f] or "").strip()
        if v:
            kws.add(v)
    for r in conn.execute("SELECT product, vendor FROM cve_products WHERE cve = ?", (cve_row["cve"],)):
        for f in ("product", "vendor"):
            if r[f]:
                kws.add(r[f])
    for t in conn.execute("SELECT product, vendor FROM templates WHERE cve LIKE ?", (f"%{cve_row['cve']}%",)):
        for f in ("product", "vendor"):
            if t[f]:
                kws.add(t[f])
    out = []
    for kw in kws:
        kw = kw.strip().strip("'\"")
        if not kw or len(kw) < 3:
            continue
        norm = kw.replace("_", " ").strip()
        for x in {kw, norm}:
            if x.lower() in STOPWORDS:
                continue
            if x not in out:
                out.append(x)
    return out


def add_hosts_from_lines(text: str, hosts: set, urls: set):
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith(("http://", "https://")):
            urls.add(line.rstrip("/"))
        else:
            h = line.split()[0].strip().lstrip("*.").lower()
            if h and re.match(r"^[a-z0-9\.\-:_]+$", h):
                hosts.add(h)


def crt_sh(domain: str, proxy, timeout=90) -> tuple[set, set]:
    hosts, urls = set(), set()
    url = f"https://crt.sh/?q=%25.{quote(domain)}&output=json"
    raw = curl(url, proxy=proxy, timeout=timeout)
    if not raw:
        return hosts, urls
    try:
        data = json.loads(raw)
    except Exception:
        return hosts, urls
    for row in data if isinstance(data, list) else []:
        for name in (row.get("name_value") or "").split("\n"):
            name = name.strip().lstrip("*.").lower()
            if name:
                hosts.add(name)
    return hosts, urls


def subfinder(domain: str, proxy) -> tuple[set, set]:
    hosts, urls = set(), set()
    exe = find_bin("subfinder")
    if not exe:
        return hosts, urls
    cmd = [exe, "-d", domain, "-all", "-silent"]
    if proxy:
        cmd += ["-proxy", pd_proxy(proxy)]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        add_hosts_from_lines(p.stdout, hosts, urls)
    except Exception as e:
        print(f"[warn] subfinder: {e}", file=sys.stderr)
    return hosts, urls


def bing_search(q: str, proxy, limit=30) -> list[str]:
    url = "https://www.bing.com/search?q=" + quote(q)
    html = curl(url, proxy=proxy, timeout=40)
    out = []
    if not html:
        return out
    for m in re.finditer(r'<h2[^>]*><a[^>]+href="([^"]+)"', html):
        href = html_lib.unescape(m.group(1))
        if "bing.com/ck/a" in href:
            try:
                u = parse_qs(urlparse(href).query).get("u", [""])[0]
                if u.startswith("a1"):
                    u = u[2:]
                u += "=" * (-len(u) % 4)
                dest = base64.urlsafe_b64decode(u).decode("utf-8", "ignore")
            except Exception:
                continue
            if dest.startswith("http"):
                out.append(dest)
        elif href.startswith("http"):
            out.append(href)
    return out[:limit]


def ddg_search(q: str, proxy, limit=30) -> list[str]:
    url = "https://html.duckduckgo.com/html/?q=" + quote(q)
    html = curl(url, proxy=proxy, timeout=40)
    out = []
    if html:
        for m in re.finditer(r'class="result__a"[^>]*href="([^"]+)"', html):
            href = html_lib.unescape(m.group(1))
            u = href
            if "uddg=" in href:
                try:
                    u = unquote(href.split("uddg=")[1].split("&")[0])
                except Exception:
                    continue
            if u.startswith("http"):
                out.append(u)
    if not out:
        return bing_search(q, proxy, limit=limit)
    return out[:limit]


def urlscan_search(q: str, proxy, limit=100) -> list[str]:
    key = get_key("URLSCAN_KEY")
    headers = {"API-Key": key} if key else {}
    url = "https://urlscan.io/api/v1/search/?q=" + quote(q) + f"&size={min(limit, 100)}"
    raw = curl(url, headers=headers, proxy=proxy, timeout=45)
    if not raw:
        return []
    try:
        data = json.loads(raw)
    except Exception:
        return []
    out = []
    for r in data.get("results") or []:
        u = (r.get("page") or {}).get("url") or (r.get("task") or {}).get("url")
        if u:
            out.append(u)
    return out


def zoomeye_search(q: str, proxy, limit=20) -> list[str]:
    key = get_key("ZOOMEYE_KEY") or get_key("ZOOMEYE_API_KEY")
    if not key:
        return []
    base = (get_key("ZOOMEYE_API_BASE") or "https://api.zoomeye.ai").rstrip("/")
    body = {
        "qbase64": base64.b64encode(q.encode("utf-8")).decode("ascii"),
        "page": 1,
        "pagesize": min(max(1, int(limit)), 100),
        "sub_type": "all",
        "fields": "ip,port,domain,service,product,title",
    }
    raw = curl(
        f"{base}/v2/search", method="POST",
        headers={"API-KEY": key}, data=json.dumps(body), proxy=proxy, timeout=45,
    )
    if not raw:
        return []
    try:
        data = json.loads(raw)
    except Exception:
        return []
    if data.get("code") != 60000:
        err = data.get("error") or data.get("message") or "unknown error"
        print(f"[warn] zoomeye: {err}", file=sys.stderr)
        return []
    payload = data.get("data") or {}
    if isinstance(payload, list):
        items = payload
    else:
        items = payload.get("list") or payload.get("matches") or payload.get("items") or payload.get("data") or []
    out = []
    for m in items[:limit]:
        url = m.get("url")
        site = m.get("domain") or m.get("hostname") or m.get("ip")
        port = int(m.get("port") or 0)
        if url and str(url).startswith("http"):
            out.append(url)
            continue
        if not site:
            continue
        scheme = "https" if port in (443, 8443) else "http"
        if port and port not in (80, 443):
            out.append(f"{scheme}://{site}:{port}")
        else:
            out.append(f"{scheme}://{site}")
    return out


def quake_search(q: str, proxy, limit=20) -> list[str]:
    key = get_key("QUAKE_KEY")
    if not key:
        return []
    body = json.dumps({"query": q, "start": 0, "size": limit, "ignore_cache": False})
    raw = curl(
        "https://quake.360.net/api/v3/search/quake_service", method="POST",
        headers={"X-QuakeToken": key}, data=body, proxy=proxy, timeout=45,
    )
    if not raw:
        return []
    try:
        data = json.loads(raw)
    except Exception:
        return []
    out = []
    for item in (data.get("data") or [])[:limit]:
        host = item.get("domain") or item.get("ip")
        port = int(item.get("port") or 443)
        if not host:
            continue
        scheme = "https" if port in (443, 8443) else "http"
        out.append(f"{scheme}://{host}:{port}" if port not in (80, 443) else f"{scheme}://{host}")
    return out


def hunter_search(q: str, proxy, limit=20) -> list[str]:
    key = get_key("HUNTER_KEY")
    if not key:
        return []
    token = base64.b64encode(q.encode()).decode()
    url = (
        f"https://hunter.qianxin.com/openApi/search?api-key={quote(key)}"
        f"&search={quote(token)}&page=1&page_size={limit}&is_web=true"
    )
    raw = curl(url, proxy=proxy, timeout=45)
    if not raw:
        return []
    try:
        data = json.loads(raw)
    except Exception:
        return []
    out = []
    for item in ((data.get("data") or {}).get("arr") or [])[:limit]:
        u = item.get("url")
        if u:
            out.append(u)
    return out


def run_httpx(urls: list[str], proxy, workdir: Path, rate: int = 50) -> list[dict]:
    """对候选 URL 做 HTTP 存活 + 指纹；本地地址不走代理。"""
    exe = find_bin("httpx")
    if not exe:
        return [{"url": u, "input": u} for u in urls]
    workdir.mkdir(parents=True, exist_ok=True)
    remote = [u for u in urls if not is_local_url(u)]
    local = [u for u in urls if is_local_url(u)]
    results = []
    for tag, group, use_proxy in (("remote", remote, proxy), ("local", local, None)):
        if not group:
            continue
        inp = workdir / f"httpx-{tag}.txt"
        out = workdir / f"httpx-{tag}.jsonl"
        inp.write_text("\n".join(group) + "\n", encoding="utf-8")
        cmd = [
            exe, "-l", str(inp), "-silent", "-json", "-title", "-tech-detect",
            "-status-code", "-web-server", "-follow-redirects", "-timeout", "10",
            "-rl", str(rate), "-threads", "25", "-o", str(out),
        ]
        if use_proxy:
            cmd += ["-proxy", pd_proxy(use_proxy)]
        try:
            subprocess.run(cmd, capture_output=True, text=True, timeout=1800)
        except Exception as e:
            print(f"[warn] httpx: {e}", file=sys.stderr)
        if out.exists():
            for line in out.read_text(encoding="utf-8", errors="ignore").splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    results.append(json.loads(line))
                except Exception:
                    continue
    return results


def upsert_asset(conn, j: dict, source: str) -> int:
    url = (j.get("url") or j.get("input") or "").strip().rstrip("/")
    if not url:
        return 0
    host = (urlparse(url).hostname or "")
    ip = j.get("host") if looks_like_ip(str(j.get("host") or "")) else ""
    try:
        port = int(j.get("port") or (urlparse(url).port or 0))
    except Exception:
        port = 0
    tech = j.get("tech") or []
    if isinstance(tech, list):
        tech = ",".join(str(x) for x in tech)
    row = conn.execute("SELECT id FROM assets WHERE url = ?", (url,)).fetchone()
    if row:
        conn.execute(
            """UPDATE assets SET title = COALESCE(NULLIF(?, ''), title), tech = COALESCE(NULLIF(?, ''), tech),
                                 ip = COALESCE(NULLIF(?, ''), ip), port = COALESCE(NULLIF(?, 0), port),
                                 status = COALESCE(NULLIF(?, 0), status), last_seen = ? WHERE id = ?""",
            (j.get("title") or "", tech, ip, port, j.get("status_code") or 0, now_iso(), row["id"]),
        )
        return int(row["id"])
    cur = conn.execute(
        """INSERT INTO assets (url, host, ip, port, title, tech, status, source, first_seen, last_seen)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (
            url, host, ip, port, j.get("title") or "", tech, j.get("status_code") or 0,
            source, now_iso(), now_iso(),
        ),
    )
    return int(cur.lastrowid)


def insert_match(conn, asset_id, cve, template_id, status, evidence, run_id, score=0.0):
    cve = (cve or "").upper()
    conn.execute(
        """INSERT INTO matches (asset_id, cve, template_id, status, evidence, score, run_id, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(asset_id, cve, template_id) DO UPDATE SET
             status = CASE WHEN excluded.status = 'confirmed' THEN 'confirmed' ELSE matches.status END,
             evidence = CASE WHEN excluded.status = 'confirmed' THEN excluded.evidence ELSE matches.evidence END,
             run_id = excluded.run_id""",
        (asset_id, cve, template_id or "", status, evidence or "", score, run_id, now_iso()),
    )


def cmd_find(args, quiet=False) -> dict:
    conn = connect(args.db)
    proxy = resolve_proxy(args)
    runs_dir = Path(args.runs_dir) / f"{datetime.now().strftime('%Y%m%d-%H%M%S')}-find"
    runs_dir.mkdir(parents=True, exist_ok=True)
    started = now_iso()
    cur = conn.execute(
        "INSERT INTO runs (cmd, started_at, params) VALUES ('find', ?, ?)",
        (started, json.dumps({
            "cve": args.cve, "product": args.product, "class": args.klass,
            "domain": args.domain, "urls": args.url, "query": args.query,
        }, ensure_ascii=False)),
    )
    run_id = int(cur.lastrowid)
    rows = resolve_cves(conn, args, proxy)
    if not rows:
        msg = {"ok": False, "error": "no cve matched; run sync first", "run_id": run_id}
        print(json.dumps(msg, ensure_ascii=False))
        return msg
    cve_ids = [r["cve"] for r in rows]
    keywords = []
    for r in rows:
        for kw in cve_keywords(conn, r):
            if kw not in keywords:
                keywords.append(kw)
    generic_queries = []
    for kw in keywords[: max(1, args.max_queries)]:
        generic_queries.append(f'app:"{kw}"')
    for q in (args.query or []):
        if q not in generic_queries:
            generic_queries.append(q)
    zoomeye_queries = [f'vul.cve="{c}"' for c in cve_ids]
    for kw in keywords[: max(1, args.max_queries)]:
        zoomeye_queries.append(f'app="{kw}"')
    for q in (args.query or []):
        if q not in zoomeye_queries:
            zoomeye_queries.append(q)
    limit_q = max(1, args.max_queries) * 2
    generic_queries = list(dict.fromkeys(generic_queries))[:limit_q]
    zoomeye_queries = list(dict.fromkeys(zoomeye_queries))[:limit_q]
    sources = set(s.strip() for s in args.sources.split(",") if s.strip()) if args.sources != "auto" else set()
    if args.sources == "auto":
        if args.domain:
            sources |= {"ct", "subfinder", "urlscan"}
        if keywords or args.query or cve_ids:
            sources |= {"ddg", "platforms"}
    if args.url:
        sources.add("url")

    hosts: set[str] = set()
    urls: set[str] = set()
    for u in args.url or []:
        urls.add(u.rstrip("/"))
    source_stats = {}

    if "ct" in sources and args.domain:
        h, u = crt_sh(args.domain, proxy)
        hosts |= h
        urls |= u
        source_stats["ct"] = len(h) + len(u)
    if "subfinder" in sources and args.domain:
        h, u = subfinder(args.domain, proxy)
        hosts |= h
        urls |= u
        source_stats["subfinder"] = len(h) + len(u)
    if "urlscan" in sources:
        q = f"page.domain:{args.domain}" if args.domain else ""
        for qq in ([q] if q else []) + (args.query or []):
            res = cached_call(conn, "urlscan", qq, lambda x: urlscan_search(x, proxy))
            for u in res:
                urls.add(u.rstrip("/"))
            source_stats["urlscan"] = source_stats.get("urlscan", 0) + len(res)
    if "ddg" in sources and keywords:
        for kw in keywords[: max(1, args.max_queries)]:
            for q in (f'"{kw}"',):
                res = cached_call(conn, "ddg", q, lambda x: ddg_search(x, proxy))
                for u in res:
                    urls.add(u.rstrip("/"))
                source_stats["ddg"] = source_stats.get("ddg", 0) + len(res)
    if "platforms" in sources and (keywords or args.query or cve_ids):
        for name, fn, key, qlist in (
            ("zoomeye", zoomeye_search, "ZOOMEYE_KEY", zoomeye_queries),
            ("quake", quake_search, "QUAKE_KEY", generic_queries),
            ("hunter", hunter_search, "HUNTER_KEY", generic_queries),
        ):
            if not get_key(key):
                continue
            for q in qlist:
                res = cached_call(conn, name, q, lambda x, f=fn: f(x, proxy))
                for u in res:
                    urls.add(u.rstrip("/"))
                source_stats[name] = source_stats.get(name, 0) + len(res)

    # hosts → urls（http/https 都试，httpx 会选活的）
    for h in hosts:
        urls.add(f"http://{h}")
        urls.add(f"https://{h}")
    all_urls = sorted(urls)[: max(1, args.limit)]
    httpx_results = [] if args.no_httpx else run_httpx(all_urls, proxy, runs_dir, rate=args.rate)
    if not httpx_results:
        httpx_results = [{"url": u, "input": u} for u in all_urls]

    asset_ids = set()
    assets_by_id = {}
    for j in httpx_results:
        aid = upsert_asset(conn, j, "nday-hunt")
        if aid:
            asset_ids.add(aid)
            assets_by_id[aid] = j
    for aid in asset_ids:
        conn.execute("INSERT OR IGNORE INTO run_assets (run_id, asset_id) VALUES (?, ?)", (run_id, aid))

    # 指纹命中（candidate）—— tech/title 含关键词
    confirmed_hits = 0
    for aid in asset_ids:
        arow = conn.execute("SELECT * FROM assets WHERE id = ?", (aid,)).fetchone()
        if not arow:
            continue
        blob = f"{arow['title']} {arow['tech']}"
        for cve in cve_ids:
            for kw in cve_keywords(conn, conn.execute("SELECT * FROM cves WHERE cve=?", (cve,)).fetchone()):
                if kw.lower() in blob.lower():
                    insert_match(conn, aid, cve, "", "candidate", f"tech-match:{kw}", run_id)
                    confirmed_hits += 1
                    break

    stats = {
        "cves": len(cve_ids), "keywords": keywords[:20], "sources": source_stats,
        "candidates": len(all_urls), "live_assets": len(asset_ids),
        "tech_matches": confirmed_hits,
    }
    conn.execute(
        "UPDATE runs SET finished_at=?, stats=?, artifacts=? WHERE id=?",
        (now_iso(), json.dumps(stats, ensure_ascii=False), str(runs_dir), run_id),
    )
    conn.commit()
    out = {
        "ok": True, "run_id": run_id, "cves": cve_ids, "stats": stats,
        "artifacts": str(runs_dir), "db": str(args.db),
    }
    if not quiet:
        print(json.dumps(out, ensure_ascii=False, indent=2))
    return out


# --------------------------------------------------------------------------- #
# match
# --------------------------------------------------------------------------- #
def run_nuclei(urls: list[str], templates: list[str], proxy, workdir: Path,
               rate: int = 30, conc: int = 15) -> list[dict]:
    exe = find_bin("nuclei")
    if not exe:
        print("[warn] nuclei not found", file=sys.stderr)
        return []
    workdir.mkdir(parents=True, exist_ok=True)
    results = []
    remote = [u for u in urls if not is_local_url(u)]
    local = [u for u in urls if is_local_url(u)]
    for tag, group, use_proxy in (("remote", remote, proxy), ("local", local, None)):
        if not group:
            continue
        inp = workdir / f"nuclei-{tag}-input.txt"
        out = workdir / f"nuclei-{tag}.jsonl"
        inp.write_text("\n".join(group) + "\n", encoding="utf-8")
        cmd = [
            exe, "-l", str(inp), "-jsonl", "-o", str(out), "-silent", "-no-color",
            "-duc", "-rl", str(rate), "-c", str(conc), "-timeout", "10", "-retries", "1",
        ]
        for t in templates:
            cmd += ["-t", t]
        if use_proxy:
            cmd += ["-proxy", pd_proxy(use_proxy)]
        try:
            subprocess.run(cmd, capture_output=True, text=True, timeout=1800)
        except Exception as e:
            print(f"[warn] nuclei: {e}", file=sys.stderr)
        if out.exists():
            for line in out.read_text(encoding="utf-8", errors="ignore").splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    results.append(json.loads(line))
                except Exception:
                    continue
    return results


def cmd_match(args, quiet=False) -> dict:
    conn = connect(args.db)
    proxy = resolve_proxy(args)
    run_id = args.run
    if not run_id:
        r = conn.execute("SELECT id FROM runs WHERE cmd='find' ORDER BY id DESC LIMIT 1").fetchone()
        run_id = r["id"] if r else 0
    if not run_id:
        out = {"ok": False, "error": "no find run; run find first"}
        if not quiet:
            print(json.dumps(out, ensure_ascii=False))
        return out
    run = conn.execute("SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone()
    if not run:
        out = {"ok": False, "error": f"run {run_id} not found"}
        if not quiet:
            print(json.dumps(out, ensure_ascii=False))
        return out
    assets = conn.execute(
        "SELECT a.* FROM assets a JOIN run_assets ra ON ra.asset_id = a.id WHERE ra.run_id = ?",
        (run_id,),
    ).fetchall()
    urls = [a["url"] for a in assets if a["url"]]
    cve_ids = [x.strip() for x in (args.cve or "").split(",") if x.strip()]
    if not cve_ids:
        try:
            params = json.loads(run["params"] or "{}")
            if params.get("cve"):
                cve_ids = [x.strip() for x in params["cve"].split(",") if x.strip()]
        except Exception:
            pass
    if not cve_ids:
        cve_ids = [r["cve"] for r in conn.execute(
            "SELECT DISTINCT cve FROM matches WHERE run_id = ? AND cve != ''", (run_id,)
        )]
    templates = []
    tpl_map = {}
    if args.template:
        for t in args.template:
            p = Path(t).expanduser()
            if p.exists():
                templates.append(str(p))
                tpl_map[str(p)] = p.stem
        if not cve_ids:
            for t in templates:
                info = parse_template_file(Path(t))
                if info:
                    cve_ids += info["cve"].split(",")
    else:
        for cve in cve_ids:
            for t in conn.execute(
                "SELECT path, template_id, severity, cve FROM templates WHERE cve LIKE ?", (f"%{cve}%",)
            ):
                exact = [x.strip().upper() for x in (t["cve"] or "").split(",")]
                if cve.upper() not in exact:
                    continue
                if t["path"] not in tpl_map:
                    templates.append(t["path"])
                    tpl_map[t["path"]] = t["template_id"]
    # 去掉重复、限制数量
    templates = list(dict.fromkeys(templates))[:50]
    stats = {"run_id": run_id, "cves": cve_ids, "candidates": len(urls), "templates": len(templates)}
    if not urls or not templates:
        stats["matches"] = 0
        out = {"ok": True, "stats": stats, "note": "no urls or no templates"}
        if not quiet:
            print(json.dumps(out, ensure_ascii=False, indent=2))
        return out
    workdir = Path(run["artifacts"] or (Path(args.runs_dir) / f"run-{run_id}")) / "match"
    workdir.mkdir(parents=True, exist_ok=True)
    nuclei_results = run_nuclei(urls, templates, proxy, workdir, rate=args.rate, conc=args.concurrency)
    # url -> asset id
    by_url = {a["url"].rstrip("/"): a["id"] for a in assets}
    n = 0
    for j in nuclei_results:
        tid = j.get("template-id") or "unknown"
        matched = j.get("matched-at") or j.get("host") or ""
        info = j.get("info") or {}
        cves = (info.get("classification") or {}).get("cve-id") or []
        if isinstance(cves, str):
            cves = [cves]
        # 归属 CVE：优先模板结果里的；否则用请求的 cve
        if not cves:
            cves = [c for c in cve_ids if c in tid] or cve_ids[:1]
        aid = 0
        for u, i in by_url.items():
            if matched.startswith(u) or u in matched:
                aid = i
                break
        if not aid:
            aid = upsert_asset(conn, {"url": j.get("host") or matched, "title": "", "tech": ""}, "nuclei")
            by_url[(j.get("host") or matched).rstrip("/")] = aid
        for cve in cves:
            insert_match(conn, aid, cve, tid, "confirmed", f"{tid} @ {matched}", run_id)
            n += 1
    stats["matches"] = n
    conn.execute(
        "UPDATE runs SET finished_at=?, stats=? WHERE id=?",
        (now_iso(), json.dumps({**json.loads(run["stats"] or "{}"), "match": stats}, ensure_ascii=False), run_id),
    )
    conn.commit()
    out = {"ok": True, "stats": stats, "artifacts": str(workdir)}
    if not quiet:
        print(json.dumps(out, ensure_ascii=False, indent=2))
    return out


# --------------------------------------------------------------------------- #
# top
# --------------------------------------------------------------------------- #
def score_of(row) -> float:
    s = 0.0
    if row["kev"]:
        s += 30
    if row["epss"] is not None:
        s += float(row["epss"]) * 50
    if row["cvss"] is not None:
        s += float(row["cvss"]) * 5
    if row["poc"]:
        s += 20
    if row["template_id"]:
        s += 15
    if row["status"] == "confirmed":
        s += 25
    if row["url"] and row["url"].startswith("http"):
        s += 5
    cls = (row["class"] or "")
    if any(k in cls for k in ("rce", "unauth", "upload", "sqli")):
        s += 20
    if re.search(r"(oa|vpn|erp|crm|gateway|管理|办公|门户)", f"{row['title'] or ''} {row['tech'] or ''}", re.I):
        s += 15
    return round(s, 2)


def cmd_top(args, quiet=False) -> list[dict]:
    conn = connect(args.db)
    where, params = "", []
    if args.run:
        where = "WHERE m.run_id = ?"
        params = [args.run]
    rows = conn.execute(
        f"""SELECT m.id, m.cve, m.template_id, m.status, m.evidence, m.run_id,
                   a.url, a.title, a.tech, a.ip, a.port,
                   c.title AS cve_title, c.severity, c.cvss, c.epss, c.kev, c.class, c.poc
            FROM matches m
            JOIN assets a ON a.id = m.asset_id
            LEFT JOIN cves c ON c.cve = m.cve
            {where}""",
        params,
    ).fetchall()
    grouped = {}
    for r in rows:
        key = (r["url"], r["cve"])
        item = grouped.get(key)
        if not item:
            item = dict(r)
            item["score"] = score_of(r)
            grouped[key] = item
        else:
            if r["status"] == "confirmed" and item["status"] != "confirmed":
                item["status"] = "confirmed"
                item["evidence"] = r["evidence"]
                item["template_id"] = r["template_id"]
            item["score"] = max(item["score"], score_of(r))
    items = sorted(grouped.values(), key=lambda x: x["score"], reverse=True)[: max(1, args.limit)]
    out_md = Path(args.out) if args.out else None
    if out_md:
        out_md.parent.mkdir(parents=True, exist_ok=True)
        out_md.write_text(render_top_md(items), encoding="utf-8")
        (out_md.with_suffix(".json")).write_text(json.dumps(items, ensure_ascii=False, indent=2), encoding="utf-8")
    if not quiet:
        print(render_top_md(items))
        print(json.dumps({"items": len(items), "out": str(out_md) if out_md else ""}, ensure_ascii=False))
    return items


def render_top_md(items: list[dict]) -> str:
    lines = [
        f"# Nday Hunt — 值得打清单（{now_iso()}）",
        "",
        "| # | 目标 | CVE | 等级 | 置信度 | 评分 | 依据 | 下一步 |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for i, it in enumerate(items, 1):
        conf = "confirmed" if it["status"] == "confirmed" else "candidate"
        ev = (it["evidence"] or "").replace("|", "/")[:60]
        reason = f"KEV={it['kev']} EPSS={it['epss'] or 0:.2f} CVSS={it['cvss'] or 0}"[:70]
        nxt = "直接复核利用" if conf == "confirmed" else "补 nuclei 模板验证"
        lines.append(
            f"| {i} | {it['url']} | {it['cve']} | {it['severity'] or ''} | {conf} | {it['score']} | {reason}；{ev} | {nxt} |"
        )
    if not items:
        lines.append("| - | 暂无命中 | - | - | - | - | - | - |")
    return "\n".join(lines) + "\n"


# --------------------------------------------------------------------------- #
# status
# --------------------------------------------------------------------------- #
def cmd_status(args):
    conn = connect(args.db)
    counts = {}
    for t in ("cves", "cve_products", "templates", "assets", "matches", "runs"):
        counts[t] = conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
    last = [dict(r) for r in conn.execute(
        "SELECT id, cmd, started_at, finished_at, stats, artifacts FROM runs ORDER BY id DESC LIMIT 5"
    )]
    keys = {k: bool(get_key(k)) for k in ("ZOOMEYE_KEY", "QUAKE_KEY", "HUNTER_KEY", "NVD_API_KEY", "URLSCAN_KEY")}
    bins = {b: bool(find_bin(b)) for b in ("subfinder", "httpx", "nuclei")}
    out = {
        "db": str(args.db), "counts": counts, "last_runs": last,
        "keys": keys, "bins": bins, "templates_dir": [str(p) for p in template_dirs()],
        "proxy": mask_proxy(resolve_proxy(args)),
    }
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


# --------------------------------------------------------------------------- #
# hunt
# --------------------------------------------------------------------------- #
def cmd_hunt(args):
    f_args = argparse.Namespace(
        db=args.db, runs_dir=args.runs_dir, proxy=args.proxy, cve=args.cve,
        product=args.product, klass=args.klass, domain=args.domain, url=args.url,
        query=args.query, sources=args.sources, limit=args.limit, max_queries=args.max_queries,
        no_httpx=False, rate=args.rate,
    )
    f = cmd_find(f_args, quiet=True)
    if not f.get("ok"):
        print(json.dumps(f, ensure_ascii=False, indent=2))
        return 1
    m = cmd_match(argparse.Namespace(
        db=args.db, runs_dir=args.runs_dir, proxy=args.proxy, run=f["run_id"],
        cve=args.cve, template=None, rate=args.rate, concurrency=args.concurrency,
    ), quiet=True)
    top = cmd_top(argparse.Namespace(
        db=args.db, run=f["run_id"], limit=args.top, out=None, quiet=True,
    ), quiet=True)
    print(render_top_md(top))
    print(json.dumps({"ok": True, "run_id": f["run_id"], "find": f["stats"],
                      "match": m.get("stats"), "top": len(top)}, ensure_ascii=False))
    return 0


# --------------------------------------------------------------------------- #
# selftest
# --------------------------------------------------------------------------- #
FIXTURE_TPL = """id: fixture-nday-2024-99999

info:
  name: Fixture Nday Test
  author: nday-hunt-selftest
  severity: critical
  tags: cve,cve2024,rce,ndayfixture
  classification:
    cve-id: CVE-2024-99999

http:
  - method: GET
    path:
      - "{{BaseURL}}/"
    matchers:
      - type: word
        words:
          - "NDAY_FIXTURE_MARKER"
"""


def cmd_selftest(args):
    base = Path(args.workdir) if args.workdir else (Path(args.runs_dir) / "selftest")
    base.mkdir(parents=True, exist_ok=True)
    db_path = base / "test.db"
    if db_path.exists():
        db_path.unlink()
    conn = connect(db_path)
    conn.execute("INSERT OR REPLACE INTO cves (cve,title,vendor,product,description,cvss,severity,epss,kev,class,poc,source,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                 ("CVE-2024-99999", "Fixture Nday Test", "ndayfixture", "ndayfixture",
                  "fixture remote code execution", 9.8, "critical", 0.9, 1, "rce", 1, "selftest", now_iso()))
    tpl_path = base / "fixture-template.yaml"
    tpl_path.write_text(FIXTURE_TPL, encoding="utf-8")
    conn.execute("INSERT OR REPLACE INTO templates (template_id,path,cve,product,vendor,severity,name,tags,class,mtime) VALUES (?,?,?,?,?,?,?,?,?,?)",
                 ("fixture-nday-2024-99999", str(tpl_path), "CVE-2024-99999", "ndayfixture", "ndayfixture",
                  "critical", "Fixture Nday Test", "cve,cve2024,rce", "rce", tpl_path.stat().st_mtime))
    conn.commit()

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body = b"NDAY_FIXTURE_MARKER"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("X-Fingerprint", "ndayfixture/1.0")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{port}"
    try:
        f = cmd_find(argparse.Namespace(
            db=str(db_path), runs_dir=str(base), proxy=None, cve="CVE-2024-99999", product="",
            klass="", domain="", url=[url], query=[], sources="url", limit=10, max_queries=2,
            no_httpx=False, rate=10, templates_dir=None,
        ), quiet=True)
        m = cmd_match(argparse.Namespace(
            db=str(db_path), runs_dir=str(base), proxy=None, run=f["run_id"], cve="CVE-2024-99999",
            template=[str(tpl_path)], rate=10, concurrency=5, templates_dir=None,
        ), quiet=True)
        top = cmd_top(argparse.Namespace(
            db=str(db_path), run=f["run_id"], limit=10, out=str(base / "top.md"), quiet=True,
        ), quiet=True)
        ok = bool(top) and any("CVE-2024-99999" in x["cve"] for x in top)
        summary = {"ok": ok, "find": f.get("stats"), "match": m.get("stats"),
                   "top": [{"url": x["url"], "cve": x["cve"], "status": x["status"], "score": x["score"]} for x in top]}
        print(json.dumps(summary, ensure_ascii=False, indent=2))
        return 0 if ok else 1
    finally:
        srv.shutdown()


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def add_common(p):
    p.add_argument("--db", default=str(DEFAULT_DB))
    p.add_argument("--runs-dir", default=str(Path.cwd() / "runs" / "nday-hunt"))
    p.add_argument("--proxy", default=None, help="socks5h://127.0.0.1:9050；默认取环境变量；填 none 表示直连")


def build_parser():
    ap = argparse.ArgumentParser(prog="nday-hunt", description="1day/nday 情报 → 免费测绘 → 验证 → 排序")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("sync", help="收集 CVE 情报并索引 nuclei 模板")
    add_common(p)
    p.add_argument("--days", type=int, default=14)
    p.add_argument("--cve", default="", help="只同步指定 CVE（逗号分隔）")
    p.add_argument("--sources", default="kev,nvd,epss,templates")
    p.add_argument("--templates-dir", default="")
    p.add_argument("--reindex", action="store_true", help="清空 template 索引后重建")
    p.set_defaults(func=cmd_sync)

    p = sub.add_parser("find", help="按 CVE/产品/类型找候选资产")
    add_common(p)
    p.add_argument("--cve", default="")
    p.add_argument("--product", default="")
    p.add_argument("--class", dest="klass", default="")
    p.add_argument("--domain", default="")
    p.add_argument("--url", action="append", default=[])
    p.add_argument("--query", action="append", default=[])
    p.add_argument("--sources", default="auto")
    p.add_argument("--limit", type=int, default=200)
    p.add_argument("--max-queries", type=int, default=6)
    p.add_argument("--no-httpx", action="store_true")
    p.add_argument("--rate", type=int, default=50)
    p.set_defaults(func=cmd_find)

    p = sub.add_parser("match", help="用 nuclei 模板验证候选资产")
    add_common(p)
    p.add_argument("--run", type=int, default=0)
    p.add_argument("--cve", default="")
    p.add_argument("--template", action="append", default=[])
    p.add_argument("--rate", type=int, default=30)
    p.add_argument("--concurrency", type=int, default=15)
    p.set_defaults(func=cmd_match)

    p = sub.add_parser("top", help="输出打分排序后的值得打清单")
    add_common(p)
    p.add_argument("--run", type=int, default=0)
    p.add_argument("--limit", type=int, default=20)
    p.add_argument("--out", default="")
    p.set_defaults(func=cmd_top)

    p = sub.add_parser("hunt", help="find + match + top 一键跑")
    add_common(p)
    p.add_argument("--cve", default="")
    p.add_argument("--product", default="")
    p.add_argument("--class", dest="klass", default="")
    p.add_argument("--domain", default="")
    p.add_argument("--url", action="append", default=[])
    p.add_argument("--query", action="append", default=[])
    p.add_argument("--sources", default="auto")
    p.add_argument("--limit", type=int, default=200)
    p.add_argument("--max-queries", type=int, default=6)
    p.add_argument("--top", type=int, default=20)
    p.add_argument("--rate", type=int, default=30)
    p.add_argument("--concurrency", type=int, default=15)
    p.set_defaults(func=cmd_hunt)

    p = sub.add_parser("status", help="查看库状态与工具/key 可用性")
    add_common(p)
    p.set_defaults(func=cmd_status)

    p = sub.add_parser("selftest", help="本地 fixture 全链路自测")
    add_common(p)
    p.add_argument("--workdir", default="")
    p.set_defaults(func=cmd_selftest)

    return ap


def main(argv=None):
    ap = build_parser()
    args = ap.parse_args(argv)
    try:
        rc = args.func(args)
    except KeyboardInterrupt:
        rc = 130
    return rc if isinstance(rc, int) else 0


if __name__ == "__main__":
    sys.exit(main())
