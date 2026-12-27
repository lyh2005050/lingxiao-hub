#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
DIY Dashy 静态导航 · 零依赖后端（仅 Python 标准库）
只托管同目录下的静态文件，无数据库、无构建器。
"""
import gzip
import hashlib
import hmac
import base64
import html as _html
import json
import math
import queue
import mimetypes
import os
import re
import secrets
import socket
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PORT = int(os.environ.get("PORT", "80"))
HOST = os.environ.get("HOST", "::")
# 额外 HTTPS 口子：公网映射 24731→8090；置 0 可关闭
EXTRA_HTTPS_PORT = int(os.environ.get("EXTRA_HTTPS_PORT", "8090"))

# 维护模式：开启后所有请求返回 maintenance.html（503）；置 0 或改 False 即恢复原站
MAINTENANCE = os.environ.get("MAINTENANCE", "0") == "1"
MAINTENANCE_PAGE = os.path.join(BASE_DIR, "maintenance.html")

# 定时维护系统：窗口配置持久化到本地 JSON，后台可改；时间均按北京时间(UTC+8)
MAINTAIN_CONF = os.path.join(BASE_DIR, "maintain.json")
PREWARM_CONF = os.path.join(BASE_DIR, "prewarm.json")
_BJ_TZ = timezone(timedelta(hours=8))
_mt_lock = threading.Lock()

# 公开只读接口的边缘共享缓存秒数（s-maxage）；未列出的接口保持 no-store。
# 后台/日志/SSE/搜索/统计类不在表内，一律不缓存。
_EDGE_CACHE = {
    "/api/site": 60,
    "/api/weather": 30,
    "/api/eq": 60,
    "/api/nodes": 30,
    "/api/prop": 60,
    "/api/kiwi": 60,
    "/api/domains": 300,
    "/api/thermal": 30,
    "/api/host": 30,
    "/api/hitokoto": 60,
    "/api/radio": 300,
    "/api/typhoon": 300,
    "/api/global-cyclone": 300,
    "/api/xw/obs": 120,
    "/api/xw/fc": 300,
    "/api/xw/air": 600,
    "/api/xw/lightning": 120,
    "/api/marine": 300,
    "/api/swfreq": 300,
}

# 后台登录会话（内存态，进程重启即失效，需重新登录）
_MT_SESSIONS = {}
_SESS_LOCK = threading.Lock()
SESSION_TTL = 12 * 3600
COOKIE_NAME = "mt_admin_session"
ADMIN_USER = os.environ.get("ADMIN_USER", "admin")
ADMIN_PASS = os.environ.get("ADMIN_PASS", "admin")

# 站点外观/内容配置、后台账号、操作日志
SITE_CONF = os.path.join(BASE_DIR, "site.json")
ADMIN_CONF = os.path.join(BASE_DIR, "admin.json")
ADMIN_LOG = os.path.join(BASE_DIR, "admin.log")

# 静态资源对外白名单：只允许这些扩展名直接被 HTTP 读取；其余（配置/源码/日志/凭据）一律 404
_PUBLIC_EXT = {
    ".html", ".htm", ".css", ".js", ".mjs",
    ".woff", ".woff2", ".ttf", ".otf",
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico",
    ".txt", ".xml", ".webmanifest",
}
# 即便扩展名在白名单内，这些敏感文件名/目录也禁止对外
_SENSITIVE_BASENAMES = {
    ".env", ".gitignore", ".dockerignore",
    "admin.json", "site.json", "maintain.json",
    "nodes.json", "kiwi.json", "domains.json", "swfreq.json",
    "access.log", "admin.log",
    "host_metrics.json",
}
_SENSITIVE_SUFFIX = (
    ".py", ".pyc", ".pyo", ".pem", ".key", ".crt", ".cer", ".p12",
    ".sqlite", ".sqlite3", ".db", ".tmp", ".sh", ".log", ".md",
    ".service", ".bak", ".old",
)
_SENSITIVE_DIR_PARTS = ("__pycache__", ".git", ".svn", ".env")


def _is_public_static(target):
    rel = os.path.relpath(target, BASE_DIR)
    if any(part in _SENSITIVE_DIR_PARTS for part in rel.split(os.sep)):
        return False
    base = os.path.basename(target)
    if base in _SENSITIVE_BASENAMES:
        return False
    low = base.lower()
    if low.endswith(_SENSITIVE_SUFFIX):
        return False
    _, ext = os.path.splitext(low)
    return ext in _PUBLIC_EXT
_site_lock = threading.Lock()
_admin_lock = threading.Lock()
# SSE 订阅：站点配置变更时向在线前台广播
_sse_subs = set()
_sse_lock = threading.Lock()
_fail = {}            # ip -> {"n": int, "until": float}
_FAIL_MAX = 5
_FAIL_LOCK = 600     # 失败锁定秒数
# 通用 IP 滑动窗口限流：切断单 IP 高频抓取/刷接口
_rate_lock = threading.Lock()
_rate_buckets = {}    # ip -> [时间戳]
_RATE_WINDOW = 60     # 滑动窗口秒数
_RATE_MAX = 60        # 窗口内单 IP 最大请求数
# 后台链接探活：异步线程 + 内存缓存，避免单次长连接被网关超时掐断
_probe_lock = threading.Lock()
_probe_busy = False
_probe_results = {}


def _parse_cookie(header, name):
    if not header:
        return ""
    for part in header.split(";"):
        k, _, v = part.strip().partition("=")
        if k == name:
            return v.strip()
    return ""


def _session_cookie(sid):
    return f"{COOKIE_NAME}={sid}; Path=/; HttpOnly; SameSite=Lax; Max-Age={SESSION_TTL}"


def _clear_cookie():
    return f"{COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0"

# 访问日志：追加写文件，超过阈值直接清空覆盖，不保留上一份；同时输出到 stderr 进 journal
ACCESS_LOG = os.environ.get("ACCESS_LOG", os.path.join(BASE_DIR, "access.log"))
ACCESS_LOG_MAX = 5 * 1024 * 1024  # 5MB
_access_lock = threading.Lock()

# ---- systemd 看门狗喂狗（零依赖，经 /run/systemd/notify Unix socket）----
_NOTIFY_SOCK = "/run/systemd/notify"


def _sd_notify(state):
    """向 systemd 发送 notify 消息；非 systemd 环境静默跳过。"""
    try:
        if not os.path.exists(_NOTIFY_SOCK):
            return
        s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        s.connect(_NOTIFY_SOCK)
        s.sendall(state.encode())
        s.close()
    except OSError:
        pass


def _watchdog_loop(interval):
    """后台喂狗线程：先上报 READY，再周期性 WATCHDOG=1。"""
    _sd_notify("READY=1\n")
    while True:
        time.sleep(interval)
        _sd_notify("WATCHDOG=1\n")


def _append_access(line):
    try:
        with _access_lock:
            if os.path.exists(ACCESS_LOG) and os.path.getsize(ACCESS_LOG) > ACCESS_LOG_MAX:
                # 不保留上一份：直接清空覆盖，旧日志不落盘、不生成 .1
                open(ACCESS_LOG, "w", encoding="utf-8").close()
            with open(ACCESS_LOG, "a", encoding="utf-8") as f:
                f.write(line)
        sys.stderr.write(line)
    except Exception:
        pass


_ACCESS_RE = re.compile(r'^\[(.+?)\] (\S+) (\S+) (\S+) (\S+) (\S+) (\S+) "(.*)"$')


def _read_access_log(limit):
    """读取访问日志尾部 limit 条，最新在前；文件缺失或解析失败返回空。"""
    entries = []
    total = 0
    try:
        with open(ACCESS_LOG, "r", encoding="utf-8", errors="replace") as f:
            lines = f.read().splitlines()
        total = len(lines)
        for line in lines[-limit:]:
            m = _ACCESS_RE.match(line)
            if not m:
                continue
            t, ip, method, p, code, b, ms, ua = m.groups()
            entries.append({
                "time": t, "ip": ip, "method": method, "path": p,
                "code": code, "bytes": b, "ms": ms, "ua": ua,
            })
        entries.reverse()
    except FileNotFoundError:
        pass
    except Exception:
        pass
    return total, entries


# ===== 定时维护系统 =====
def _now_bj():
    return datetime.now(_BJ_TZ)


def _parse_bj_dt(s):
    """解析 'YYYY-MM-DD HH:MM' 为北京时间 datetime；非法返回 None。"""
    if not isinstance(s, str):
        return None
    try:
        return datetime.strptime(s.strip(), "%Y-%m-%d %H:%M").replace(tzinfo=_BJ_TZ)
    except ValueError:
        return None


def _default_mt_conf():
    return {"enabled": False, "windows": [], "updated_at": ""}


def _load_mt_conf():
    """读取维护配置；文件缺失/损坏时回退默认并落盘。"""
    conf = _default_mt_conf()
    try:
        with open(MAINTAIN_CONF, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            conf["enabled"] = bool(data.get("enabled", False))
            wins = data.get("windows", [])
            if isinstance(wins, list):
                clean = []
                for w in wins:
                    if isinstance(w, dict) and _parse_bj_dt(w.get("start")) and _parse_bj_dt(w.get("end")):
                        clean.append({
                            "id": str(w.get("id") or secrets.token_hex(6)),
                            "start": w["start"].strip(), "end": w["end"].strip(),
                            "enabled": bool(w.get("enabled", True)),
                        })
                conf["windows"] = clean
            conf["updated_at"] = str(data.get("updated_at") or "")
    except FileNotFoundError:
        _save_mt_conf(conf)
    except Exception:
        pass
    return conf


def _save_mt_conf(conf):
    conf["updated_at"] = _now_bj().strftime("%Y-%m-%d %H:%M:%S")
    tmp = MAINTAIN_CONF + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(conf, f, ensure_ascii=False, indent=2)
    os.replace(tmp, MAINTAIN_CONF)


# ---- 上游预热：开关持久化 + 运行状态 ----
def _load_prewarm_conf():
    conf = {"enabled": True}
    try:
        with open(PREWARM_CONF, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            conf["enabled"] = bool(data.get("enabled", True))
    except FileNotFoundError:
        _save_prewarm_conf(conf)
    except Exception:
        pass
    return conf


def _save_prewarm_conf(conf):
    conf["updated_at"] = _now_bj().strftime("%Y-%m-%d %H:%M:%S")
    tmp = PREWARM_CONF + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(conf, f, ensure_ascii=False, indent=2)
    os.replace(tmp, PREWARM_CONF)


_pw_lock = threading.Lock()
_pw_state = {"enabled": True, "last_run": 0, "running": False, "results": {}}


def _mt_active(conf):
    """当前是否处于维护：静态开关 > 手动开关 > 定时窗口命中。"""
    if MAINTENANCE:
        return True
    if conf.get("enabled"):
        return True
    now = _now_bj()
    for w in conf.get("windows", []):
        if not w.get("enabled", True):
            continue
        st, en = _parse_bj_dt(w.get("start")), _parse_bj_dt(w.get("end"))
        if st and en and st <= now <= en:
            return True
    return False


# ===== 后台账号（环境变量明文比对；明文存 .env，文件权限 600） =====
ENV_FILE = os.path.join(BASE_DIR, ".env")


def _load_admin():
    return {"username": ADMIN_USER, "password": ADMIN_PASS}


def _env_set(key, value):
    """把 key=value 写回 .env（保留其他键与顺序），供后台改密持久化。"""
    lines = []
    found = False
    try:
        with open(ENV_FILE, "r", encoding="utf-8") as f:
            lines = f.read().splitlines()
    except FileNotFoundError:
        lines = []
    for i, ln in enumerate(lines):
        if ln.split("=", 1)[0].strip() == key:
            lines[i] = "%s=%s" % (key, value)
            found = True
            break
    if not found:
        lines.append("%s=%s" % (key, value))
    tmp = ENV_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    os.replace(tmp, ENV_FILE)
    try:
        os.chmod(ENV_FILE, 0o600)
    except Exception:
        pass


def _admin_log(action, detail=""):
    try:
        ts = _now_bj().strftime("%Y-%m-%d %H:%M:%S")
        with open(ADMIN_LOG, "a", encoding="utf-8") as f:
            f.write("[%s] %s %s\n" % (ts, action, detail))
    except Exception:
        pass


# ===== 站点外观 / 链接配置 =====
def _default_site():
    return {
        "title": "凌霄中枢",
        "subtitle": "",
        "footer": "改链接：在后台「链接管理」里增删改；天气数据由本机后端代理获取。",
        "announcement": "",
        "popup": {"enabled": False, "title": "公告", "text": "", "days": 7},
        "theme": "pink",
        "modules": {"weather": True, "music": True, "radio": True, "access": True, "earthquake": True,
                     "nodes": True, "propagation": True, "domains": True, "thermal": True,
                     "host": True, "hitokoto": True, "geo": True, "typhoon": True,
                     "globalCyclone": True, "xwOb": True, "xwFc": True, "xwAir": True,
                     "xwLt": True, "sanya": True, "swfreq": True, "translate": False, "ai": False},
        "groups": [
            {"id": "g1", "icon": "📡", "title": "无线电 / SDR", "links": [
                {"id": "l1", "icon": "📡", "name": "just Jakob WebSDR", "url": "https://sdr2.justjakob.de/", "desc": "德国公开短波接收", "hidden": False, "pinned": False},
                {"id": "l2", "icon": "📻", "name": "k1ra.us UberSDR", "url": "http://kiwisdr.k1ra.us:8073/", "desc": "在线 Web SDR 接收站（水波图）", "hidden": False, "pinned": False},
                {"id": "l3", "icon": "📻", "name": "BH4DTS OpenWebRX", "url": "http://sdr.bh4dts.site:8073/", "desc": "OpenWebRX 在线接收站（水波图）", "hidden": False, "pinned": False},
                {"id": "l4", "icon": "🛰️", "name": "NOAA 气象卫星", "url": "https://www.nesdis.noaa.gov/", "desc": "极轨卫星云图接收参考", "hidden": False, "pinned": False},
            ]},
            {"id": "g2", "icon": "📡", "title": "SDR 软件 / 官网", "links": [
                {"id": "l5", "icon": "🗺️", "name": "ReceiverBook 目录", "url": "https://www.receiverbook.de/", "desc": "全球在线 SDR 接收站目录（可筛 OpenWebRX）", "hidden": False, "pinned": False},
            ]},
            {"id": "g3", "icon": "🖥️", "title": "服务器 / 运维", "links": [
                {"id": "l6", "icon": "🐍", "name": "本机导航", "url": "https://example.com/", "desc": "自建服务（示例）", "hidden": False, "pinned": False},
                {"id": "l7", "icon": "🐳", "name": "Docker 文档", "url": "https://docs.docker.com/", "desc": "容器命令速查", "hidden": False, "pinned": False},
                {"id": "l8", "icon": "📓", "name": "Debian 手册", "url": "https://www.debian.org/doc/", "desc": "系统与包管理", "hidden": False, "pinned": False},
            ]},
            {"id": "g4", "icon": "🛡️", "title": "安全 / 漏洞", "links": [
                {"id": "l9", "icon": "🛡️", "name": "NVD 漏洞库", "url": "https://nvd.nist.gov/", "desc": "NIST 通用 CVE 检索与评分", "hidden": False, "pinned": False},
                {"id": "l10", "icon": "📋", "name": "CVE 官方目录", "url": "https://www.cve.org/", "desc": "全球 CVE 编号与详情", "hidden": False, "pinned": False},
                {"id": "l11", "icon": "🇨🇳", "name": "CNNVD 国家漏洞库", "url": "https://www.cnnvd.org.cn/", "desc": "国内漏洞标准库", "hidden": False, "pinned": False},
                {"id": "l12", "icon": "🚨", "name": "CISA 被利用目录", "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", "desc": "正在野利用的高危漏洞", "hidden": False, "pinned": False},
                {"id": "l13", "icon": "🐧", "name": "Ubuntu 安全公告", "url": "https://ubuntu.com/security/notices", "desc": "Debian/Ubuntu 包补丁", "hidden": False, "pinned": False},
                {"id": "l14", "icon": "🎩", "name": "Red Hat CVE 公告", "url": "https://access.redhat.com/security/security-updates/cve", "desc": "RHEL 内核与组件漏洞", "hidden": False, "pinned": False},
                {"id": "l15", "icon": "💥", "name": "Exploit-DB 利用库", "url": "https://www.exploit-db.com/", "desc": "公开漏洞利用样本参考", "hidden": False, "pinned": False},
                {"id": "l16", "icon": "🗃️", "name": "OSV 开源漏洞库", "url": "https://osv.dev/", "desc": "按软件包查依赖漏洞", "hidden": False, "pinned": False},
            ]},
            {"id": "g5", "icon": "🧰", "title": "常用工具", "links": [
                {"id": "l17", "icon": "🐙", "name": "GitHub", "url": "https://github.com/", "desc": "代码与仓库", "hidden": False, "pinned": False},
                {"id": "l18", "icon": "🔍", "name": "Bing 搜索", "url": "https://www.bing.com/", "desc": "网页检索", "hidden": False, "pinned": False},
                {"id": "l19", "icon": "🌐", "name": "网页翻译", "url": "https://translate.google.com/", "desc": "外文页面翻译", "hidden": False, "pinned": False},
                {"id": "l20", "icon": "🧮", "name": "MD5/校验", "url": "https://md5.gromweb.com/", "desc": "文件哈希核对", "hidden": False, "pinned": False},
            ]},
        ],
        "updated_at": "",
    }


def _load_site():
    site = _default_site()
    try:
        with open(SITE_CONF, "r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            for k in ("title", "subtitle", "footer", "announcement", "theme"):
                if k in data:
                    site[k] = str(data[k])
            pop = data.get("popup")
            if isinstance(pop, dict):
                site["popup"] = _clean_popup(pop)
            mods = data.get("modules")
            if isinstance(mods, dict):
                for k in ("weather", "music", "radio", "access", "earthquake", "nodes",
                      "propagation", "domains", "thermal", "host", "hitokoto", "geo", "typhoon",
                      "globalCyclone", "xwOb", "xwFc", "xwAir", "xwLt", "sanya", "swfreq", "ai"):
                    site["modules"][k] = bool(mods.get(k, k != "ai"))
                site["modules"]["translate"] = bool(mods.get("translate", False))
            if isinstance(data.get("groups"), list):
                site["groups"] = data["groups"]
    except FileNotFoundError:
        _save_site(site)
    except Exception:
        pass
    return site


def _broadcast_site_changed():
    with _sse_lock:
        subs = list(_sse_subs)
    for q in subs:
        try:
            q.put_nowait("changed")
        except Exception:
            pass


def _save_site(site):
    site["updated_at"] = _now_bj().strftime("%Y-%m-%d %H:%M:%S")
    tmp = SITE_CONF + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(site, f, ensure_ascii=False, indent=2)
    os.replace(tmp, SITE_CONF)
    _broadcast_site_changed()


def _clean_popup(pop):
    """清洗弹窗公告配置：开关 / 标题 / 正文 / 保留天数(0~30 天)。"""
    if not isinstance(pop, dict):
        pop = {}
    try:
        days = int(pop.get("days", 7))
    except (TypeError, ValueError):
        days = 7
    days = max(0, min(30, days))
    return {
        "enabled": bool(pop.get("enabled", False)),
        "title": str(pop.get("title", "公告"))[:30],
        "text": str(pop.get("text", ""))[:500],
        "days": days,
    }


def _clean_link(l):
    if not isinstance(l, dict):
        return None
    url = str(l.get("url", "")).strip()
    name = str(l.get("name", "")).strip()
    if not name or not (url.startswith("http://") or url.startswith("https://")):
        return None
    return {
        "id": str(l.get("id") or secrets.token_hex(6)),
        "icon": str(l.get("icon", "") or "🔗"),
        "name": name, "url": url,
        "desc": str(l.get("desc", "") or ""),
        "hidden": bool(l.get("hidden", False)),
        "pinned": bool(l.get("pinned", False)),
    }


def _clean_site(data):
    """清洗后台提交的站点配置，丢弃非法分组/链接。"""
    out = _default_site()
    if not isinstance(data, dict):
        return out
    for k in ("title", "subtitle", "footer", "announcement"):
        if k in data:
            out[k] = str(data[k])[:200]
    out["popup"] = _clean_popup(data.get("popup"))
    theme = str(data.get("theme", "pink"))
    out["theme"] = theme if re.fullmatch(r"[A-Za-z0-9\-]{1,32}", theme) else "pink"
    mods = data.get("modules")
    if isinstance(mods, dict):
        for k in ("weather", "music", "radio", "access", "earthquake", "nodes",
                      "propagation", "domains", "thermal", "host", "hitokoto", "geo", "typhoon",
                      "globalCyclone", "xwOb", "xwFc", "xwAir", "xwLt", "sanya", "swfreq", "ai"):
            out["modules"][k] = bool(mods.get(k, k != "ai"))
        out["modules"]["translate"] = bool(mods.get("translate", False))
    groups = []
    for g in data.get("groups", []) or []:
        if not isinstance(g, dict):
            continue
        title = str(g.get("title", "")).strip()
        if not title:
            continue
        links = [c for c in (_clean_link(x) for x in g.get("links", []) or []) if c]
        groups.append({
            "id": str(g.get("id") or secrets.token_hex(6)),
            "icon": str(g.get("icon", "") or "📁"),
            "title": title, "links": links,
        })
    out["groups"] = groups
    return out


def _public_site(site):
    """下发到前台的公开配置：剔除隐藏链接与内部标记。"""
    groups = []
    for g in site.get("groups", []):
        links = [{
            "icon": l.get("icon", ""), "name": l.get("name", ""),
            "url": l.get("url", ""), "desc": l.get("desc", ""),
        } for l in g.get("links", []) if not l.get("hidden")]
        if links:
            groups.append({"icon": g.get("icon", ""), "title": g.get("title", ""), "links": links})
    return {
        "title": site.get("title", "凌霄中枢"),
        "subtitle": site.get("subtitle", ""),
        "announcement": site.get("announcement", ""),
        "popup": site.get("popup", {"enabled": False, "title": "公告", "text": "", "days": 7}),
        "theme": site.get("theme", "pink"),
        "modules": site.get("modules", {}),
        "groups": groups,
    }


# 天气主用源：和风链路已摘除；默认坐标与缓存窗口保留，实况回退 WeatherAPI / Open-Meteo 空气兜底
QW_LOC = os.environ.get("QW_LOC", "111.7012,40.7925")  # 经度,纬度（呼和浩特赛罕区）
QW_CACHE_TTL = int(os.environ.get("QW_CACHE_TTL", "120"))  # 成功结果缓存秒数，窗口内不回源上游
OM_AIR_HOST = os.environ.get("OM_AIR_HOST", "air-quality-api.open-meteo.com")  # 免 key 空气质量源

# ---- WeatherAPI 新天气源（仅香港主用机配置；冷备/半挂节点不接通）----
WAPI_KEY = os.environ.get("WAPI_KEY", "")
WAPI_HOST = os.environ.get("WAPI_HOST", "https://api.weatherapi.com/v1").rstrip("/")
WAPI_TIMEOUT = float(os.environ.get("WAPI_TIMEOUT", "10"))

# ---- 心知天气（Seniverse）公私钥签名天气源（仅香港主用机配置；密钥不下发前端）----
# 控制台-产品管理 每组密钥含公钥 uid 与私钥 key；签名方式请求只带公钥与签名，私钥不进 URL。
SENSE_UID = os.environ.get("SENSE_UID", "")          # 公钥
SENSE_KEY = os.environ.get("SENSE_KEY", "")          # 私钥
SENSE_HOST = os.environ.get("SENSE_HOST", "https://api.seniverse.com").rstrip("/")
SENSE_TTL = int(os.environ.get("SENSE_TTL", "1800"))  # 签名有效期秒，默认 30 分钟
SENSE_TIMEOUT = float(os.environ.get("SENSE_TIMEOUT", "10"))

# ---- 三亚卡片：天气走 Xweather 固定坐标，海洋浪况/潮汐走 WeatherAPI marine.json ----
SANYA_LOC = os.environ.get("SANYA_LOC", "109.51,18.25")  # 经度,纬度（海南三亚）
MARINE_CACHE_TTL = int(os.environ.get("MARINE_CACHE_TTL", "1800"))  # 海洋浪况变化慢，30 分钟缓存
_marine_lock = threading.Lock()
_marine_cache = {}
_marine_stat = {"calls": 0, "ok": 0, "fail": 0, "last_err": None, "last_err_time": None}

# ---- 预留可插拔天气源（通用接入位；默认未启用，返回空态，不向外发请求）----
# 以后接入任意天气 API：置 WEATHER_ENABLED=1，填 WEATHER_BASE_URL / WEATHER_API_KEY，
# 适配函数见 fetch_plugin_weather()；当前仅预留接口位，未接上游。
WEATHER_ENABLED = os.environ.get("WEATHER_ENABLED", "0").strip() not in ("0", "", "false", "False", "FALSE")
WEATHER_PROVIDER = os.environ.get("WEATHER_PROVIDER", "").strip()
WEATHER_BASE_URL = os.environ.get("WEATHER_BASE_URL", "").strip().rstrip("/")
WEATHER_API_KEY = os.environ.get("WEATHER_API_KEY", "").strip()
WEATHER_TIMEOUT = float(os.environ.get("WEATHER_TIMEOUT", "10"))

# ---- 预警英文机器翻译（Google 翻译免 key 端点；译文缓存，失败回退英文原文）----
TRANS_ENABLED = os.environ.get("TRANS_ENABLED", "1") == "1"
TRANS_CACHE_TTL = int(os.environ.get("TRANS_CACHE_TTL", "21600"))  # 译文缓存秒数
TRANS_TIMEOUT = float(os.environ.get("TRANS_TIMEOUT", "8"))
_trans_lock = threading.Lock()
_trans_cache = {}  # hash -> {"zh": str, "ts": float}

# ---- 台风（热带气旋）：本地空态占位，全球台风走 Xweather ----
TY_CACHE_TTL = int(os.environ.get("TY_CACHE_TTL", "3600"))  # 台风变化慢，1 小时缓存
_ty_lock = threading.Lock()
_ty_cache = {}  # "default" -> {"data":..., "ts":...}
_ty_stat = {"calls": 0, "ok": 0, "fail": 0, "last_err": None, "last_err_time": None}

# ---- 全球热带气旋：预留上游 Xweather（原 AerisWeather）；未配置凭据时返回空态，不向外发请求 ----
# 兜底上游位（NHC 大西洋/东太平洋、JTWC 其余大洋）留待后续接入。
XW_ID = os.environ.get("XW_CLIENT_ID", "")
XW_SECRET = os.environ.get("XW_CLIENT_SECRET", "")
XW_HOST = os.environ.get("XW_HOST", "data.api.xweather.com")
GT_CACHE_TTL = int(os.environ.get("GT_CACHE_TTL", "21600"))  # 上游约 6 小时更新
_gt_lock = threading.Lock()
_gt_cache = {}  # "default" -> {"data":..., "ts":...}
_gt_stat = {"calls": 0, "ok": 0, "fail": 0, "last_err": None, "last_err_time": None}

# ---- Xweather 常规气象：观测/预报/空气/雷电（复用 XW_ID/XW_SECRET）----
# 计费 multiplier：观测/预报 1x，空气 5x，雷电 10x；缓存适当拉长以控免费额度
XW_OBS_TTL = int(os.environ.get("XW_OBS_TTL", "600"))
XW_FC_TTL = int(os.environ.get("XW_FC_TTL", "1800"))
XW_AIR_TTL = int(os.environ.get("XW_AIR_TTL", "3600"))
XW_LT_TTL = int(os.environ.get("XW_LT_TTL", "300"))
# 观测站在国内无覆盖（warn_no_data），实况观测固定走美国凤凰城站点；可用 XW_OBS_LOC 覆盖（经度,纬度）。
XW_OBS_LOC = os.environ.get("XW_OBS_LOC", "-112.074,33.474")
_xw_lock = threading.Lock()
_xw_cache = {"obs": {}, "fc": {}, "air": {}, "lt": {}}  # 坐标 -> {"data":..., "ts":...}
_xw_stat = {k: {"calls": 0, "ok": 0, "fail": 0, "last_err": None,
                "last_err_time": None} for k in ("obs", "fc", "air", "lt")}

# ---- AI 对话预留（未配置上游时接口返回占位，不向外发出请求）----
# 端点/密钥只留在后端，不下发前端；key 不在任何响应里回显。
AI_ENABLED = os.environ.get("AI_ENABLED", "0") == "1"
AI_BASE_URL = os.environ.get("AI_BASE_URL", "").rstrip("/")
AI_API_KEY = os.environ.get("AI_API_KEY", "")
AI_MODEL = os.environ.get("AI_MODEL", "bailu-2.9-preview")
AI_TIMEOUT = float(os.environ.get("AI_TIMEOUT", "30"))

# ---- 地震目录（中国地震台网官方静态目录，免 key）----
EQ_HOST = os.environ.get("EQ_HOST", "https://www.ceic.ac.cn")
EQ_PATH = os.environ.get("EQ_PATH", "/data/data.json")
EQ_CACHE_TTL = int(os.environ.get("EQ_CACHE_TTL", "300"))  # 目录刷新不频繁，5 分钟缓存
EQ_LIMIT = int(os.environ.get("EQ_LIMIT", "10"))            # 前端展示条数
EQ_MIN_MAG = float(os.environ.get("EQ_MIN_MAG", "0"))        # 最小震级过滤
EQ_LOC = os.environ.get("EQ_LOC", "111.70,40.79")            # 呼和浩特赛罕区，用于估算震中距
# 历史播报落盘：每次回源按 id 去重并入本地 JSON，超出上限截断最旧条目
EQ_HISTORY_FILE = os.environ.get("EQ_HISTORY_FILE", os.path.join(BASE_DIR, "eq_history.json"))
EQ_HISTORY_MAX = int(os.environ.get("EQ_HISTORY_MAX", "500"))

_eq_lock = threading.Lock()
_eq_hist_lock = threading.Lock()
_eq_hist_events = []
_eq_hist_ids = set()
_eq_cache = {"data": None, "ts": 0}
_eq_stat = {"calls": 0, "ok": 0, "fail": 0, "last_err": None, "last_err_time": None}

# ---- 节点状态（本机 TCP 端口探测，无依赖、免 key）----
# 节点清单放同目录 nodes.json；文件不存在时用内置默认，全部为公网主机端口。
NODES_FILE = os.environ.get("NODES_FILE", os.path.join(os.path.dirname(os.path.abspath(__file__)), "nodes.json"))
NODES_CACHE_TTL = int(os.environ.get("NODES_CACHE_TTL", "30"))   # 探测结果缓存秒数
NODES_TIMEOUT = float(os.environ.get("NODES_TIMEOUT", "3"))      # 单节点探测超时
NODES_DEFAULT = [
    {"name": "源站 6395", "host": "127.0.0.1", "port": 80, "note": "dashy 主站"},
    {"name": "西安机", "host": "103.236.72.107", "port": 40338, "note": ""},
    {"name": "zzj3", "host": "zzj3.wch1.top", "port": 32614, "note": ""},
    {"name": "香港机", "host": "103.214.172.7", "port": 443, "note": ""},
]

_nodes_lock = threading.Lock()
_nodes_cache = {"data": None, "ts": 0}
_nodes_stat = {"calls": 0, "ok": 0, "fail": 0, "last_err": None, "last_err_time": None}

# ---- 短波传播（NOAA SWPC 公开数据，免 key）----
# 用太阳射电流量 F10.7、行星 Kp 指数、太阳风 IMF Bz 估算 HF 各波段可通性。
# 属经验模型，只反映大尺度趋势，不替代电离层垂测与实测信标。
SP_KP_URL = os.environ.get("SP_KP_URL", "https://services.swpc.noaa.gov/json/planetary_k_index_1m.json")
SP_FLUX_URL = os.environ.get("SP_FLUX_URL", "https://services.swpc.noaa.gov/products/summary/10cm-flux.json")
SP_WIND_URL = os.environ.get("SP_WIND_URL", "https://services.swpc.noaa.gov/products/summary/solar-wind-speed.json")
SP_BZ_URL = os.environ.get("SP_BZ_URL", "https://services.swpc.noaa.gov/products/summary/solar-wind-mag-field.json")
SP_CACHE_TTL = int(os.environ.get("SP_CACHE_TTL", "600"))   # 传播参数 10 分钟缓存
SP_TZ_OFFSET = int(os.environ.get("SP_TZ_OFFSET", "8"))     # 判定昼夜用的时区偏移

# KiwiSDR 公共节点：清单放同目录 kiwi.json，探 /status 取在线状态与占用人数
KIWI_FILE = os.environ.get("KIWI_FILE", os.path.join(os.path.dirname(os.path.abspath(__file__)), "kiwi.json"))
KIWI_CACHE_TTL = int(os.environ.get("KIWI_CACHE_TTL", "60"))
KIWI_TIMEOUT = float(os.environ.get("KIWI_TIMEOUT", "6"))
KIWI_DEFAULT = [
    {"name": "K1RA 弗吉尼亚", "host": "kiwisdr.k1ra.us", "port": 8073},
    {"name": "BH4DTS 南京", "host": "sdr.bh4dts.site", "port": 8073},
]

# ---- 短波频率表 / 广播时段（本地静态清单，免 key）----
SWFREQ_FILE = os.environ.get("SWFREQ_FILE", os.path.join(os.path.dirname(os.path.abspath(__file__)), "swfreq.json"))
SWFREQ_CACHE_TTL = int(os.environ.get("SWFREQ_CACHE_TTL", "300"))

_swf_lock = threading.Lock()
_swf_cache = {"data": None, "ts": 0}
_swf_stat = {"calls": 0, "ok": 0, "fail": 0, "last_err": None, "last_err_time": None}

# ---- 域名与证书到期（RDAP 查域名 + TLS 握手取证书，免 key）----
DOMAINS_FILE = os.environ.get("DOMAINS_FILE", os.path.join(os.path.dirname(os.path.abspath(__file__)), "domains.json"))
DOM_CACHE_TTL = int(os.environ.get("DOM_CACHE_TTL", "21600"))  # 到期信息变化慢，6 小时缓存
DOM_RDAP = os.environ.get("DOM_RDAP", "https://rdap.org/domain/")
DOM_DEFAULT = [
    {"name": "凌霄中枢", "host": "629.pw0769.site", "port": 443, "domain": "pw0769.site"},
    {"name": "wch1.top", "host": "", "port": 0, "domain": "wch1.top"},
]

_sp_lock = threading.Lock()
_sp_cache = {"data": None, "ts": 0}
_sp_stat = {"calls": 0, "ok": 0, "fail": 0, "last_err": None, "last_err_time": None}

_kiwi_lock = threading.Lock()
_kiwi_cache = {"data": None, "ts": 0}
_kiwi_stat = {"calls": 0, "ok": 0, "fail": 0, "last_err": None, "last_err_time": None}

_dom_lock = threading.Lock()
_dom_cache = {"data": None, "ts": 0}
_dom_stat = {"calls": 0, "ok": 0, "fail": 0, "last_err": None, "last_err_time": None}

_qw_lock = threading.Lock()
_qw_cache = {}  # loc("lon,lat") -> {"data":..., "ts":...}，按坐标分别缓存
_qw_stat = {"calls": 0, "ok": 0, "fail": 0, "last_err": None, "last_err_time": None}
_QW_MAX_CACHE = 10  # 最多保留多少个坐标的缓存，控制 64M 内存


def _valid_loc(lon, lat):
    """校验经纬度，返回 'lon,lat'（两位小数）；非法返回 None。"""
    try:
        lon = float(lon)
        lat = float(lat)
    except (TypeError, ValueError):
        return None
    if -180 <= lon <= 180 and -90 <= lat <= 90:
        return "%.2f,%.2f" % (lon, lat)
    return None


def _pm25_level(v):
    try:
        v = float(v)
    except (TypeError, ValueError):
        return "暂无", "#8b95a7"
    if v <= 35:
        return "优", "#3ddc84"
    if v <= 75:
        return "良", "#e8c53a"
    if v <= 115:
        return "轻度污染", "#f08a24"
    if v <= 150:
        return "中度污染", "#e0453a"
    if v <= 250:
        return "重度污染", "#8e44ad"
    return "严重污染", "#7a1f1f"


# 国标 AQI 分段限值（HJ 633）：(浓度下限, 浓度上限, IAQI 下限, IAQI 上限)
_PM25_BP = [(0, 35, 0, 50), (35, 75, 50, 100), (75, 115, 100, 150),
            (115, 150, 150, 200), (150, 250, 200, 300), (250, 350, 300, 400),
            (350, 500, 400, 500)]
_PM10_BP = [(0, 50, 0, 50), (50, 150, 50, 100), (150, 250, 100, 150),
            (250, 350, 150, 200), (350, 420, 200, 300), (420, 500, 300, 400),
            (500, 600, 400, 500)]


def _iaqi(c, bp):
    """按分段限值线性插值单项 IAQI。"""
    if c is None:
        return None
    try:
        c = float(c)
    except (TypeError, ValueError):
        return None
    if c <= 0:
        return 0
    for lo, hi, ilo, ihi in bp:
        if c <= hi:
            return round((ihi - ilo) / (hi - lo) * (c - lo) + ilo)
    return 500


def _aqi_level(aqi):
    if aqi <= 50:
        return "优", "#2e9e6b"
    if aqi <= 100:
        return "良", "#f0b429"
    if aqi <= 150:
        return "轻度污染", "#f08a24"
    if aqi <= 200:
        return "中度污染", "#e0453a"
    if aqi <= 300:
        return "重度污染", "#7a3fa0"
    return "严重污染", "#6b1f1f"


def _aqi_from_pm(pm25, pm10):
    """由 PM2.5/PM10 估算国标 AQI：取单项 IAQI 最大者，返回等级、配色与首要污染物。"""
    cand = []
    i25 = _iaqi(pm25, _PM25_BP)
    i10 = _iaqi(pm10, _PM10_BP)
    if i25 is not None:
        cand.append((i25, "PM2.5"))
    if i10 is not None:
        cand.append((i10, "PM10"))
    if not cand:
        return None
    iaqi, primary = max(cand, key=lambda x: x[0])
    aqi = int(iaqi)
    cat, color = _aqi_level(aqi)
    if aqi <= 50:
        primary = "—"
    return {"aqi": aqi, "category": cat, "color": color, "primary": primary}


def _fetch_air_om(loc):
    parts = (loc.split(",") + [None, None])[:2]
    lon, lat = parts[0], parts[1]
    if not lon or not lat:
        return None
    qs = urllib.parse.urlencode({"latitude": lat, "longitude": lon, "current": "pm2_5,pm10", "timezone": "auto"})
    url = "https://%s/v1/air-quality?%s" % (OM_AIR_HOST, qs)
    req = urllib.request.Request(url, headers={"User-Agent": "dashy/1.0"})
    with urllib.request.urlopen(req, timeout=8) as r:
        raw = r.read()
    if raw[:2] == b"\x1f\x8b":
        raw = gzip.decompress(raw)
    cur = (json.loads(raw.decode("utf-8")).get("current") or {})
    pm25, pm10 = cur.get("pm2_5"), cur.get("pm10")
    if pm25 is None and pm10 is None:
        return None
    a = _aqi_from_pm(pm25, pm10) or {}
    return {"aqi": a.get("aqi"), "category": a.get("category"), "color": a.get("color"),
            "primary": a.get("primary", ""), "pm25": pm25, "pm10": pm10}


def _google_translate(text, sl="en", tl="zh-CN"):
    """Google 翻译免 key 端点；失败抛异常，由上层回退原文。"""
    if not text or not str(text).strip():
        return text
    q = urllib.parse.quote(text)
    url = ("https://translate.googleapis.com/translate_a/single"
           "?client=gtx&sl=%s&tl=%s&dt=t&q=%s" % (sl, tl, q))
    req = urllib.request.Request(
        url, headers={"User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120.0 Safari/537.36"})
    with urllib.request.urlopen(req, timeout=TRANS_TIMEOUT) as r:
        d = json.loads(r.read().decode("utf-8", "ignore") or "{}")
    return "".join(seg[0] for seg in (d[0] or []) if seg and seg[0])


def translate_text(text, sl="en", tl="zh-CN"):
    """翻译单段文本并按原文缓存；未启用、空串或翻译失败时回退英文原文。"""
    if not TRANS_ENABLED or text is None:
        return text
    text = str(text)
    if not text.strip():
        return text
    h = hashlib.md5((sl + "|" + tl + "|" + text).encode("utf-8")).hexdigest()
    now = time.time()
    with _trans_lock:
        ent = _trans_cache.get(h)
        if ent and now - ent["ts"] < TRANS_CACHE_TTL:
            return ent["zh"]
    try:
        zh = (_google_translate(text, sl, tl) or "").strip() or text
    except Exception:
        return text
    with _trans_lock:
        _trans_cache[h] = {"zh": zh, "ts": now}
    return zh


# ===== WeatherAPI 新源映射 =====
_WAPI_WIND_DIR = {
    "N": "北", "NNE": "东北偏北", "NE": "东北", "ENE": "东北偏东",
    "E": "东", "ESE": "东南偏东", "SE": "东南", "SSE": "东南偏南",
    "S": "南", "SSW": "西南偏南", "SW": "西南", "WSW": "西南偏西",
    "W": "西", "WNW": "西北偏西", "NW": "西北", "NNW": "西北偏北",
}
_WAPI_SEV_COLOR = {
    "extreme": "red", "severe": "red", "moderate": "orange", "minor": "yellow",
}


def _wapi_wind_scale(kph):
    """按蒲福风级由风速（kph）估算风级，缺省返回 None。"""
    try:
        kph = float(kph)
    except (TypeError, ValueError):
        return None
    if kph < 1:
        return 0
    if kph < 12:
        return 1
    if kph < 20:
        return 2
    if kph < 29:
        return 3
    if kph < 39:
        return 4
    if kph < 50:
        return 5
    if kph < 62:
        return 6
    if kph < 75:
        return 7
    if kph < 89:
        return 8
    if kph < 103:
        return 9
    if kph < 118:
        return 10
    if kph < 134:
        return 11
    return 12


def _wapi_icon(icon):
    if not icon:
        return None
    return "https:" + icon if icon.startswith("//") else icon


def _wapi_get(path, query):
    query = dict(query)
    query["key"] = WAPI_KEY
    qs = urllib.parse.urlencode(query)
    url = "%s/%s?%s" % (WAPI_HOST, path.lstrip("/"), qs)
    req = urllib.request.Request(url, headers={"User-Agent": "dashy/1.0"})
    with urllib.request.urlopen(req, timeout=WAPI_TIMEOUT) as r:
        return json.loads(r.read().decode("utf-8", "ignore") or "{}")


def _wapi_norm_air(aq):
    if not aq:
        return None
    pm25, pm10 = aq.get("pm2_5"), aq.get("pm10")
    a = _aqi_from_pm(pm25, pm10) or {}
    return {"aqi": a.get("aqi"), "category": a.get("category"), "color": a.get("color"),
            "primary": a.get("primary", ""), "pm25": pm25, "pm10": pm10}


def _wapi_norm_current(c):
    cond = c.get("condition") or {}
    return {
        "icon": _wapi_icon(cond.get("icon")),
        "text": cond.get("text"),
        "temp": c.get("temp_c"),
        "windDir": _WAPI_WIND_DIR.get(c.get("wind_dir"), c.get("wind_dir")),
        "windScale": _wapi_wind_scale(c.get("wind_kph")),
        "windSpeed": c.get("wind_kph"),
        "humidity": c.get("humidity"),
        "feelsLike": c.get("feelslike_c"),
        "pressure": c.get("pressure_mb"),
        "vis": c.get("vis_km"),
        "cloud": c.get("cloud"),
        "dew": c.get("dewpoint_c"),
        "precip": c.get("precip_mm"),
        "obsTime": c.get("last_updated"),
    }


def _wapi_norm_day(day, astro, date):
    cond = day.get("condition") or {}
    return {
        "date": date,
        "textDay": cond.get("text"),
        "textNight": cond.get("text"),
        "iconDay": _wapi_icon(cond.get("icon")),
        "iconNight": _wapi_icon(cond.get("icon")),
        "tempMax": day.get("maxtemp_c"),
        "tempMin": day.get("mintemp_c"),
        "windDir": None,
        "windScale": _wapi_wind_scale(day.get("maxwind_kph")),
        "windSpeed": day.get("maxwind_kph"),
        "humidity": day.get("avghumidity"),
        "precip": day.get("totalprecip_mm"),
        "uvIndex": day.get("uv"),
        "vis": day.get("avgvis_km"),
        "cloud": None,
        "sunrise": (astro or {}).get("sunrise"),
        "sunset": (astro or {}).get("sunset"),
        "moonPhase": (astro or {}).get("moon_phase"),
    }


def _wapi_norm_hour(h):
    cond = h.get("condition") or {}
    pop = max(h.get("chance_of_rain") or 0, h.get("chance_of_snow") or 0)
    return {
        "fxTime": h.get("time"),
        "temp": h.get("temp_c"),
        "icon": _wapi_icon(cond.get("icon")),
        "text": cond.get("text"),
        "windDir": _WAPI_WIND_DIR.get(h.get("wind_dir"), h.get("wind_dir")),
        "windScale": _wapi_wind_scale(h.get("wind_kph")),
        "windSpeed": h.get("wind_kph"),
        "humidity": h.get("humidity"),
        "pop": pop,
        "precip": h.get("precip_mm"),
        "pressure": h.get("pressure_mb"),
        "cloud": h.get("cloud"),
        "dew": h.get("dewpoint_c"),
    }


def _wapi_norm_alert(a):
    """归一化 WeatherAPI 预警；英文标题/正文/指南经机器翻译，失败回退原文。"""
    sev = (a.get("severity") or "").lower()
    return {
        "id": hashlib.md5((str(a.get("headline")) + "|" + str(a.get("effective"))).encode("utf-8")).hexdigest(),
        "sender": "WeatherAPI",
        "type": translate_text(a.get("event")),
        "icon": None,
        "color": _WAPI_SEV_COLOR.get(sev, "gray"),
        "severity": a.get("severity"),
        "headline": translate_text(a.get("headline")),
        "description": translate_text(a.get("desc")),
        "instruction": translate_text(a.get("instruction")),
        "issuedTime": a.get("effective"),
        "expireTime": a.get("expires"),
    }


def fetch_wapi(loc):
    """一次 forecast 拉取实况/3 天/逐时/空气/预警，映射为本站天气结构。"""
    lon, lat = (loc.split(",") + [None, None])[:2]
    if not WAPI_KEY:
        raise RuntimeError("weatherapi key not configured")
    q = "%s,%s" % (lat, lon)
    data = _wapi_get("forecast.json", {
        "q": q, "days": 3, "aqi": "yes", "alerts": "yes", "lang": "zh_cmn",
    })
    c = data.get("current") or {}
    out = {
        "ok": True,
        "icon": None, "text": None, "temp": None, "windDir": None,
        "windScale": None, "windSpeed": None, "humidity": None,
        "feelsLike": None, "pressure": None, "vis": None, "cloud": None,
        "dew": None, "precip": None, "obsTime": None,
        "daily": [], "hourly": [], "air": None, "indices": [], "alerts": [],
    }
    out.update(_wapi_norm_current(c))
    out["air"] = _wapi_norm_air(c.get("air_quality"))
    fc = data.get("forecast", {}).get("forecastday", []) or []
    for day in fc:
        out["daily"].append(_wapi_norm_day(day.get("day") or {}, day.get("astro"), day.get("date")))
        for h in (day.get("hour") or []):
            out["hourly"].append(_wapi_norm_hour(h))
    out["alerts"] = [_wapi_norm_alert(a) for a in (data.get("alerts", {}).get("alert") or [])]
    return out


# ---- 心知天气（Seniverse）公私钥签名 ----

def _sense_sig():
    """心知签名：参与签名参数仅 ts/ttl/uid（字典序），HMAC-SHA1(私钥) → Base64。

    私钥只用于本地签名，不出现在请求地址；sig 取原始 Base64，随 query 统一编码，
    其它业务参数（location/language/unit）不参与签名。
    """
    ts = str(int(time.time()))
    msg = "ts=%s&ttl=%s&uid=%s" % (ts, SENSE_TTL, SENSE_UID)
    digest = hmac.new(SENSE_KEY.encode("utf-8"), msg.encode("utf-8"), hashlib.sha1).digest()
    # sig 取原始 Base64；随 query 统一由 urlencode 编码，不再单独二次编码
    sig = base64.b64encode(digest).decode("utf-8")
    return {"uid": SENSE_UID, "ts": ts, "ttl": SENSE_TTL, "sig": sig}


def _sense_loc(loc):
    """本站 lon,lat → 心知 lat:lon（英文冒号分隔）。"""
    lon, lat = (loc.split(",") + [None, None])[:2]
    try:
        return "%.2f:%.2f" % (float(lat), float(lon))
    except (TypeError, ValueError):
        return loc


def _sense_get(path, query):
    if not (SENSE_UID and SENSE_KEY):
        raise RuntimeError("seniverse keys not configured")
    q = dict(query)
    q.update(_sense_sig())
    qs = urllib.parse.urlencode(q)
    url = "%s/v3/%s?%s" % (SENSE_HOST, path.lstrip("/"), qs)
    req = urllib.request.Request(url, headers={"User-Agent": "dashy/1.0"})
    with urllib.request.urlopen(req, timeout=SENSE_TIMEOUT) as r:
        raw = r.read()
    if raw[:2] == b"\x1f\x8b":
        raw = gzip.decompress(raw)
    data = json.loads(raw.decode("utf-8", "ignore") or "{}")
    res = (data.get("results") or [None])[0]
    if not res:
        raise RuntimeError("seniverse empty result: " + str(data.get("status") or data)[:120])
    return res


def _sense_norm_current(n):
    return {
        "icon": n.get("code"),
        "text": n.get("text"),
        "temp": n.get("temperature"),
        "windDir": n.get("wind_direction"),
        "windScale": n.get("wind_scale"),
        "windSpeed": n.get("wind_speed"),
        "humidity": n.get("humidity"),
        "feelsLike": n.get("feels_like"),
        "pressure": n.get("pressure"),
        "vis": n.get("visibility"),
        "cloud": n.get("clouds"),
        "dew": n.get("dew_point"),
    }


def _sense_norm_day(d):
    return {
        "date": d.get("date"),
        "textDay": d.get("text_day"),
        "textNight": d.get("text_night"),
        "iconDay": d.get("code_day"),
        "iconNight": d.get("code_night"),
        "tempMax": d.get("high"),
        "tempMin": d.get("low"),
        "windDir": d.get("wind_direction"),
        "windScale": d.get("wind_scale"),
        "windSpeed": d.get("wind_speed"),
        "humidity": d.get("humidity"),
        "precip": d.get("precip") or d.get("rainfall"),
        "uvIndex": None,
        "vis": None,
        "cloud": None,
        "sunrise": None,
        "sunset": None,
        "moonPhase": None,
    }


def _sense_norm_hour(h):
    return {
        "fxTime": h.get("time"),
        "temp": h.get("temperature"),
        "icon": h.get("code"),
        "text": h.get("text"),
        "windDir": h.get("wind_direction"),
        "windScale": h.get("wind_scale"),
        "windSpeed": h.get("wind_speed"),
        "humidity": h.get("humidity"),
        "pop": None,
        "precip": h.get("precip"),
        "pressure": None,
        "cloud": None,
        "dew": None,
    }


_SENSE_ALERT_COLOR = {"红色": "red", "橙色": "orange", "黄色": "yellow", "蓝色": "blue"}


def _sense_norm_air(air):
    city = (air or {}).get("city") or {}
    if not city:
        return None
    pm25, pm10 = city.get("pm25"), city.get("pm10")
    est = _aqi_from_pm(pm25, pm10) or {}
    return {
        "aqi": city.get("aqi"),
        "category": city.get("quality") or est.get("category"),
        "color": est.get("color"),
        "primary": city.get("primary_pollutant") or est.get("primary") or "—",
        "pm25": pm25, "pm10": pm10,
    }


def _sense_norm_alert(a):
    return {
        "id": hashlib.md5((str(a.get("title")) + "|" + str(a.get("pub_date"))).encode("utf-8")).hexdigest(),
        "sender": "心知天气",
        "type": a.get("type"),
        "icon": None,
        "color": _SENSE_ALERT_COLOR.get(a.get("level"), "gray"),
        "severity": a.get("level"),
        "headline": a.get("title"),
        "description": a.get("description"),
        "instruction": None,
        "issuedTime": a.get("pub_date"),
        "expireTime": None,
    }


# 心知生活指数英文 key → (中文名, 图标, 是否在前端卡片展示)；试用版 27 项全量展示
_SENSE_IDX = {
    "ac": ("空调", "❄️", True),
    "air_pollution": ("空气污染", "😷", True),
    "airing": ("晾晒", "👕", True),
    "allergy": ("过敏", "🤧", True),
    "beer": ("啤酒", "🍺", True),
    "boating": ("划船", "🚣", True),
    "car_washing": ("洗车", "🚗", True),
    "chill": ("风寒", "🥶", True),
    "comfort": ("舒适", "😊", True),
    "dating": ("约会", "💑", True),
    "dressing": ("穿衣", "👔", True),
    "fishing": ("钓鱼", "🎣", True),
    "flu": ("感冒", "🤒", True),
    "hair_dressing": ("美发", "💇", True),
    "kiteflying": ("放风筝", "🪁", True),
    "makeup": ("化妆", "💄", True),
    "mood": ("心情", "😄", True),
    "morning_sport": ("晨练", "🏃", True),
    "night_life": ("夜生活", "🌙", True),
    "road_condition": ("路况", "🛣️", True),
    "shopping": ("逛街", "🛍️", True),
    "sport": ("运动", "⚽", True),
    "sunscreen": ("防晒", "🧴", True),
    "traffic": ("交通", "🚦", True),
    "travel": ("旅游", "✈️", True),
    "umbrella": ("雨伞", "☔", True),
    "uv": ("紫外线", "🕶️", True),
}


def _sense_norm_index(k, v):
    name, icon, _ = _SENSE_IDX.get(k, (k, "🌤️", False))
    return {"type": k, "name": name, "icon": icon,
            "category": v.get("brief"), "text": v.get("details")}


def fetch_seniverse(loc):
    """心知 v3 公私钥签名：实况 + 逐日/逐小时预报；空气质量由上层 Open-Meteo 兜底。"""
    if not (SENSE_UID and SENSE_KEY):
        raise RuntimeError("seniverse keys not configured")
    qloc = _sense_loc(loc)
    common = {"location": qloc, "language": "zh-Hans", "unit": "c"}
    now = _sense_get("weather/now.json", common)
    out = {
        "ok": True, "icon": None, "text": None, "temp": None, "windDir": None,
        "windScale": None, "windSpeed": None, "humidity": None,
        "feelsLike": None, "pressure": None, "vis": None, "cloud": None,
        "dew": None, "precip": None, "obsTime": now.get("last_update"),
        "daily": [], "hourly": [], "air": None, "indices": [], "alerts": [],
    }
    out.update(_sense_norm_current(now.get("now") or {}))
    # 逐日预报（免费版 3 天，拉取失败不阻断实况）
    try:
        d = _sense_get("weather/daily.json", dict(common, start=0, days=7))
        out["daily"] = [_sense_norm_day(x) for x in (d.get("daily") or [])]
    except Exception:
        out["daily"] = []
    # 逐小时预报（拉取失败不阻断实况）
    try:
        h = _sense_get("weather/hourly.json", dict(common, start=0, hours=24))
        out["hourly"] = [_sense_norm_hour(x) for x in (h.get("hourly") or [])]
    except Exception:
        out["hourly"] = []
    # 空气质量：优先心知实况，失败回退 Open-Meteo
    try:
        ar = _sense_get("air/now.json", common)
        out["air"] = _sense_norm_air(ar.get("air"))
    except Exception:
        out["air"] = None
    if not out["air"]:
        try:
            out["air"] = _fetch_air_om(loc)
        except Exception:
            out["air"] = None
    # 气象预警（拉取失败不阻断实况）
    try:
        al = _sense_get("weather/alarm.json", common)
        out["alerts"] = [_sense_norm_alert(x) for x in (al.get("alarms") or [])]
    except Exception:
        out["alerts"] = []
    # 生活指数（仅展示白名单常用项，拉取失败不阻断实况）
    try:
        sg = _sense_get("life/suggestion.json", common)
        sug = sg.get("suggestion") or {}
        out["indices"] = [_sense_norm_index(k, v) for k, v in sug.items()
                          if _SENSE_IDX.get(k, (None, None, False))[2]]
    except Exception:
        out["indices"] = []
    return out


def _wapi_norm_marine(data):
    """归一化 WeatherAPI marine.json：当前浪况 + 逐日浪高极值/潮汐。缺字段留空。"""
    loc = data.get("location") or {}
    days = []
    cur = None
    for fd in (data.get("forecast", {}).get("forecastday") or []):
        hours = fd.get("hour") or []
        tides = [{"time": t.get("tide_time"), "height": t.get("tide_height_mt"),
                  "type": t.get("tide_type")} for t in (fd.get("tides") or []) if isinstance(t, dict)]
        wh = [h.get("sig_ht_mt") for h in hours if isinstance(h, dict) and h.get("sig_ht_mt") is not None]
        sh = [h.get("swell_ht_mt") for h in hours if isinstance(h, dict) and h.get("swell_ht_mt") is not None]
        days.append({
            "date": fd.get("date"),
            "waveHeightMax": max(wh) if wh else None,
            "swellHeightMax": max(sh) if sh else None,
            "tides": tides,
        })
        if cur is None and hours and isinstance(hours[0], dict):
            h0 = hours[0]
            cur = {
                "waveHeight": h0.get("sig_ht_mt"),
                "swellHeight": h0.get("swell_ht_mt"),
                "swellDir": h0.get("swell_dir_16_point"),
                "swellPeriod": h0.get("swell_period_secs"),
                "waterTemp": h0.get("water_temp_c"),
            }
    return {"place": loc.get("name") or "三亚", "country": loc.get("country") or "中国",
            "current": cur, "days": days}


def fetch_marine():
    if not WAPI_KEY:
        return {"ok": False, "source": "reserved", "error": "not_configured"}
    lon, lat = (SANYA_LOC.split(",") + [None, None])[:2]
    q = "%s,%s" % (lat, lon)
    data = _wapi_get("marine.json", {"q": q, "days": 3, "tides": "yes", "lang": "zh_cmn"})
    out = _wapi_norm_marine(data)
    out["ok"] = True
    return out


def get_marine():
    """海洋浪况/潮汐：带缓存与单飞；上游失败兜底上次成功；再失败返回空态。"""
    now = time.time()
    if not WAPI_KEY:
        return {"ok": False, "source": "reserved", "error": "not_configured"}
    with _marine_lock:
        ent = _marine_cache.get("default")
        if ent and now - ent["ts"] < MARINE_CACHE_TTL:
            out = dict(ent["data"])
            out["source"] = "cache"
            return out
        try:
            data = fetch_marine()
            if not data.get("ok"):
                raise RuntimeError(data.get("error") or "marine")
            _marine_cache["default"] = {"data": data, "ts": now}
            _marine_stat["calls"] += 1
            _marine_stat["ok"] += 1
            _marine_stat["last_err"] = None
            out = dict(data)
            out["source"] = "live"
            return out
        except Exception as e:
            _marine_stat["calls"] += 1
            _marine_stat["fail"] += 1
            _marine_stat["last_err"] = type(e).__name__ + ": " + str(e)[:100]
            _marine_stat["last_err_time"] = _now_bj().strftime("%Y-%m-%d %H:%M:%S")
            if ent:
                out = dict(ent["data"])
                out["source"] = "stale"
                return out
            return {"ok": False, "source": "fallback", "error": "marine"}



def _parse_iso(s):
    if not s:
        return None
    try:
        dt = datetime.fromisoformat(s)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except Exception:
        return None


def _alert_active(a, now):
    """按发布/失效时间窗口判断：未到生效时间或已过失效时间的预警不展示；时间缺失则保留。"""
    exp = _parse_iso(a.get("expireTime"))
    if exp and now >= exp:
        return False
    iss = _parse_iso(a.get("issuedTime"))
    if iss and now < iss:
        return False
    return True


def _filter_alerts(out):
    now = datetime.now(timezone.utc)
    out["alerts"] = [a for a in out.get("alerts", []) if _alert_active(a, now)]
    return out


def fetch_plugin_weather(loc):
    """预留可插拔天气源接入位（通用 provider，不绑定和风/WeatherAPI）。

    启用条件：.env 中 WEATHER_ENABLED=1 且填好 WEATHER_BASE_URL / WEATHER_API_KEY。
    当前未接任何上游：未启用时返回空态结构（ok=False, source=reserved），不向外发请求；
    以后接入新天气 API，在此按 WEATHER_PROVIDER 调用上游，并把报文适配成下方字段即可。

    返回字段：ok/source/provider/icon/text/temp/windDir/windScale/windSpeed/
              humidity/feelsLike/pressure/vis/cloud/dew/precip/obsTime/
              daily/hourly/air/indices/alerts
    """
    if not WEATHER_ENABLED or not WEATHER_BASE_URL or not WEATHER_API_KEY:
        return {
            "ok": False, "source": "reserved", "provider": WEATHER_PROVIDER or None,
            "icon": None, "text": None, "temp": None,
            "windDir": None, "windScale": None, "windSpeed": None,
            "humidity": None, "feelsLike": None, "pressure": None,
            "vis": None, "cloud": None, "dew": None, "precip": None, "obsTime": None,
            "daily": [], "hourly": [], "air": None, "indices": [], "alerts": [],
        }
    # TODO: 按 WEATHER_PROVIDER 实现上游请求与字段适配；预留位当前不发请求。
    raise RuntimeError("weather provider %r not implemented" % WEATHER_PROVIDER)


def fetch_qweather(loc):
    # 天气主用源：心知（公私钥签名）优先，其次 WeatherAPI；都未配置时返回空态，空气兜底 Open-Meteo
    if SENSE_UID and SENSE_KEY:
        try:
            return fetch_seniverse(loc)
        except Exception:
            pass
    if WAPI_KEY:
        try:
            return fetch_wapi(loc)
        except Exception:
            pass
    out = {
        "ok": True, "icon": None, "text": None, "temp": None,
        "windDir": None, "windScale": None, "windSpeed": None,
        "humidity": None, "feelsLike": None, "pressure": None,
        "vis": None, "cloud": None, "dew": None, "precip": None,
        "obsTime": None, "daily": [], "hourly": [], "air": None,
        "indices": [], "alerts": [],
    }
    try:
        out["air"] = _fetch_air_om(loc)
    except Exception:
        out["air"] = None
    return out


def get_weather(loc=None):
    """带缓存与单飞：loc 为空时用默认固定坐标；窗口内复用成功结果；失败兜底上次成功数据。"""
    loc = loc or QW_LOC
    now = time.time()
    with _qw_lock:
        ent = _qw_cache.get(loc)
        if ent and now - ent["ts"] < QW_CACHE_TTL:
            out = dict(ent["data"])
            if out.get("source") != "reserved":
                out["source"] = "cache"
            out["loc"] = loc
            _filter_alerts(out)
            return out
        try:
            # 优先走预留可插拔天气源；未启用/空态时回退 WeatherAPI / 空态兜底
            plug = fetch_plugin_weather(loc)
            if plug.get("ok"):
                data = plug
            else:
                data = fetch_qweather(loc)
                if plug.get("source") == "reserved":
                    # 预留源未启用：回退源有实况则标 live，空态才保留 reserved
                    data["source"] = "reserved" if data.get("temp") is None else "live"
            _qw_cache[loc] = {"data": data, "ts": now}
            if len(_qw_cache) > _QW_MAX_CACHE:  # 淘汰最旧坐标
                oldest = min(_qw_cache, key=lambda k: _qw_cache[k]["ts"])
                del _qw_cache[oldest]
            _qw_stat["calls"] += 1
            _qw_stat["ok"] += 1
            _qw_stat["last_err"] = None
            out = dict(data)
            out["source"] = "reserved" if data.get("source") == "reserved" else "live"
            out["loc"] = loc
            _filter_alerts(out)
            return out
        except Exception as e:
            _qw_stat["calls"] += 1
            _qw_stat["fail"] += 1
            _qw_stat["last_err"] = type(e).__name__ + ": " + str(e)[:100]
            _qw_stat["last_err_time"] = _now_bj().strftime("%Y-%m-%d %H:%M:%S")
            if ent:
                out = dict(ent["data"])
                out["source"] = "stale"
                out["loc"] = loc
                _filter_alerts(out)
                return out
            raise


def _ty_fetch():
    """台风活动模块已停用和风上游：不再回源和风热带气旋接口，直接返回空态以省额度。
    全球热带气旋走 Xweather（见 _gt_xw_get），不受此处影响。"""
    return {
        "ok": True,
        "updateTime": None,
        "count": 0,
        "storms": [],
        "fxLink": None,
    }


def get_typhoon():
    """带缓存与单飞：窗口内复用成功结果；上游失败兜底上次成功数据；再失败返回空态。"""
    now = time.time()
    with _ty_lock:
        ent = _ty_cache.get("default")
        if ent and now - ent["ts"] < TY_CACHE_TTL:
            out = dict(ent["data"])
            out["source"] = "cache"
            return out
        try:
            data = _ty_fetch()
            _ty_cache["default"] = {"data": data, "ts": now}
            _ty_stat["calls"] += 1
            _ty_stat["ok"] += 1
            _ty_stat["last_err"] = None
            out = dict(data)
            out["source"] = "reserved" if not data.get("storms") else "live"
            return out
        except Exception as e:
            _ty_stat["calls"] += 1
            _ty_stat["fail"] += 1
            _ty_stat["last_err"] = type(e).__name__ + ": " + str(e)[:100]
            _ty_stat["last_err_time"] = _now_bj().strftime("%Y-%m-%d %H:%M:%S")
            if ent:
                out = dict(ent["data"])
                out["source"] = "stale"
                return out
            return {"ok": False, "storms": [], "count": 0,
                    "source": "fallback", "error": "typhoon"}


def _gt_xw_get(path, query):
    qs = urllib.parse.urlencode(query)
    url = "https://%s%s?%s" % (XW_HOST, path, qs)
    req = urllib.request.Request(url, headers={"User-Agent": "dashy/1.0"})
    with urllib.request.urlopen(req, timeout=10) as r:
        raw = r.read()
    if raw[:2] == b"\x1f\x8b":
        raw = gzip.decompress(raw)
    return json.loads(raw.decode("utf-8"))


def _gt_num(v):
    try:
        return float(v)
    except Exception:
        return None


def _gt_norm(s):
    """宽松规整 Xweather 气旋条目；字段路径随上游版本可能变化，取不到即留空。"""
    pos = s.get("position") or {}
    ws = s.get("windSpeed") or {}
    mv = s.get("movement") or {}
    spd = mv.get("speed") or {}
    lat = s.get("lat") if s.get("lat") is not None else pos.get("lat")
    lon = s.get("lon") if s.get("lon") is not None else pos.get("lon")
    return {
        "id": s.get("id"),
        "name": s.get("name"),
        "basin": s.get("basin"),
        "type": s.get("category") or s.get("status"),
        "lat": _gt_num(lat),
        "lon": _gt_num(lon),
        "pressure": s.get("pressureMB") or s.get("pressure"),
        "windSpeed": ws.get("kmh") if isinstance(ws, dict) else ws,
        "moveSpeed": spd.get("kmh") if isinstance(spd, dict) else mv.get("speed"),
        "moveDir": mv.get("direction") or s.get("moveDir"),
        "isActive": "1",
        "pubTime": s.get("dateTime") or s.get("lastUpdated"),
        "fxLink": None,
    }


def _gt_fetch():
    # 兜底上游位：NHC（大西洋/东太平洋）、JTWC（其余大洋）留待后续接入。
    d = _gt_xw_get("/tropicalcyclones/all",
                   {"client_id": XW_ID, "client_secret": XW_SECRET, "limit": "50"})
    items = d.get("response") or d.get("storms") or d.get("tropicalcyclones") or []
    storms = [_gt_norm(x) for x in items if isinstance(x, dict)]
    return {
        "ok": True,
        "updateTime": d.get("lastUpdated") or d.get("generatedAt"),
        "count": len(storms),
        "storms": storms,
    }


def get_global_cyclone():
    """全球热带气旋预留接口：未配置 Xweather 凭据返回空态；配置后 6 小时缓存，失败兜底上次成功。"""
    now = time.time()
    if not XW_ID or not XW_SECRET:
        return {"ok": False, "storms": [], "count": 0,
                "source": "reserved", "error": "not_configured"}
    with _gt_lock:
        ent = _gt_cache.get("default")
        if ent and now - ent["ts"] < GT_CACHE_TTL:
            out = dict(ent["data"])
            out["source"] = "cache"
            return out
        try:
            data = _gt_fetch()
            _gt_cache["default"] = {"data": data, "ts": now}
            _gt_stat["calls"] += 1
            _gt_stat["ok"] += 1
            _gt_stat["last_err"] = None
            out = dict(data)
            out["source"] = "live"
            return out
        except Exception as e:
            _gt_stat["calls"] += 1
            _gt_stat["fail"] += 1
            _gt_stat["last_err"] = type(e).__name__ + ": " + str(e)[:100]
            _gt_stat["last_err_time"] = _now_bj().strftime("%Y-%m-%d %H:%M:%S")
            if ent:
                out = dict(ent["data"])
                out["source"] = "stale"
                return out
            return {"ok": False, "storms": [], "count": 0,
                    "source": "fallback", "error": "global_cyclone"}


# ===== Xweather 字段中文化映射 =====
_XW_WEATHER_CN = {
    "sunny": "晴", "clear": "晴", "fair": "晴朗", "mostly sunny": "大部晴朗",
    "partly sunny": "局部晴朗", "partly cloudy": "局部多云",
    "mostly cloudy": "多云", "cloudy": "阴", "overcast": "阴",
    "mist and fog": "雾", "mist": "薄雾", "fog": "雾",
    "drizzle": "毛毛雨", "light rain": "小雨", "rain": "雨", "showers": "阵雨",
    "rain showers": "阵雨", "heavy rain": "大雨", "thunderstorm": "雷暴",
    "light snow": "小雪", "snow": "雪", "snow showers": "阵雪", "heavy snow": "大雪",
    "windy": "有风", "breeze": "微风", "clear night": "晴夜",
}
_XW_AQI_CN = {
    "good": "好", "moderate": "中等", "unhealthy": "不健康",
    "unhealthy for sensitive groups": "敏感人群不健康",
    "very unhealthy": "很不健康", "hazardous": "危险",
}
_XW_POL_CN = {
    "pm2.5": "PM2.5", "pm10": "PM10", "o3": "臭氧", "co": "一氧化碳",
    "no2": "二氧化氮", "so2": "二氧化硫",
}
_XW_WIND_CN = {
    "n": "北", "nne": "东北偏北", "ne": "东北", "ene": "东北偏东", "e": "东",
    "ese": "东南偏东", "se": "东南", "sse": "东南偏南", "s": "南", "ssw": "西南偏南",
    "sw": "西南", "wsw": "西南偏西", "w": "西", "wnw": "西北偏西", "nw": "西北", "nnw": "西北偏北",
}
_XW_COUNTRY_CN = {"cn": "中国"}

# 上游城市拼音/英文名 → 中文；未命中回退原文，可按需继续补充。
_XW_CITY_CN = {
    "hohhot": "呼和浩特",
    "huhhot": "呼和浩特",
    "sanya": "三亚",
}


def _xw_map(table, val):
    """按小写键查映射表，未命中回退原文；空值返回空串。"""
    if val is None or val == "":
        return ""
    return table.get(str(val).strip().lower(), str(val))


def _xw_map_city(val):
    """城市名中文化；兼容 'sanya/fenghuang' 这类斜杠复合名，取首段查表；空值回退空串。"""
    if val is None or val == "":
        return ""
    v = str(val).strip()
    low = v.lower()
    if low in _XW_CITY_CN:
        return _XW_CITY_CN[low]
    head = low.split("/")[0].strip()
    if head in _XW_CITY_CN:
        return _XW_CITY_CN[head]
    return v


# ===== Xweather 常规气象：观测 / 预报 / 空气 / 雷电 =====
def _xw_request(path, query):
    q = dict(query)
    q["client_id"] = XW_ID
    q["client_secret"] = XW_SECRET
    return _gt_xw_get(path, q)


def _xw_p(loc):
    """'lon,lat' 顺序坐标转 Xweather 'lat,lon'。"""
    parts = str(loc).split(",")
    if len(parts) >= 2:
        return "%s,%s" % (parts[1].strip(), parts[0].strip())
    return loc


def _xw_norm_ob(resp):
    arr = resp if isinstance(resp, list) else [resp]
    r = arr[0] if arr and isinstance(arr[0], dict) else {}
    ob = r.get("ob") or {}
    place = r.get("place") or {}
    if not ob:
        # 上游无可用观测站（warn_no_data / 空列表），如实返回空态，不抛异常。
        return {"empty": True}
    return {
        "place": _xw_map_city(place.get("name") or place.get("city") or ""),
        "country": _xw_map(_XW_COUNTRY_CN, place.get("country") or ""),
        "obsTime": r.get("obDateTime") or ob.get("dateTimeISO"),
        "temp": ob.get("tempC"),
        "feelsLike": ob.get("feelslikeC"),
        "dewpoint": ob.get("dewpointC"),
        "humidity": ob.get("humidity"),
        "pressure": ob.get("pressureMB"),
        "weather": _xw_map(_XW_WEATHER_CN, ob.get("weatherPrimary") or ob.get("weather")),
        "weatherShort": _xw_map(_XW_WEATHER_CN, ob.get("weatherShort")),
        "icon": ob.get("icon"),
        "windDir": _xw_map(_XW_WIND_CN, ob.get("windDir")),
        "windSpeed": ob.get("windSpeedKPH") or ob.get("windKPH"),
        "windGust": ob.get("windGustKPH"),
        "vis": ob.get("visibilityKM"),
        "uvi": ob.get("uvi"),
        "precip": ob.get("precipMM"),
        "isDay": ob.get("isDay"),
        "sunrise": ob.get("sunriseISO"),
        "sunset": ob.get("sunsetISO"),
    }


def _xw_norm_fc(resp):
    arr = resp if isinstance(resp, list) else [resp]
    r = arr[0] if arr and isinstance(arr[0], dict) else {}
    place = r.get("place") or {}
    days = []
    for p in (r.get("periods") or []):
        if not isinstance(p, dict):
            continue
        days.append({
            "date": p.get("dateTimeISO") or p.get("validTime"),
            "maxTemp": p.get("maxTempC"),
            "minTemp": p.get("minTempC"),
            "avgTemp": p.get("avgTempC"),
            "humidity": p.get("humidity"),
            "pop": p.get("pop"),
            "precip": p.get("precipMM"),
            "weather": _xw_map(_XW_WEATHER_CN, p.get("weatherPrimary") or p.get("weather")),
            "icon": p.get("icon"),
            "windDir": _xw_map(_XW_WIND_CN, p.get("windDir")),
            "windSpeed": p.get("windSpeedKPH"),
            "uvi": p.get("uvi"),
        })
    return {"place": _xw_map_city(place.get("name") or ""), "country": _xw_map(_XW_COUNTRY_CN, place.get("country") or ""), "days": days}


def _xw_norm_air(resp):
    arr = resp if isinstance(resp, list) else [resp]
    r = arr[0] if arr and isinstance(arr[0], dict) else {}
    place = r.get("place") or {}
    periods = r.get("periods") or []
    p = periods[0] if periods and isinstance(periods[0], dict) else {}
    pols = [{"type": _xw_map(_XW_POL_CN, x.get("type")), "name": x.get("name"), "value": x.get("valueUGM3"),
             "aqi": x.get("aqi"), "category": _xw_map(_XW_AQI_CN, x.get("category"))}
            for x in (p.get("pollutants") or []) if isinstance(x, dict)]
    return {
        "place": _xw_map_city(place.get("name") or ""),
        "obsTime": p.get("dateTimeISO"),
        "aqi": p.get("aqi"),
        "category": _xw_map(_XW_AQI_CN, p.get("category")),
        "color": p.get("color"),
        "dominant": _xw_map(_XW_POL_CN, p.get("dominant")),
        "pollutants": pols,
    }


def _xw_norm_lt(resp):
    s = (resp or {}).get("summary") or {}
    rng = s.get("range") or {}
    pulse = s.get("pulse") or {}
    amp = (s.get("peakAmp") or {}).get("all") or {}
    return {
        "fromTime": rng.get("fromDateTimeISO"),
        "toTime": rng.get("toDateTimeISO"),
        "count": pulse.get("count") or rng.get("count"),
        "cg": pulse.get("cg"),
        "ic": pulse.get("ic"),
        "negative": pulse.get("negative"),
        "positive": pulse.get("positive"),
        "ampMin": amp.get("min"),
        "ampMax": amp.get("max"),
        "ampAvg": amp.get("avg"),
    }


def _xw_get(kind, path, query, ttl, norm, loc_key="default"):
    """Xweather 通用带缓存接口：未配置凭据返回预留空态；失败兜底上次成功。"""
    now = time.time()
    if not XW_ID or not XW_SECRET:
        return {"ok": False, "source": "reserved", "error": "not_configured"}
    with _xw_lock:
        ent = _xw_cache[kind].get(loc_key)
        if ent and now - ent["ts"] < ttl:
            out = dict(ent["data"])
            out["source"] = "cache"
            return out
        try:
            d = _xw_request(path, query)
            if not d.get("success"):
                raise RuntimeError((d.get("error") or {}).get("description") or "xw error")
            data = norm(d.get("response"))
            st = _xw_stat[kind]
            st["calls"] += 1
            if data.get("empty"):
                # 上游无可用数据（如观测站未覆盖），记空态并短暂缓存，不伪造成功。
                data["ok"] = False
                data["source"] = "no_data"
                _xw_cache[kind][loc_key] = {"data": data, "ts": now}
                st["ok"] += 1
                st["last_err"] = None
                return dict(data)
            data["ok"] = True
            _xw_cache[kind][loc_key] = {"data": data, "ts": now}
            st["ok"] += 1
            st["last_err"] = None
            out = dict(data)
            out["source"] = "live"
            return out
        except Exception as e:
            st = _xw_stat[kind]
            st["calls"] += 1
            st["fail"] += 1
            st["last_err"] = type(e).__name__ + ": " + str(e)[:100]
            st["last_err_time"] = _now_bj().strftime("%Y-%m-%d %H:%M:%S")
            if ent:
                out = dict(ent["data"])
                out["source"] = "stale"
                return out
            return {"ok": False, "source": "fallback", "error": kind}


def get_xw_obs(loc=None):
    # 观测站在国内无覆盖，实况固定走美国凤凰城站点，忽略前端传入的定位坐标。
    loc = XW_OBS_LOC
    # observations 端点坐标需放在路径段（:id action），不支持 ?p= 查询参数。
    return _xw_get("obs", "/observations/%s" % _xw_p(loc), {}, XW_OBS_TTL, _xw_norm_ob, loc)


def get_xw_fc(loc=None):
    loc = loc or QW_LOC
    return _xw_get("fc", "/forecasts", {"p": _xw_p(loc)}, XW_FC_TTL, _xw_norm_fc, loc)


def get_xw_air(loc=None):
    loc = loc or QW_LOC
    return _xw_get("air", "/airquality", {"p": _xw_p(loc)}, XW_AIR_TTL, _xw_norm_air, loc)


def get_xw_lightning():
    return _xw_get("lt", "/lightning/summary", {}, XW_LT_TTL, _xw_norm_lt)


def _haversine_km(lon1, lat1, lon2, lat2):
    """两点大圆距离（公里）；坐标非法返回 None。"""
    try:
        lon1, lat1, lon2, lat2 = map(math.radians,
                                     (float(lon1), float(lat1), float(lon2), float(lat2)))
        dlon, dlat = lon2 - lon1, lat2 - lat1
        a = math.sin(dlat / 2) ** 2 + math.cos(lat1) * math.cos(lat2) * math.sin(dlon / 2) ** 2
        return 6371 * 2 * math.atan2(math.sqrt(a), math.sqrt(1 - a))
    except Exception:
        return None


def _eq_fetch():
    """回源中国地震台网官方目录并规整为前端结构，按时间倒序截取 EQ_LIMIT。"""
    req = urllib.request.Request(EQ_HOST + EQ_PATH, headers={"User-Agent": "dashy/1.0"})
    with urllib.request.urlopen(req, timeout=10) as r:
        raw = r.read()
    if raw[:2] == b"\x1f\x8b":
        raw = gzip.decompress(raw)
    data = json.loads(raw.decode("utf-8"))
    if not isinstance(data, list):
        raise RuntimeError("eq catalog not a list")
    try:
        clon, clat = EQ_LOC.split(",")[:2]
        clon, clat = float(clon), float(clat)
    except Exception:
        clon, clat = 111.70, 40.79
    events = []
    for x in data:
        if not isinstance(x, dict):
            continue
        try:
            mag = float(x.get("magnitude", 0))
            if mag < EQ_MIN_MAG:
                continue
            lon, lat = float(x.get("longitude")), float(x.get("latitude"))
            depth = x.get("depth")
            dist = _haversine_km(clon, clat, lon, lat)
            events.append({
                "id": str(x.get("id") or ""),
                "time": str(x.get("time") or ""),
                "loc": str(x.get("location") or "未知区域"),
                "mag": mag,
                "depth": depth,
                "lat": round(lat, 3), "lon": round(lon, 3),
                "dist_km": round(dist) if dist is not None else None,
            })
        except Exception:
            continue
    events.sort(key=lambda e: e["time"], reverse=True)
    return events[:EQ_LIMIT]


def get_earthquakes():
    """带缓存与失败兜底：窗口内复用成功结果；回源失败时返回上次成功数据。"""
    now = time.time()
    with _eq_lock:
        ent = _eq_cache
        if ent["data"] and now - ent["ts"] < EQ_CACHE_TTL:
            return {"ok": True, "source": "cache", "events": ent["data"]}
        _eq_stat["calls"] += 1
        try:
            events = _eq_fetch()
            eq_history_add(events)
            ent["data"], ent["ts"] = events, now
            _eq_stat["ok"] += 1
            _eq_stat["last_err"] = None
            return {"ok": True, "source": "upstream", "events": events}
        except Exception as e:
            _eq_stat["fail"] += 1
            _eq_stat["last_err"] = type(e).__name__ + ": " + str(e)[:100]
            _eq_stat["last_err_time"] = _now_bj().strftime("%Y-%m-%d %H:%M:%S")
            if ent["data"]:
                return {"ok": True, "source": "fallback", "events": ent["data"]}
            if _eq_hist_events:
                return {"ok": True, "source": "history", "events": list(_eq_hist_events)[:EQ_LIMIT]}
            return {"ok": False, "error": "地震目录暂不可用", "events": []}


def _eq_history_load():
    """启动时载入历史目录；文件缺失或损坏时回落为空。"""
    global _eq_hist_events, _eq_hist_ids
    try:
        with open(EQ_HISTORY_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        evs = data.get("events", []) if isinstance(data, dict) else []
        _eq_hist_events = [e for e in evs if isinstance(e, dict) and e.get("id")]
        _eq_hist_ids = {e["id"] for e in _eq_hist_events}
        _eq_hist_events.sort(key=lambda e: e.get("time", ""), reverse=True)
    except FileNotFoundError:
        _eq_hist_events, _eq_hist_ids = [], set()
    except Exception:
        _eq_hist_events, _eq_hist_ids = [], set()
    # 历史目录同时作为当前缓存的兜底初始值：重启后上游若抖动，仍可展示历史而非空态
    if not _eq_cache["data"] and _eq_hist_events:
        _eq_cache["data"] = list(_eq_hist_events)[:EQ_LIMIT]
        _eq_cache["ts"] = time.time()


def _eq_history_persist():
    """原子写盘：先落 tmp 再 replace，避免半截文件。"""
    tmp = EQ_HISTORY_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({"events": _eq_hist_events}, f, ensure_ascii=False, indent=2)
    os.replace(tmp, EQ_HISTORY_FILE)


def eq_history_add(events):
    """按 id 去重并入历史；超出 EQ_HISTORY_MAX 截断最旧条目。"""
    global _eq_hist_events, _eq_hist_ids
    if not events:
        return
    with _eq_hist_lock:
        changed = False
        for e in events:
            eid = e.get("id")
            if not eid or eid in _eq_hist_ids:
                continue
            _eq_hist_ids.add(eid)
            _eq_hist_events.append(e)
            changed = True
        if not changed:
            return
        _eq_hist_events.sort(key=lambda x: x.get("time", ""), reverse=True)
        if len(_eq_hist_events) > EQ_HISTORY_MAX:
            dropped = _eq_hist_events[EQ_HISTORY_MAX:]
            _eq_hist_events = _eq_hist_events[:EQ_HISTORY_MAX]
            for d in dropped:
                _eq_hist_ids.discard(d.get("id"))
        try:
            _eq_history_persist()
        except Exception:
            pass


def get_eq_history(limit=100):
    """返回历史目录（按时间倒序），limit 为条数上限。"""
    with _eq_hist_lock:
        total = len(_eq_hist_events)
        evs = _eq_hist_events[:max(1, min(limit, EQ_HISTORY_MAX))]
    return {"ok": True, "total": total, "events": evs}


def _load_nodes():
    """读取 nodes.json；缺失或损坏时回落到内置默认清单。"""
    try:
        with open(NODES_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        raw = data.get("nodes") if isinstance(data, dict) else data
        if not isinstance(raw, list):
            raise ValueError("nodes not a list")
        out = []
        for n in raw:
            if not isinstance(n, dict):
                continue
            name = str(n.get("name") or "").strip()
            host = str(n.get("host") or "").strip()
            if not name or not host:
                continue
            try:
                port = int(n.get("port"))
            except (TypeError, ValueError):
                continue
            if not (0 < port < 65536):
                continue
            out.append({"name": name[:20], "host": host, "port": port,
                        "note": str(n.get("note") or "")[:30]})
        if out:
            return out
    except FileNotFoundError:
        pass
    except Exception:
        pass
    return list(NODES_DEFAULT)


def _tcp_probe(host, port, timeout):
    """TCP 建连探测，返回 (是否通, 耗时毫秒)。"""
    t0 = time.time()
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((host, port))
        return True, int((time.time() - t0) * 1000)
    except Exception:
        return False, None
    finally:
        try:
            s.close()
        except Exception:
            pass


def _probe_all(nodes):
    """并发探测所有节点，结果按原顺序返回；每项只暴露名称、状态和延迟。"""
    results = [None] * len(nodes)

    def work(i, n):
        ok, ms = _tcp_probe(n["host"], n["port"], NODES_TIMEOUT)
        results[i] = {"name": n["name"], "up": ok, "ms": ms, "note": n["note"]}

    threads = []
    for i, n in enumerate(nodes):
        t = threading.Thread(target=work, args=(i, n), daemon=True)
        t.start()
        threads.append(t)
    for t in threads:
        t.join(timeout=NODES_TIMEOUT + 2)  # 防止个别节点卡死整页
    for i in range(len(results)):
        if results[i] is None:
            results[i] = {"name": nodes[i]["name"], "up": False, "ms": None,
                          "note": nodes[i]["note"]}
    return results


def get_nodes():
    """带缓存：窗口内复用上次探测结果，避免每次刷新都打一遍节点。"""
    now = time.time()
    with _nodes_lock:
        ent = _nodes_cache
        if ent["data"] is not None and now - ent["ts"] < NODES_CACHE_TTL:
            cached = ent["data"]
            return {"ok": True, "source": "cache", "nodes": cached,
                    "up": sum(1 for x in cached if x["up"]), "total": len(cached),
                    "checked_at": _now_bj().strftime("%H:%M:%S")}
        _nodes_stat["calls"] += 1
        try:
            nodes = _load_nodes()
            data = _probe_all(nodes)
            ent["data"], ent["ts"] = data, now
            _nodes_stat["ok"] += 1
            _nodes_stat["last_err"] = None
            up = sum(1 for x in data if x["up"])
            return {"ok": True, "source": "probe", "nodes": data,
                    "up": up, "total": len(data),
                    "checked_at": _now_bj().strftime("%H:%M:%S")}
        except Exception as e:
            _nodes_stat["fail"] += 1
            _nodes_stat["last_err"] = type(e).__name__ + ": " + str(e)[:100]
            _nodes_stat["last_err_time"] = _now_bj().strftime("%Y-%m-%d %H:%M:%S")
            if ent["data"] is not None:
                return {"ok": True, "source": "fallback", "nodes": ent["data"],
                        "checked_at": _now_bj().strftime("%H:%M:%S")}
            return {"ok": False, "error": "节点探测失败", "nodes": []}


# ===== 短波传播：NOAA SWPC 参数 + HF 波段经验评估 =====
HF_BANDS = [("80m", 3.5), ("40m", 7.0), ("30m", 10.1), ("20m", 14.0),
            ("17m", 18.1), ("15m", 21.0), ("12m", 24.9), ("10m", 28.0)]


def _sp_json(url):
    """取 NOAA SWPC 摘要接口，统一返回 list（单对象则包成单元素表）。"""
    req = urllib.request.Request(url, headers={"User-Agent": "dashy/1.0"})
    with urllib.request.urlopen(req, timeout=10) as r:
        raw = r.read()
    if raw[:2] == b"\x1f\x8b":
        raw = gzip.decompress(raw)
    data = json.loads(raw.decode("utf-8"))
    if isinstance(data, list):
        return data
    return [data] if isinstance(data, dict) else []


def _sp_last(url):
    arr = _sp_json(url)
    return arr[-1] if arr and isinstance(arr[-1], dict) else None


def _band_score(mhz, sfi, is_day):
    """单波段可通性基准分（0-100），未计入地磁扰动扣分。

    按 F10.7 估算当时最高可用频率 MUF：白天 MUF≈4+0.12×SFI(MHz)，
    夜间 MUF≈2+0.08×SFI。以 f/MUF 比值打分，低于 MUF 平缓衰减、
    高于 MUF 陡降；白天再叠加 D 层吸收项（频率越低吸收越重，夜间消失）。
    """
    muf = (4.0 + 0.12 * sfi) if is_day else (2.0 + 0.08 * sfi)
    r = mhz / max(muf, 1.0)
    if r <= 1.0:
        base = 100.0 - 45.0 * (1.0 - r) ** 1.5
    else:
        base = 100.0 - 150.0 * (r - 1.0) ** 0.8
    if is_day:
        base -= 58.0 * (1.0 - min(mhz / 14.0, 1.0)) ** 1.3
    return max(0.0, min(100.0, base))


def _kp_penalty(kp):
    """地磁扰动对 HF 的压制：Kp 越大，高纬路径与高波段越先崩。"""
    if kp is None:
        return 0.0
    if kp < 3:
        return 0.0
    if kp < 4:
        return 12.0
    if kp < 5:
        return 28.0
    if kp < 6:
        return 48.0
    return 70.0


def _sp_level(score):
    if score >= 80:
        return "优"
    if score >= 60:
        return "良"
    if score >= 40:
        return "一般"
    return "差"


def _sp_fetch():
    """汇总 SFI / Kp / 太阳风 / Bz，并算出各波段评分。"""
    sfi = kp = bz = bt = wind = None
    ent = _sp_last(SP_FLUX_URL)
    if ent:
        try:
            sfi = float(ent.get("flux"))
        except (TypeError, ValueError):
            sfi = None
    if sfi is None:
        raise RuntimeError("F10.7 unavailable")
    ent = _sp_last(SP_KP_URL)
    if ent:
        for key in ("kp_index", "estimated_kp"):
            try:
                kp = float(ent.get(key))
                break
            except (TypeError, ValueError):
                continue
    ent = _sp_last(SP_WIND_URL)
    if ent:
        try:
            wind = float(ent.get("proton_speed"))
        except (TypeError, ValueError):
            wind = None
    ent = _sp_last(SP_BZ_URL)
    if ent:
        try:
            bz = float(ent.get("bz_gsm"))
        except (TypeError, ValueError):
            bz = None
        try:
            bt = float(ent.get("bt"))
        except (TypeError, ValueError):
            bt = None

    lh = (datetime.now(timezone.utc) + timedelta(hours=SP_TZ_OFFSET)).hour
    is_day = 6 <= lh < 18
    pen = _kp_penalty(kp)
    if bz is not None:
        if bz <= -15:
            pen += 14.0
        elif bz <= -10:
            pen += 8.0

    bands = []
    for name, mhz in HF_BANDS:
        score = max(0.0, min(100.0, _band_score(mhz, sfi, is_day) - pen))
        bands.append({"name": name, "score": round(score), "level": _sp_level(score)})

    # 综合分：既看最好的波段能开多好，也看整体有多少波段可用
    scores = [b["score"] for b in bands]
    overall = round(0.6 * max(scores) + 0.4 * (sum(scores) / len(scores))) if scores else 0
    return {
        "sfi": sfi, "kp": kp, "bz": bz, "bt": bt, "wind": wind,
        "is_day": is_day, "local_hour": lh,
        "overall": overall, "level": _sp_level(overall),
        "bands": bands,
    }


def get_propagation():
    """带缓存与失败兜底：10 分钟内复用结果，回源失败返回上次成功数据。"""
    now = time.time()
    with _sp_lock:
        ent = _sp_cache
        if ent["data"] and now - ent["ts"] < SP_CACHE_TTL:
            out = dict(ent["data"])
            out["source"] = "cache"
            out["checked_at"] = _now_bj().strftime("%H:%M")
            return out
        _sp_stat["calls"] += 1
        try:
            data = _sp_fetch()
            ent["data"], ent["ts"] = data, now
            _sp_stat["ok"] += 1
            _sp_stat["last_err"] = None
            out = dict(data)
            out["source"] = "upstream"
            out["checked_at"] = _now_bj().strftime("%H:%M")
            return out
        except Exception as e:
            _sp_stat["fail"] += 1
            _sp_stat["last_err"] = type(e).__name__ + ": " + str(e)[:100]
            _sp_stat["last_err_time"] = _now_bj().strftime("%Y-%m-%d %H:%M:%S")
            if ent["data"]:
                out = dict(ent["data"])
                out["source"] = "fallback"
                out["checked_at"] = _now_bj().strftime("%H:%M")
                return out
            return {"ok": False, "error": "传播参数暂不可用", "bands": []}


# ===== KiwiSDR 公共节点探活（探 /status，读在线状态与占用人数）=====
def _load_kiwi():
    """读取 kiwi.json；缺失或损坏时回落到内置默认清单。"""
    try:
        with open(KIWI_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        raw = data.get("nodes") if isinstance(data, dict) else data
        if not isinstance(raw, list):
            raise ValueError("nodes not a list")
        out = []
        for n in raw:
            if not isinstance(n, dict):
                continue
            host = str(n.get("host") or "").strip()
            if not host:
                continue
            try:
                port = int(n.get("port") or 8073)
            except (TypeError, ValueError):
                port = 8073
            out.append({"name": str(n.get("name") or host)[:40], "host": host, "port": port})
        return out or [dict(x) for x in KIWI_DEFAULT]
    except Exception:
        return [dict(x) for x in KIWI_DEFAULT]


def _kiwi_status(node):
    """取单个 KiwiSDR 的 /status 纯文本，解析成键值对；http 失败再试 https。"""
    last = None
    for scheme in ("http", "https"):
        try:
            url = "%s://%s:%d/status" % (scheme, node["host"], node["port"])
            req = urllib.request.Request(url, headers={"User-Agent": "dashy/1.0"})
            kw = {}
            if scheme == "https":
                kw["context"] = ssl._create_unverified_context()
            with urllib.request.urlopen(req, timeout=KIWI_TIMEOUT, **kw) as r:
                raw = r.read(8192).decode("utf-8", "replace")
            info = {}
            for line in raw.splitlines():
                if "=" in line:
                    k, v = line.split("=", 1)
                    info[k.strip()] = v.strip()
            if "status" not in info and "users" not in info:
                raise RuntimeError("not kiwi status")
            return info
        except Exception as e:
            last = e
    raise last if last else RuntimeError("probe failed")


def _probe_kiwi_all(nodes):
    """每个节点一线程并发探测，等不到结果的按离线处理。"""
    results = [None] * len(nodes)

    def run(i, n):
        try:
            info = _kiwi_status(n)
            offline = info.get("offline", "").lower() in ("yes", "true", "1")
            st = info.get("status", "").lower()
            # private 是私有实例：能应答就说明在线，只是不对外开放收听
            up = (not offline) and st not in ("offline", "down", "dead")
            users = info.get("users")
            umax = info.get("users_max")
            try:
                users = int(users) if users is not None else None
            except (TypeError, ValueError):
                users = None
            try:
                umax = int(umax) if umax is not None else None
            except (TypeError, ValueError):
                umax = None
            results[i] = {
                "name": n["name"], "up": up,
                "users": users, "users_max": umax,
                "loc": str(info.get("loc") or "")[:48],
                "bands": str(info.get("bands") or "")[:32],
                "snr": str(info.get("snr") or "")[:16],
                "note": "private" if st == "private" else "",
            }
        except Exception:
            results[i] = {"name": n["name"], "up": False, "users": None,
                          "users_max": None, "loc": "", "bands": "", "snr": ""}

    threads = []
    for i, n in enumerate(nodes):
        t = threading.Thread(target=run, args=(i, n), daemon=True)
        t.start()
        threads.append(t)
    deadline = time.time() + KIWI_TIMEOUT + 2
    for t in threads:
        t.join(timeout=max(0.0, deadline - time.time()))
    for i, n in enumerate(nodes):
        if results[i] is None:
            results[i] = {"name": n["name"], "up": False, "users": None,
                          "users_max": None, "loc": "", "bands": "", "snr": ""}
    return results


def get_kiwi():
    """KiwiSDR 节点状态，60 秒缓存。"""
    now = time.time()
    with _kiwi_lock:
        ent = _kiwi_cache
        if ent["data"] is not None and now - ent["ts"] < KIWI_CACHE_TTL:
            cached = ent["data"]
            return {"ok": True, "source": "cache", "nodes": cached,
                    "up": sum(1 for x in cached if x["up"]), "total": len(cached),
                    "checked_at": _now_bj().strftime("%H:%M:%S")}
        _kiwi_stat["calls"] += 1
        try:
            data = _probe_kiwi_all(_load_kiwi())
            ent["data"], ent["ts"] = data, now
            _kiwi_stat["ok"] += 1
            _kiwi_stat["last_err"] = None
            return {"ok": True, "source": "probe", "nodes": data,
                    "up": sum(1 for x in data if x["up"]), "total": len(data),
                    "checked_at": _now_bj().strftime("%H:%M:%S")}
        except Exception as e:
            _kiwi_stat["fail"] += 1
            _kiwi_stat["last_err"] = type(e).__name__ + ": " + str(e)[:100]
            _kiwi_stat["last_err_time"] = _now_bj().strftime("%Y-%m-%d %H:%M:%S")
            if ent["data"] is not None:
                return {"ok": True, "source": "fallback", "nodes": ent["data"],
                        "up": sum(1 for x in ent["data"] if x["up"]),
                        "total": len(ent["data"]),
                        "checked_at": _now_bj().strftime("%H:%M:%S")}
            return {"ok": False, "error": "KiwiSDR 探测失败", "nodes": []}


# ===== 域名与证书到期看板 =====
def _load_domains():
    """读取 domains.json；缺失或损坏时回落到内置默认清单。

    host 留空表示只查域名到期，不做证书探测。
    """
    try:
        with open(DOMAINS_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        raw = data.get("domains") if isinstance(data, dict) else data
        if not isinstance(raw, list):
            raise ValueError("domains not a list")
        out = []
        for d in raw:
            if not isinstance(d, dict):
                continue
            dom = str(d.get("domain") or "").strip().lower()
            if not dom:
                continue
            host = str(d.get("host") or "").strip()
            try:
                port = int(d.get("port") or 443)
            except (TypeError, ValueError):
                port = 443
            out.append({"name": str(d.get("name") or dom)[:40],
                        "host": host, "port": port, "domain": dom})
        return out or [dict(x) for x in DOM_DEFAULT]
    except Exception:
        return [dict(x) for x in DOM_DEFAULT]


def _cert_expiry(host, port):
    """TLS 握手取对端证书，返回到期日与剩余天数。

    不校验证书链——这里只关心「什么时候过期」，自签证书同样能读。
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, int(port)), 8) as s:
        s.settimeout(10)
        with ctx.wrap_socket(s, server_hostname=host) as ss:
            der = ss.getpeercert(binary_form=True)
    if not der:
        raise RuntimeError("empty cert")
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    cert = x509.load_der_x509_certificate(der)
    try:
        exp = cert.not_valid_after_utc
    except AttributeError:
        exp = cert.not_valid_after.replace(tzinfo=timezone.utc)
    issuer = ""
    try:
        issuer = cert.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
    except Exception:
        pass
    days = (exp - datetime.now(timezone.utc)).days
    return {"expire": exp.strftime("%Y-%m-%d"), "days": days, "issuer": issuer[:60]}


def _parse_iso_days(s):
    """ISO 时间串 -> (YYYY-MM-DD, 剩余天数)。"""
    t = re.sub(r"\.\d+", "", str(s).replace("Z", "+00:00"))
    dt = datetime.fromisoformat(t)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.strftime("%Y-%m-%d"), (dt - datetime.now(timezone.utc)).days


def _rdap_expiry(domain):
    """经 rdap.org 引导到权威 RDAP 服务，取域名注册到期日。"""
    url = DOM_RDAP + urllib.parse.quote(domain)
    req = urllib.request.Request(url, headers={
        "User-Agent": "dashy/1.0", "Accept": "application/rdap+json"})
    with urllib.request.urlopen(req, timeout=15) as r:
        data = json.loads(r.read().decode("utf-8"))
    if not isinstance(data, dict):
        raise RuntimeError("bad rdap response")
    exp = None
    for e in data.get("events", []) or []:
        if str(e.get("eventAction", "")).lower() == "expiration":
            exp = e.get("eventDate")
            break
    if not exp:
        raise RuntimeError("no expiration event")
    expire, days = _parse_iso_days(exp)
    return {"expire": expire, "days": days}


def _dom_check_all(items):
    """并发检查每个条目的证书与域名到期；单项失败不影响其他项。"""
    results = [None] * len(items)

    def run(i, d):
        item = {"name": d["name"], "domain": d["domain"],
                "cert": None, "cert_err": None, "dom": None, "dom_err": None}
        if d.get("host"):
            try:
                item["cert"] = _cert_expiry(d["host"], d["port"])
            except Exception as e:
                item["cert_err"] = type(e).__name__
        try:
            item["dom"] = _rdap_expiry(d["domain"])
        except Exception as e:
            item["dom_err"] = type(e).__name__
        results[i] = item

    threads = []
    for i, d in enumerate(items):
        t = threading.Thread(target=run, args=(i, d), daemon=True)
        t.start()
        threads.append(t)
    for t in threads:
        t.join(timeout=25)
    empty = [{"name": items[i]["name"], "domain": items[i]["domain"], "cert": None,
              "cert_err": "timeout", "dom": None, "dom_err": "timeout"}
             for i in range(len(items)) if results[i] is None]
    for i in range(len(items)):
        if results[i] is None:
            results[i] = empty.pop(0) if empty else {
                "name": items[i]["name"], "domain": items[i]["domain"],
                "cert": None, "cert_err": "timeout", "dom": None, "dom_err": "timeout"}
    return results


# ---- 短波频率表 / 广播时段：读取本地静态清单，文件损坏时回落空表 ----
SWFREQ_DEFAULT = {"beacons": [], "bands": [], "notes": [], "special": []}


def _load_swfreq():
    try:
        with open(SWFREQ_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        beacons = data.get("beacons") if isinstance(data, dict) else None
        bands = data.get("bands") if isinstance(data, dict) else None
        notes = data.get("notes") if isinstance(data, dict) else None
        special = data.get("special") if isinstance(data, dict) else None
        if not isinstance(beacons, list) or not isinstance(bands, list):
            raise ValueError("swfreq bad format")
        return {"beacons": beacons, "bands": bands, "notes": notes or [], "special": special or []}
    except Exception:
        return dict(SWFREQ_DEFAULT)


def get_swfreq():
    """本地静态清单，5 分钟缓存；读取失败返回上次成功数据或空表。"""
    now = time.time()
    with _swf_lock:
        ent = _swf_cache
        if ent["data"] and now - ent["ts"] < SWFREQ_CACHE_TTL:
            out = dict(ent["data"])
            out["source"] = "cache"
            return out
        _swf_stat["calls"] += 1
        try:
            data = _load_swfreq()
            ent["data"], ent["ts"] = data, now
            _swf_stat["ok"] += 1
            _swf_stat["last_err"] = None
            out = dict(data)
            out["source"] = "local"
            return out
        except Exception as e:
            _swf_stat["fail"] += 1
            _swf_stat["last_err"] = type(e).__name__ + ": " + str(e)[:100]
            if ent["data"]:
                out = dict(ent["data"])
                out["source"] = "fallback"
                return out
            return {"ok": False, "beacons": [], "bands": [], "notes": [], "special": [], "source": "error"}


def get_domains():
    """域名与证书到期，6 小时缓存（这类信息本来就变得很慢）。"""
    now = time.time()
    with _dom_lock:
        ent = _dom_cache
        if ent["data"] is not None and now - ent["ts"] < DOM_CACHE_TTL:
            cached = ent["data"]
            return {"ok": True, "source": "cache", "items": cached,
                    "checked_at": _now_bj().strftime("%Y-%m-%d %H:%M")}
        _dom_stat["calls"] += 1
        try:
            data = _dom_check_all(_load_domains())
            ent["data"], ent["ts"] = data, now
            _dom_stat["ok"] += 1
            _dom_stat["last_err"] = None
            return {"ok": True, "source": "upstream", "items": data,
                    "checked_at": _now_bj().strftime("%Y-%m-%d %H:%M")}
        except Exception as e:
            _dom_stat["fail"] += 1
            _dom_stat["last_err"] = type(e).__name__ + ": " + str(e)[:100]
            _dom_stat["last_err_time"] = _now_bj().strftime("%Y-%m-%d %H:%M:%S")
            if ent["data"] is not None:
                return {"ok": True, "source": "fallback", "items": ent["data"],
                        "checked_at": _now_bj().strftime("%Y-%m-%d %H:%M")}
            return {"ok": False, "error": "到期信息暂不可用", "items": []}


# ---- 本机温度采集：读 /sys/class/hwmon，容器/虚拟机可能不透传 ----
_THERM_CACHE_TTL = 1
_therm_lock = threading.Lock()
_therm_cache = {"data": None, "ts": 0}


def _read_hwmon():
    """遍历 hwmon 设备读取温度通道；返回 [{chip,label,temp,crit,max}]。"""
    items = []
    base = "/sys/class/hwmon"
    if not os.path.isdir(base):
        return items
    for dev in sorted(os.listdir(base)):
        devp = os.path.join(base, dev)
        try:
            if not os.path.isdir(devp):
                continue
            name = ""
            np = os.path.join(devp, "name")
            if os.path.isfile(np):
                name = open(np, encoding="utf-8").read().strip()
            for fn in sorted(os.listdir(devp)):
                m = re.match(r"temp(\d+)_input$", fn)
                if not m:
                    continue
                try:
                    temp = round(int(open(os.path.join(devp, fn)).read().strip()) / 1000.0, 1)
                except Exception:
                    continue
                num = m.group(1)
                label = ""
                lp = os.path.join(devp, "temp%s_label" % num)
                if os.path.isfile(lp):
                    label = open(lp, encoding="utf-8").read().strip()
                crit = maxv = None
                cp = os.path.join(devp, "temp%s_crit" % num)
                if os.path.isfile(cp):
                    try:
                        crit = round(int(open(cp).read().strip()) / 1000.0, 1)
                    except Exception:
                        crit = None
                mp = os.path.join(devp, "temp%s_max" % num)
                if os.path.isfile(mp):
                    try:
                        maxv = round(int(open(mp).read().strip()) / 1000.0, 1)
                    except Exception:
                        maxv = None
                items.append({"chip": name, "label": label or ("temp" + num),
                               "temp": temp, "crit": crit, "max": maxv})
        except Exception:
            continue
    return items


def get_thermal():
    """汇总 CPU 封装/各核心与板载(网卡)温度；1 秒缓存；读不到则 available=False。"""
    now = time.time()
    with _therm_lock:
        if _therm_cache["data"] and now - _therm_cache["ts"] < _THERM_CACHE_TTL:
            return _therm_cache["data"]
    items = _read_hwmon()
    cpu = [x for x in items if x["chip"] == "coretemp"]
    net = [x for x in items if x["chip"] != "coretemp"]
    pkg = next((x["temp"] for x in cpu if "Package" in x["label"]), None)
    cores = [{"label": x["label"], "temp": x["temp"]}
             for x in cpu if "Core" in x["label"]]
    cpu_max = max([x["temp"] for x in cores], default=None)
    data = {
        "ok": True, "available": bool(items),
        "cpu": {"package": pkg, "cores": cores, "max": cpu_max},
        "network": [{"label": x["label"], "temp": x["temp"], "crit": x["crit"]} for x in net],
        "sensors": items,
        "ts": int(now),
    }
    with _therm_lock:
        _therm_cache["data"] = data
        _therm_cache["ts"] = now
    return data


# ---- 整机（宿主机透传）指标：后台线程定时采样，API 返回缓存快照 ----
_HOST_SAMPLE_INTERVAL = 2
_host_lock = threading.Lock()
_host_cache = {"data": None, "ts": 0}
_host_prev_stat = None
_host_stat = {"calls": 0, "ok": 0, "fail": 0, "last_err": None, "last_err_time": None}


def _read_proc_stat():
    try:
        with open("/proc/stat", encoding="utf-8") as f:
            parts = f.readline().split()
        if parts[0] != "cpu":
            return None
        return list(map(int, parts[1:]))
    except Exception:
        return None


def _read_cpu_model():
    try:
        with open("/proc/cpuinfo", encoding="utf-8") as f:
            for line in f:
                if line.startswith("model name"):
                    return line.split(":", 1)[1].strip()
    except Exception:
        pass
    return None


def _read_meminfo():
    info = {}
    try:
        with open("/proc/meminfo", encoding="utf-8") as f:
            for line in f:
                k, _, v = line.partition(":")
                if v.strip():
                    info[k] = int(v.strip().split()[0])  # kB
    except Exception:
        return None
    total = info.get("MemTotal")
    avail = info.get("MemAvailable", total)
    if total is None:
        return None
    used = max(0, total - avail)
    return {
        "total_mb": round(total / 1024, 1),
        "used_mb": round(used / 1024, 1),
        "avail_mb": round(avail / 1024, 1),
        "used_pct": round(100 * used / total, 1),
    }


def _read_loadavg():
    try:
        with open("/proc/loadavg", encoding="utf-8") as f:
            p = f.read().split()
        runnable, threads = p[3].split("/")
        return {"l1": float(p[0]), "l5": float(p[1]), "l15": float(p[2]),
                "runnable": int(runnable), "threads": int(threads)}
    except Exception:
        return None


def _host_sample():
    """采一次整机快照；CPU 空闲率基于两轮 /proc/stat 差值。"""
    global _host_prev_stat
    cur = _read_proc_stat()
    idle_pct = usage_pct = None
    if cur is not None and _host_prev_stat is not None and len(cur) == len(_host_prev_stat):
        prev = _host_prev_stat
        da = [cur[i] - prev[i] for i in range(len(cur))]
        total = sum(da)
        if total > 0:
            idle = da[3] + da[4]  # idle + iowait
            idle_pct = round(100 * idle / total, 1)
            usage_pct = round(100 * (1 - idle / total), 1)
    if cur is not None:
        _host_prev_stat = cur

    load = _read_loadavg()
    mem = _read_meminfo()
    therm = {}
    try:
        t = get_thermal()
        therm = {"package": (t.get("cpu") or {}).get("package"),
                 "max": (t.get("cpu") or {}).get("max")}
    except Exception:
        therm = {}

    return {
        "ok": True,
        "load": load,
        "cpu": {"cores": os.cpu_count(), "model": _read_cpu_model(),
                "idle": idle_pct, "usage": usage_pct},
        "mem": mem,
        "temp": therm,
        "ts": int(time.time()),
    }


def _host_sample_loop():
    while True:
        try:
            data = _host_sample()
            with _host_lock:
                _host_cache["data"] = data
                _host_cache["ts"] = time.time()
            _host_stat["ok"] += 1
        except Exception as e:
            with _host_lock:
                _host_stat["fail"] += 1
                _host_stat["last_err"] = type(e).__name__ + ": " + str(e)[:100]
                _host_stat["last_err_time"] = _now_bj().strftime("%Y-%m-%d %H:%M:%S")
        time.sleep(_HOST_SAMPLE_INTERVAL)


def _host_public(data):
    """对外脱敏：只保留负载、内存使用率、温度；隐藏 CPU 型号/线程/占用空闲%/内存容量。"""
    if not data:
        return data
    load = data.get("load") or {}
    mem = data.get("mem") or {}
    temp = data.get("temp") or {}
    return {
        "ok": True,
        "load": {"l1": load.get("l1"), "l5": load.get("l5"), "l15": load.get("l15")},
        "mem": {"used_pct": mem.get("used_pct")},
        "temp": {"package": temp.get("package"), "max": temp.get("max")},
        "ts": data.get("ts"),
        "source": data.get("source"),
    }


def get_host_full():
    """完整快照（仅后台鉴权后调用）：含型号/线程/负载/内存容量等明细。"""
    with _host_lock:
        ent = _host_cache
        if ent["data"]:
            out = dict(ent["data"])
            out["source"] = "sample"
            return out
    return _host_sample()


def get_host():
    with _host_lock:
        ent = _host_cache
        if ent["data"]:
            out = dict(ent["data"])
            out["source"] = "sample"
            _host_stat["calls"] += 1
            return _host_public(out)
    data = _host_sample()
    with _host_lock:
        _host_cache["data"] = data
        _host_cache["ts"] = time.time()
    _host_stat["calls"] += 1
    return _host_public(data)


# ---- 主机指标历史：分钟级落盘，供前台温度趋势曲线（48 小时窗口）----
HOST_METRICS_FILE = os.path.join(BASE_DIR, "host_metrics.json")
HOST_METRICS_MAX = 2880          # 48 小时 × 60 条
HOST_METRICS_INTERVAL = 60        # 采样间隔（秒）
_HOST_METRICS_LOCK = threading.Lock()


def _flatten_host(data):
    """把整机快照扁平为历史条目；容量由 MB 换算为 GB。内部字段含空闲/容量。"""
    if not data:
        return None
    load = data.get("load") or {}
    cpu = data.get("cpu") or {}
    mem = data.get("mem") or {}
    temp = data.get("temp") or {}
    avail = mem.get("avail_mb")
    total = mem.get("total_mb")
    return {
        "time": _now_bj().strftime("%Y-%m-%d %H:%M:%S"),
        "idle": cpu.get("idle"),
        "load1": load.get("l1"),
        "load5": load.get("l5"),
        "load15": load.get("l15"),
        "mem_avail": round(avail / 1024, 1) if avail is not None else None,
        "mem_total": round(total / 1024, 1) if total is not None else None,
        "mem_used_pct": mem.get("used_pct"),
        "temp": temp.get("package") if temp.get("package") is not None else temp.get("max"),
    }


def _public_metric(entry):
    """对外脱敏：只保留负载、内存占用率、温度；隐藏空闲%与内存容量。"""
    if not entry:
        return None
    return {
        "time": entry.get("time"),
        "load1": entry.get("load1"),
        "load5": entry.get("load5"),
        "load15": entry.get("load15"),
        "mem_used_pct": entry.get("mem_used_pct"),
        "temp": entry.get("temp"),
    }


def _load_host_metrics():
    try:
        with open(HOST_METRICS_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, list) else []
    except FileNotFoundError:
        return []
    except Exception:
        return []


def _save_host_metrics(entries):
    tmp = HOST_METRICS_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(entries, f, ensure_ascii=False)
    os.replace(tmp, HOST_METRICS_FILE)


def _host_metrics_loop():
    while True:
        try:
            snap = _flatten_host(_host_sample())
            if snap:
                with _HOST_METRICS_LOCK:
                    entries = _load_host_metrics()
                    entries.append(snap)
                    if len(entries) > HOST_METRICS_MAX:
                        entries = entries[-HOST_METRICS_MAX:]
                    _save_host_metrics(entries)
        except Exception:
            pass
        time.sleep(HOST_METRICS_INTERVAL)


def get_host_now():
    """当前快照（对外脱敏）：优先实时采集，失败回落到历史最后一条。"""
    try:
        return {"ok": True, "current": _public_metric(_flatten_host(_host_sample()))}
    except Exception:
        with _HOST_METRICS_LOCK:
            entries = _load_host_metrics()
        if entries:
            return {"ok": True, "current": _public_metric(entries[-1]), "fallback": True}
        return {"ok": False, "current": None}


def get_host_history(limit=None):
    with _HOST_METRICS_LOCK:
        entries = _load_host_metrics()
    if limit and limit > 0:
        entries = entries[-limit:]
    return {"ok": True, "entries": [_public_metric(e) for e in entries]}


# ---- Jamendo 独立音乐：只读代理（CC 授权曲库）；client_id 留空时返回待配置占位 ----
JM_CLIENT_ID = os.environ.get("JM_CLIENT_ID", "")
JM_HOST = os.environ.get("JM_HOST", "api.jamendo.com")
JM_CACHE_TTL = int(os.environ.get("JM_CACHE_TTL", "300"))  # 成功结果缓存秒数，省 API 额度
JM_LIMIT = int(os.environ.get("JM_LIMIT", "12"))

# ---- 电台直播流：静态台单；mp3 前端直连，hls 由本站后端代理为裸 AAC 流 ----
# fmt: mp3 兼容性最好；hls 分片为 ADTS AAC，后端逐片转发，浏览器原生 <audio> 即可播
RADIO_STATIONS = [
    {"id": "zgzs", "name": "中国之声", "desc": "新闻 · 普通话", "fmt": "mp3",
     "emoji": "📻", "url": "https://lhttp.qtfm.cn/live/15318317/64k.mp3"},
    {"id": "rti3", "name": "RTI 台湾之音", "desc": "对外广播 · 华语", "fmt": "hls",
     "emoji": "🌏", "url": "https://streamak0138.akamaized.net/live0138lh-mbm9/_definst_/rti3/chunklist.m3u8"},
    {"id": "rti5", "name": "RTI 亚洲语言台", "desc": "对外广播 · 多语种", "fmt": "hls",
     "emoji": "🌐", "url": "https://streamak0138.akamaized.net/live0138lh-mbm9/_definst_/rti5/chunklist.m3u8"},
]


def _radio_by_id(rid):
    for s in RADIO_STATIONS:
        if s["id"] == rid:
            return s
    return None


def get_radio():
    """返回电台直播流列表；hls 台附带本站代理流地址，mp3 台给直链。"""
    out = []
    for s in RADIO_STATIONS:
        item = dict(s)
        if s["fmt"] in ("hls", "aac"):
            item["stream"] = "/api/radio/stream?id=%s" % s["id"]
        out.append(item)
    return {"ok": True, "stations": out}


def _radio_hls_segments(m3u8_url):
    """拉取 HLS 清单，解析出 [(分片绝对地址, 秒数), ...]，按播放顺序。"""
    req = urllib.request.Request(m3u8_url, headers={"User-Agent": "dashy/1.0"})
    with urllib.request.urlopen(req, timeout=10) as r:
        text = r.read().decode("utf-8", "replace")
    base = m3u8_url.rsplit("/", 1)[0] + "/"
    segs, dur = [], 10.0
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("#EXTINF:"):
            try:
                dur = float(line.split(":", 1)[1].rstrip(",").strip())
            except ValueError:
                dur = 10.0
        elif line and not line.startswith("#"):
            seg = line if line.startswith("http") else urllib.parse.urljoin(base, line)
            segs.append((seg, dur))
            dur = 10.0
    return segs

# ===== IndexNow 主动推送 =====
IN_KEY = os.environ.get("IN_KEY", "")
IN_SITE = os.environ.get("IN_SITE", "https://example.com")
IN_HOST = os.environ.get("IN_HOST", "example.com")
IN_ENDPOINT = os.environ.get("IN_ENDPOINT", "https://api.indexnow.org/indexnow")
IN_TRIGGER_TOKEN = os.environ.get("IN_TRIGGER_TOKEN", "")

IN_URLS = [IN_SITE + p for p in ("/", "/about", "/music", "/list", "/tracks", "/jamendo")]

# ===== Bing 站长后台 API（JSON 协议，可选；未配置则相关接口关闭）=====
BING_API_KEY = os.environ.get("BING_API_KEY", "")
BING_SITE = os.environ.get("BING_SITE", IN_SITE)
BING_ENDPOINT = os.environ.get("BING_ENDPOINT", "https://ssl.bing.com/webmaster/api.svc/json")

_in_lock = threading.Lock()
_in_last = {"ts": 0, "ok": None, "code": None, "count": 0, "detail": ""}

_bing_lock = threading.Lock()
_bing_last = {"ts": 0, "ok": None, "code": None, "count": 0, "detail": ""}


def _ai_summary():
    """后台 AI 配置摘要：密钥只回显尾号，不返回完整值。"""
    key = AI_API_KEY or ""
    tail = ("…" + key[-4:]) if len(key) >= 4 else ("已设置" if key else "")
    return {
        "enabled": bool(AI_ENABLED and AI_BASE_URL and key),
        "base_url": AI_BASE_URL,
        "model": AI_MODEL,
        "timeout": AI_TIMEOUT,
        "key_set": bool(key),
        "key_tail": tail,
    }


def _ai_upstream_chat(payload):
    """预留：向后端 AI 网关（OpenAI 兼容接口）转发一次对话请求。
    未启用或未配置端点/密钥时返回占位，不发出网络请求。
    返回 dict: ok / enabled / model / reply / error
    """
    if not AI_ENABLED or not AI_BASE_URL or not AI_API_KEY:
        return {"ok": False, "enabled": False, "model": AI_MODEL,
                "error": "ai_not_configured"}

    prompt = str(payload.get("message") or payload.get("prompt") or "").strip()
    if not prompt:
        return {"ok": False, "enabled": True, "model": AI_MODEL,
                "error": "empty_message"}

    model = str(payload.get("model") or AI_MODEL).strip() or AI_MODEL
    temperature = payload.get("temperature", 0.3)
    max_tokens = payload.get("max_tokens", 300)
    body = {
        "model": model,
        "messages": [{"role": "user", "content": prompt}],
        "temperature": temperature,
        "max_tokens": max_tokens,
    }
    data = json.dumps(body, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        AI_BASE_URL + "/chat/completions", data=data, method="POST",
        headers={
            "Content-Type": "application/json; charset=utf-8",
            "Accept": "application/json",
            "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36",
            "Authorization": "Bearer " + AI_API_KEY,
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=AI_TIMEOUT) as r:
            resp = json.loads(r.read().decode("utf-8", "ignore") or "{}")
        msg = (resp.get("choices") or [{}])[0].get("message") or {}
        reply = msg.get("content")
        if not reply:
            reply = msg.get("reasoning_content") or ""
        return {"ok": True, "enabled": True, "model": model, "reply": reply}
    except urllib.error.HTTPError as e:
        detail = e.read(200).decode("utf-8", "ignore")[:200]
        return {"ok": False, "enabled": True, "model": model,
                "error": "upstream_http_%d" % e.code, "detail": detail}
    except Exception as e:
        return {"ok": False, "enabled": True, "model": model,
                "error": "upstream_error", "detail": str(e)[:200]}


def indexnow_submit():
    """向 IndexNow 端点批量提交本站 URL。200/202 均视为受理。"""
    if not IN_KEY:
        return {"ok": False, "reason": "no-key"}
    payload = {
        "host": IN_HOST,
        "key": IN_KEY,
        "keyLocation": "%s/%s.txt" % (IN_SITE, IN_KEY),
        "urlList": IN_URLS,
    }
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        IN_ENDPOINT, data=data, method="POST",
        headers={"Content-Type": "application/json; charset=utf-8", "Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            code = r.status
            detail = r.read(200).decode("utf-8", "ignore")
        ok = code in (200, 202)
        return {"ok": ok, "code": code, "count": len(IN_URLS), "detail": detail[:200]}
    except urllib.error.HTTPError as e:
        return {"ok": False, "code": e.code, "detail": e.read(200).decode("utf-8", "ignore")[:200]}
    except Exception as e:
        return {"ok": False, "error": type(e).__name__, "detail": str(e)[:200]}



def _bing_call(method_name, params=None, payload=None, is_post=False):
    """通用 Bing 站长 JSON API 调用。返回 ok/code/data/raw/error/detail。"""
    if not BING_API_KEY:
        return {"ok": False, "reason": "no-key"}
    q = {"apikey": BING_API_KEY}
    if params:
        q.update(params)
    url = "%s/%s?%s" % (BING_ENDPOINT, method_name, urllib.parse.urlencode(q))
    data = None
    headers = {"Accept": "application/json"}
    if is_post:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json; charset=utf-8"
    req = urllib.request.Request(url, data=data, method="POST" if is_post else "GET", headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            code = r.status
            raw = r.read().decode("utf-8", "ignore")
        try:
            body = json.loads(raw)
        except Exception:
            body = None
        return {"ok": code == 200, "code": code, "data": body, "raw": raw[:200]}
    except urllib.error.HTTPError as e:
        return {"ok": False, "code": e.code, "data": None, "detail": e.read(200).decode("utf-8", "ignore")[:200]}
    except Exception as e:
        return {"ok": False, "error": type(e).__name__, "detail": str(e)[:200]}


def _bing_date(s):
    """解析 Bing /Date(ms)/ 时间戳；.NET 最小日期视为未设置，返回 None。"""
    if not s:
        return None
    m = re.match(r"/Date\((-?\d+)\)/", str(s))
    if not m:
        return None
    ms = int(m.group(1))
    if ms <= -62135596800000:
        return None
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(ms / 1000))


def bing_quota():
    r = _bing_call("GetUrlSubmissionQuota", params={"siteUrl": BING_SITE})
    if not r.get("ok"):
        return r
    d = (r.get("data") or {}).get("d") or {}
    return {"ok": True, "daily": d.get("DailyQuota"), "monthly": d.get("MonthlyQuota")}


def bing_feeds():
    r = _bing_call("GetFeeds", params={"siteUrl": BING_SITE})
    if not r.get("ok"):
        return r
    feeds = (r.get("data") or {}).get("d") or []
    out = []
    for f in feeds:
        out.append({
            "url": f.get("Url"), "status": f.get("Status"),
            "url_count": f.get("UrlCount"), "type": f.get("Type"),
            "submitted": _bing_date(f.get("Submitted")),
            "last_crawled": _bing_date(f.get("LastCrawled")),
            "size": f.get("FileSize"),
        })
    return {"ok": True, "feeds": out}


def bing_url_info():
    out = []
    for u in IN_URLS:
        r = _bing_call("GetUrlInfo", params={"siteUrl": BING_SITE, "url": u})
        if r.get("ok"):
            d = (r.get("data") or {}).get("d") or {}
            disc = _bing_date(d.get("DiscoveryDate"))
            out.append({
                "url": u, "discovery": disc,
                "last_crawled": _bing_date(d.get("LastCrawledDate")),
                "size": d.get("DocumentSize"), "http": d.get("HttpStatus"),
                "found": disc is not None,
            })
        else:
            out.append({"url": u, "error": r.get("detail") or r.get("error")})
    return {"ok": True, "urls": out}


def bing_submit_feed(feed_url):
    r = _bing_call("SubmitFeed", payload={"siteUrl": BING_SITE, "feedUrl": feed_url}, is_post=True)
    return {"ok": bool(r.get("ok")), "code": r.get("code"), "detail": r.get("raw") or r.get("detail")}


_bing_ov_lock = threading.Lock()
_bing_ov_cache = {"data": None, "ts": 0}
BING_CACHE_TTL = 60


def bing_overview():
    """聚合配额 / sitemap / 逐 URL 索引状态，短缓存避免频繁打 Bing。"""
    now = time.time()
    with _bing_ov_lock:
        if _bing_ov_cache["data"] and now - _bing_ov_cache["ts"] < BING_CACHE_TTL:
            return _bing_ov_cache["data"]
    res = {"quota": bing_quota(), "feeds": bing_feeds(), "urls": bing_url_info()}
    with _bing_ov_lock:
        _bing_ov_cache["data"] = res
        _bing_ov_cache["ts"] = now
    return res


def bing_submit():
    """经 Bing 站长后台 JSON API 批量提交本站 URL。200 视为受理；未配置 key 则降级关闭。"""
    if not BING_API_KEY:
        return {"ok": False, "reason": "no-key"}
    payload = {"siteUrl": BING_SITE, "urlList": IN_URLS}
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    url = "%s/SubmitUrlBatch?apikey=%s" % (BING_ENDPOINT, BING_API_KEY)
    req = urllib.request.Request(
        url, data=data, method="POST",
        headers={"Content-Type": "application/json; charset=utf-8", "Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            code = r.status
            detail = r.read(200).decode("utf-8", "ignore")
        ok = code == 200
        return {"ok": ok, "code": code, "count": len(IN_URLS), "detail": detail[:200]}
    except urllib.error.HTTPError as e:
        return {"ok": False, "code": e.code, "detail": e.read(200).decode("utf-8", "ignore")[:200]}
    except Exception as e:
        return {"ok": False, "error": type(e).__name__, "detail": str(e)[:200]}


def _indexnow_worker():
    """启动后延迟推送一次，结果记入 _in_last。"""
    time.sleep(8)
    res = indexnow_submit()
    with _in_lock:
        _in_last.update({"ts": time.time(), **res})


_jm_lock = threading.Lock()
_jm_cache = {"data": None, "ts": 0}
_jm_stat = {"calls": 0, "ok": 0, "fail": 0, "last_err": None, "last_err_time": None}


def _jm_get(search=None):
    query = {
        "client_id": JM_CLIENT_ID,
        "format": "json",
        "limit": str(JM_LIMIT),
        "order": "popularity_total",
    }
    if search:
        query["search"] = search
    qs = urllib.parse.urlencode(query)
    url = "https://%s/v3.0/tracks/?%s" % (JM_HOST, qs)
    req = urllib.request.Request(url, headers={"User-Agent": "dashy/1.0"})
    with urllib.request.urlopen(req, timeout=10) as r:
        raw = r.read()
    if raw[:2] == b"\x1f\x8b":  # gzip
        raw = gzip.decompress(raw)
    return json.loads(raw.decode("utf-8"))


def _norm_track(t):
    return {
        "name": t.get("name"),
        "artist": t.get("artist_name"),
        "cover": t.get("album_image"),
        "audio": t.get("audio"),
        "download": t.get("audiodownload"),
        "downloadAllowed": bool(t.get("audiodownload_allowed")),
        "license": t.get("license_ccurl"),
        "shareUrl": t.get("shareurl") or t.get("shorturl"),
        "duration": t.get("duration"),
    }


def fetch_jamendo(search=None):
    data = _jm_get(search)
    hd = data.get("headers") or {}
    if hd.get("status") != "success":
        raise RuntimeError("jamendo code %s: %s" % (hd.get("code"), hd.get("error_message")))
    return {"ok": True, "tracks": [_norm_track(t) for t in data.get("results", [])]}


def get_music(search=None):
    """带缓存：默认榜单缓存 JM_CACHE_TTL 秒；搜索词不缓存。未配置 key 返回占位。"""
    now = time.time()
    if not JM_CLIENT_ID:
        return {"ok": False, "reason": "no-client-id", "tracks": []}
    with _jm_lock:
        ent = _jm_cache
        if ent["data"] and search is None and now - ent["ts"] < JM_CACHE_TTL:
            out = dict(ent["data"])
            out["source"] = "cache"
            return out
        try:
            data = fetch_jamendo(search)
            if search is None:
                _jm_cache["data"] = data
                _jm_cache["ts"] = now
            _jm_stat["calls"] += 1
            _jm_stat["ok"] += 1
            _jm_stat["last_err"] = None
            out = dict(data)
            out["source"] = "live"
            return out
        except Exception as e:
            _jm_stat["calls"] += 1
            _jm_stat["fail"] += 1
            _jm_stat["last_err"] = type(e).__name__ + ": " + str(e)[:100]
            _jm_stat["last_err_time"] = _now_bj().strftime("%Y-%m-%d %H:%M:%S")
            if ent["data"]:
                out = dict(ent["data"])
                out["source"] = "stale"
                return out
            raise


# ---- 一言（hitokoto，免 key；后端缓存兜底官方 QPS 限制）----
HK_CACHE_TTL = int(os.environ.get("HK_CACHE_TTL", "60"))
HK_HOST = os.environ.get("HK_HOST", "https://v1.hitokoto.cn")
_hk_lock = threading.Lock()
_hk_cache = {"data": None, "ts": 0}
_hk_stat = {"calls": 0, "ok": 0, "fail": 0, "last_err": None, "last_err_time": None}


def _hk_get():
    req = urllib.request.Request(HK_HOST + "/", headers={"User-Agent": "dashy/1.0"})
    with urllib.request.urlopen(req, timeout=8) as r:
        return json.loads(r.read().decode("utf-8"))


def fetch_hitokoto():
    d = _hk_get()
    return {
        "ok": True,
        "hitokoto": d.get("hitokoto") or "",
        "from": d.get("from") or "",
        "fromWho": d.get("from_who") or "",
        "type": d.get("type"),
        "uuid": d.get("uuid"),
    }


def get_hitokoto():
    now = time.time()
    with _hk_lock:
        ent = _hk_cache
        if ent["data"] and now - ent["ts"] < HK_CACHE_TTL:
            out = dict(ent["data"])
            out["source"] = "cache"
            return out
        try:
            data = fetch_hitokoto()
            _hk_cache["data"] = data
            _hk_cache["ts"] = now
            _hk_stat["calls"] += 1
            _hk_stat["ok"] += 1
            _hk_stat["last_err"] = None
            out = dict(data)
            out["source"] = "live"
            return out
        except Exception as e:
            _hk_stat["calls"] += 1
            _hk_stat["fail"] += 1
            _hk_stat["last_err"] = type(e).__name__ + ": " + str(e)[:100]
            _hk_stat["last_err_time"] = _now_bj().strftime("%Y-%m-%d %H:%M:%S")
            if ent["data"]:
                out = dict(ent["data"])
                out["source"] = "stale"
                return out
            raise


# ---- IP 归属地（ipwho.is，免 key；按 IP 缓存，未传 IP 时查访客本机出口）----
GEO_CACHE_TTL = int(os.environ.get("GEO_CACHE_TTL", "300"))
GEO_HOST = os.environ.get("GEO_HOST", "https://ipwho.is")
_geo_lock = threading.Lock()
_geo_cache = {}  # ip -> {"data":..., "ts":...}
_geo_stat = {"calls": 0, "ok": 0, "fail": 0, "last_err": None, "last_err_time": None}
_GEO_MAX_CACHE = 30
_IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
_IPV6_RE = re.compile(r"^[0-9a-fA-F:]+$")


def _valid_ip(ip):
    if not ip:
        return None
    ip = ip.strip()
    if _IPV4_RE.match(ip):
        if all(0 <= int(p) <= 255 for p in ip.split(".")):
            return ip
        return None
    if ":" in ip and _IPV6_RE.match(ip):
        return ip
    return None


def _is_private_ip(ip):
    """判断私有/保留/组播段，这类地址上游归属地库不返回，直接给友好提示。"""
    if ":" in ip:
        lo = ip.lower()
        return ip in ("::1", "::") or lo.startswith(("fc", "fd", "fe80:"))
    p = [int(x) for x in ip.split(".")]
    if p[0] in (0, 10, 127):
        return True
    if p[0] == 169 and p[1] == 254:
        return True
    if p[0] == 172 and 16 <= p[1] <= 31:
        return True
    if p[0] == 192 and p[1] == 168:
        return True
    if p[0] == 100 and 64 <= p[1] <= 127:
        return True
    if p[0] == 192 and p[1] == 0:
        return True
    if p[0] == 198 and 18 <= p[1] <= 19:
        return True
    if p[0] >= 224:
        return True
    return False


def _geo_get(ip):
    req = urllib.request.Request("%s/%s" % (GEO_HOST, ip),
                                headers={"User-Agent": "dashy/1.0"})
    with urllib.request.urlopen(req, timeout=8) as r:
        return json.loads(r.read().decode("utf-8"))


def fetch_geo(ip):
    d = _geo_get(ip)
    if not d.get("success", True):
        raise RuntimeError("geo upstream: %s" % d.get("message", "unknown"))
    conn = d.get("connection") or {}
    tz = d.get("timezone") or {}
    flag = d.get("flag") or {}
    return {
        "ok": True,
        "ip": d.get("ip") or ip,
        "country": d.get("country") or "",
        "region": d.get("region") or "",
        "city": d.get("city") or "",
        "flagEmoji": flag.get("emoji") or "",
        "isp": conn.get("isp") or conn.get("org") or "",
        "org": conn.get("org") or "",
        "asn": conn.get("asn"),
        "timezone": tz.get("id") or "",
    }


def get_geo(ip):
    ip = _valid_ip(ip)
    if not ip:
        return {"ok": False, "reason": "invalid-ip"}
    if _is_private_ip(ip):
        return {"ok": False, "reason": "private-ip"}
    now = time.time()
    with _geo_lock:
        ent = _geo_cache.get(ip)
        if ent and ent["data"] and now - ent["ts"] < GEO_CACHE_TTL:
            out = dict(ent["data"])
            out["source"] = "cache"
            return out
        try:
            data = fetch_geo(ip)
            _geo_cache[ip] = {"data": data, "ts": now}
            if len(_geo_cache) > _GEO_MAX_CACHE:
                stale = sorted(_geo_cache, key=lambda k: _geo_cache[k]["ts"])
                for k in stale[:len(_geo_cache) - _GEO_MAX_CACHE]:
                    _geo_cache.pop(k, None)
            _geo_stat["calls"] += 1
            _geo_stat["ok"] += 1
            _geo_stat["last_err"] = None
            out = dict(data)
            out["source"] = "live"
            return out
        except Exception as e:
            _geo_stat["calls"] += 1
            _geo_stat["fail"] += 1
            _geo_stat["last_err"] = type(e).__name__ + ": " + str(e)[:100]
            _geo_stat["last_err_time"] = _now_bj().strftime("%Y-%m-%d %H:%M:%S")
            if ent and ent["data"]:
                out = dict(ent["data"])
                out["source"] = "stale"
                return out
            raise


# 常见对外路径别名：单页应用统一回退到 index.html，前端按路径定位对应区块
PAGE_ALIAS = {
    "/about": "index.html",
    "/music": "index.html",
    "/list": "index.html",
    "/tracks": "index.html",
    "/jamendo": "index.html",
}

# 各路由独立 SEO 元信息：让同一 SPA 在不同路径下输出可被搜索引擎区分的标题、描述与导读正文。
# 导读块视觉上移出屏幕（非 display:none），对爬虫与读屏可读，不改变现有前端交互。
SEO_META = {
    "/": {
        "title": "凌霄中枢 · 个人导航与信息聚合面板",
        "description": "凌霄中枢是个人自用导航面板，汇总无线电/SDR、服务器运维、安全漏洞等常用入口，并接入本地天气、地震、短波与 Jamendo 独立音乐展示。",
        "heading": "凌霄中枢 · 个人导航与信息聚合面板",
        "intro": [
            "本站为个人自用的静态导航与信息聚合首页，按分组整理无线电、SDR、服务器运维与网络安全等常用网站入口。",
            "首页同时汇总节点状态、服务器温度与整机负载、短波传播指数、天气与空气质量、最新地震、一言与独立音乐等实时卡片。",
        ],
    },
    "/about": {
        "title": "关于本站 · 凌霄中枢",
        "description": "了解凌霄中枢的定位、技术栈、音乐授权方式与开源协议：个人自用静态导航，Python 标准库零依赖后端加原生静态页面，Apache 2.0 开源。",
        "heading": "关于本站",
        "intro": [
            "「凌霄中枢」是个人自用的静态导航与聚合面板，汇总无线电/SDR、服务器运维、安全漏洞等常用入口，并接入本地天气与独立音乐展示。",
            "音乐曲目来自 Jamendo 独立音乐人，按 Creative Commons 授权在线播放；本站不存储音频文件，音频流由 Jamendo 提供。",
            "技术栈为 Python 标准库零依赖后端加原生静态页面，源代码以 Apache License 2.0 授权，可商用、修改与再分发。",
        ],
    },
    "/list": {
        "title": "导航书签列表 · 凌霄中枢",
        "description": "按分组整理的常用网站入口清单，涵盖无线电/SDR、服务器运维、网络安全、工具资源等分类，便于快速直达收藏的导航站点。",
        "heading": "导航书签列表",
        "intro": [
            "本页列出按分组整理的全部收藏书签，包括无线电与 SDR 资源、服务器运维工具、网络安全站点及其他常用在线入口。",
            "书签分组与链接在维护后台中管理，页面支持关键词检索，可按名称、描述或网址过滤。",
        ],
    },
    "/music": {
        "title": "独立音乐 · Jamendo · 凌霄中枢",
        "description": "Jamendo 独立音乐人作品在线收听板块，曲目按 Creative Commons 授权提供播放与下载，本站不存储音频文件。",
        "heading": "独立音乐 · Jamendo",
        "intro": [
            "本板块汇集 Jamendo 平台上的独立音乐人作品，可在线试听；音频流由 Jamendo 提供，本站不保存任何音频文件。",
            "曲目遵循 Creative Commons 授权协议，使用时请遵守对应条款（NC 不可商用，ND 不可改编）。",
        ],
    },
    "/tracks": {
        "title": "音乐曲目列表 · 凌霄中枢",
        "description": "Jamendo 可在线播放的独立音乐曲目清单，展示作品名称、作者与授权信息，便于浏览与收听。",
        "heading": "音乐曲目列表",
        "intro": [
            "本页展示 Jamendo 独立音乐曲目清单，包含作品与作者信息，可点击进入试听或跳转 Jamendo 来源页面。",
            "所有音乐均为 Creative Commons 授权作品，版权归对应独立音乐人所有。",
        ],
    },
    "/jamendo": {
        "title": "Jamendo 音乐人 · 凌霄中枢",
        "description": "Jamendo 独立音乐人作品来源与授权说明，介绍音乐内容的提供方、许可方式及使用边界。",
        "heading": "Jamendo 音乐人",
        "intro": [
            "本站音乐内容来源于 Jamendo 独立音乐平台，由入驻的独立音乐人自行发布作品。",
            "使用授权以各作品在 Jamendo 上标注的 Creative Commons 协议为准，商用或改编前请核对具体条款。",
        ],
    },
}


def _apply_seo(path, html):
    """按路径为首页 HTML 注入独立 title / description / 导读块；非映射路径原样返回。"""
    if path == "/index.html":
        path = "/"
    meta = SEO_META.get(path)
    if not meta:
        return html
    html = re.sub(r"<title>[^<]*</title>",
                  "<title>%s</title>" % meta["title"], html, count=1)
    html = re.sub(r'(<meta name="description" content=")[^"]*(")',
                  lambda m: m.group(1) + meta["description"] + m.group(2), html, count=1)
    paras = "".join("<p>%s</p>" % p for p in meta["intro"])
    block = (
        '<div class="seo-intro" aria-hidden="false" style="position:absolute;width:1px;height:1px;'
        'overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap;">'
        '<h2>%s</h2>%s</div>' % (meta["heading"], paras)
    )
    html = html.replace("<body>", "<body>\n" + block, 1)
    return html


# ---- 静态书签 SSR：服务端直出书签片段，作为不执行 JS 的爬虫/读屏兜底；浏览器加载后仍由前端 JS 接管重建 ----
_BOOKMARKS_CACHE = {"fp": "", "html": ""}


def _safe_url(u):
    """只放行 http/https 且带主机名的链接，拦截 javascript: 等危险协议。"""
    try:
        p = urlparse(u)
        if p.scheme in ("http", "https") and p.netloc:
            return u
    except Exception:
        pass
    return ""


def _host_of(u):
    try:
        return urlparse(u).hostname or u
    except Exception:
        return u


def _render_bookmarks(site):
    """把公开书签渲染成静态 HTML 片段，结构与前端 render() 输出保持一致。"""
    raw = {g.get("title"): g for g in site.get("groups", [])}
    parts = []
    for g in _public_site(site).get("groups", []):
        rawg = raw.get(g.get("title"), {})
        pin = {l.get("name"): bool(l.get("pinned")) for l in rawg.get("links", [])}
        links = sorted(g.get("links", []), key=lambda l: 0 if pin.get(l.get("name")) else 1)
        cards = []
        for l in links:
            url = _safe_url(l.get("url", ""))
            if not url:
                continue
            name = _html.escape(l.get("name", "") or "")
            desc = _html.escape(l.get("desc", "") or _host_of(l.get("url", "")))
            icon = _html.escape(l.get("icon", "") or "🔗")
            pin_mark = "📌 " if pin.get(l.get("name")) else ""
            cards.append(
                '<a class="card" href="%s" target="_blank" rel="noopener noreferrer">'
                '<span class="c-icon">%s</span>'
                '<span class="c-text"><span class="c-name">%s%s</span>'
                '<span class="c-desc">%s</span></span></a>'
                % (_html.escape(url), icon, pin_mark, name, desc)
            )
        if cards:
            parts.append(
                '<section class="group">'
                '<div class="group-head"><span class="g-icon">%s</span>'
                '<span class="g-title">%s</span><span class="g-count">%d</span>'
                '<span class="arrow">▼</span></div>'
                '<div class="group-body">%s</div></section>'
                % (_html.escape(g.get("icon", "📁")),
                   _html.escape(g.get("title", "")), len(cards), "".join(cards))
            )
    return "".join(parts)


def _inject_bookmarks(html, site):
    """把服务端渲染的书签片段注入空的 #boards 容器；片段按配置指纹缓存。"""
    frag = ""
    if site:
        fp = hashlib.md5(json.dumps(site.get("groups", []), ensure_ascii=False,
                                    sort_keys=True).encode("utf-8")).hexdigest()
        if _BOOKMARKS_CACHE["fp"] != fp:
            _BOOKMARKS_CACHE["fp"] = fp
            _BOOKMARKS_CACHE["html"] = _render_bookmarks(site)
        frag = _BOOKMARKS_CACHE["html"]
    if not frag:
        return html
    return re.sub(r'(<main id="boards">)(\s*)(</main>)',
                  lambda m: m.group(1) + frag + m.group(3), html, count=1)



def _probe_one(url):
    """后台鉴权后的单链接探活；仅 http/https。"""
    start = time.time()
    try:
        p = urlparse(url)
        if p.scheme not in ("http", "https"):
            return {"ok": False, "error": "scheme"}
        req = urllib.request.Request(url, headers={"User-Agent": "dashy/1.0"})
        with urllib.request.urlopen(req, timeout=3) as r:
            r.read(256)
            code = r.status
        return {"ok": code < 400, "code": code, "ms": int((time.time() - start) * 1000)}
    except urllib.error.HTTPError as e:
        return {"ok": False, "code": e.code, "ms": int((time.time() - start) * 1000)}
    except Exception as e:
        return {"ok": False, "code": 0, "error": type(e).__name__}


def _probe_worker(site):
    global _probe_busy, _probe_results
    with _probe_lock:
        _probe_busy = True
    probes = [(l["id"], l["url"]) for g in site.get("groups", []) for l in g.get("links", [])]
    results = {}
    rlock = threading.Lock()

    def work(lid, url):
        try:
            r = _probe_one(url)
        except Exception:
            r = {"ok": False, "error": "timeout"}
        with rlock:
            results[lid] = r

    threads = [threading.Thread(target=work, args=(lid, url), daemon=True) for lid, url in probes]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=6)
    with _probe_lock:
        _probe_results = results
        _probe_busy = False


class Handler(BaseHTTPRequestHandler):
    # 不对外暴露标准库与 Python 版本，Server 头使用通用名
    server_version = "WebServer"
    sys_version = ""
    protocol_version = "HTTP/1.1"  # 启用 keep-alive，减少回源重复握手

    def version_string(self):
        return self.server_version

    def __init__(self, *args, **kwargs):
        self._req_start = time.time()
        self._head_only = False
        super().__init__(*args, **kwargs)

    def log_message(self, *args):
        pass  # 框架默认 stderr 消息不转发；访问日志走 _write_access

    def _client_ip(self):
        def first(h):
            v = self.headers.get(h, "")
            return v.split(",")[0].strip() if v else ""
        return (first("X-Forwarded-For") or first("EO-Connecting-IP") or
                first("X-Real-IP") or (self.client_address[0] if self.client_address else "-"))

    def _rate_limited(self, ip):
        """滑动窗口限流：超出窗口内最大次数则返回 True。"""
        now = time.time()
        with _rate_lock:
            arr = [t for t in _rate_buckets.get(ip, []) if now - t < _RATE_WINDOW]
            if len(arr) >= _RATE_MAX:
                _rate_buckets[ip] = arr
                return True
            arr.append(now)
            _rate_buckets[ip] = arr
            # 顺带清理已过期的空桶，避免内存无限增长
            for k in list(_rate_buckets):
                v = _rate_buckets[k]
                if not v or now - v[-1] > _RATE_WINDOW:
                    _rate_buckets.pop(k, None)
            return False

    def _is_admin_path(self, path):
        return (path.startswith("/admin/") or path.startswith("/api/admin/")
                or path == "/api/access-log")

    def _write_access(self, code, length):
        try:
            if self.path.startswith("/api/access-log"):
                return  # 日志接口自身的轮询不写入访问日志，避免自我污染
            if code == 404:
                return  # 不存在/已下线路径的 404 不写入访问日志，减少噪音
            ms = int((time.time() - self._req_start) * 1000)
            ua = self.headers.get("User-Agent", "-")
            ts = _now_bj().strftime("%Y-%m-%d %H:%M:%S")
            line = "[%s] %s %s %s %s %dB %dms \"%s\"\n" % (
                ts, self._client_ip(), self.command, self.path, code, length, ms, ua)
            _append_access(line)
        except Exception:
            pass

    def _send(self, code, body, ctype, extra=None, cache="no-store"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", cache)
        for k, v in (extra or []):
            self.send_header(k, v)
        self.end_headers()
        if not self._head_only:
            self.wfile.write(body)
        self._write_access(code, len(body))

    def _send_json(self, code, obj, extra=None, cache=None):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        if cache is None:
            ttl = _EDGE_CACHE.get(urlparse(self.path).path)
            # 仅 200、业务成功（ok 不为 False）且在白名单内才允许边缘共享缓存；
            # 业务失败/空态响应一律 no-store，避免失败空态被边缘缓存放大
            biz_ok = not (isinstance(obj, dict) and obj.get("ok") is False)
            cache = ("public, s-maxage=%d, max-age=0" % ttl) if (code == 200 and ttl and biz_ok) else "no-store"
        self._send(code, body, "application/json; charset=utf-8", extra=extra, cache=cache)

    def _handle_site_events(self):
        q = queue.Queue(maxsize=16)
        with _sse_lock:
            _sse_subs.add(q)
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "keep-alive")
            self.send_header("X-Accel-Buffering", "no")
            self.end_headers()
            self.wfile.write(b": connected\n\n")
            self.wfile.flush()
            while True:
                try:
                    evt = q.get(timeout=15)
                    self.wfile.write(("data: %s\n\n" % evt).encode("utf-8"))
                except queue.Empty:
                    self.wfile.write(b": ping\n\n")
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            with _sse_lock:
                _sse_subs.discard(q)

    def _handle_radio_stream(self, q):
        """后端代理 HLS 直播：逐片拉取 ADTS AAC 分片并持续转发给浏览器，免前端解码库。"""
        rid = q.get("id", [""])[0].strip()
        station = _radio_by_id(rid)
        if not station or station["fmt"] not in ("hls", "aac"):
            self._send_json(404, {"ok": False, "error": "电台不存在"})
            return
        m3u8 = station["url"]
        last = None
        try:
            self.send_response(200)
            self.send_header("Content-Type", "audio/aac")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "keep-alive")
            self.send_header("X-Accel-Buffering", "no")
            self.end_headers()
            while True:
                try:
                    segs = _radio_hls_segments(m3u8)
                except Exception:
                    time.sleep(2)
                    continue
                if not segs:
                    time.sleep(2)
                    continue
                if last:
                    try:
                        idx = next(i for i, (u, _) in enumerate(segs) if u == last)
                        segs = segs[idx + 1:]
                    except StopIteration:
                        segs = segs[-1:]  # 旧分片已滚出直播窗口，取最新一片续播
                for seg, dur in segs:
                    try:
                        req = urllib.request.Request(seg, headers={"User-Agent": "dashy/1.0"})
                        with urllib.request.urlopen(req, timeout=10) as r:
                            data = r.read()
                        if data:
                            self.wfile.write(data)
                            self.wfile.flush()
                        last = seg
                    except Exception:
                        continue  # 单片拉取失败则跳过，保活连接不断
                    time.sleep(max(0.0, dur - 1.5))
                time.sleep(1.0)
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        except Exception:
            pass

    def _send_maintenance(self):
        try:
            with open(MAINTENANCE_PAGE, "rb") as f:
                body = f.read()
            self._send(503, body, "text/html; charset=utf-8")
        except OSError:
            self._send(503, "站点维护中".encode("utf-8"), "text/plain; charset=utf-8")

    def _mt_conf(self):
        with _mt_lock:
            return _load_mt_conf()

    def _sid(self):
        return _parse_cookie(self.headers.get("Cookie", ""), COOKIE_NAME)

    def _session_valid(self):
        sid = self._sid()
        if not sid:
            return False
        now = time.time()
        with _SESS_LOCK:
            exp = _MT_SESSIONS.get(sid)
            if exp and exp > now:
                return True
            if exp:
                _MT_SESSIONS.pop(sid, None)
        return False

    def _issue_session(self):
        sid = secrets.token_hex(24)
        with _SESS_LOCK:
            _MT_SESSIONS[sid] = time.time() + SESSION_TTL
        return sid

    def _drop_session(self):
        sid = self._sid()
        if sid:
            with _SESS_LOCK:
                _MT_SESSIONS.pop(sid, None)

    def _mt_auth(self, q):
        conf = self._mt_conf()
        if self._session_valid():
            return True, conf
        return False, conf

    def _probe_url(self, url):
        return _probe_one(url)

    def _site_stats(self):
        total, entries = _read_access_log(100)
        ips, paths = set(), {}
        for e in entries:
            ips.add(e["ip"])
            p = e["path"]
            if p.startswith("/api/") or p.endswith((".js", ".css", ".png", ".svg", ".woff2")):
                continue
            paths[p] = paths.get(p, 0) + 1
        top = sorted(paths.items(), key=lambda x: -x[1])[:10]
        return {
            "pv": total,
            "visitors": len(ips),
            "recent": entries[:20],
            "top": [{"path": p, "count": c} for p, c in top],
            "weather": dict(_qw_stat),
            "music": dict(_jm_stat),
            "eq": dict(_eq_stat),
            "nodes": dict(_nodes_stat),
            "propagation": dict(_sp_stat),
            "kiwi": dict(_kiwi_stat),
            "domains": dict(_dom_stat),
            "indexnow": dict(_in_last),
            "bing": dict(_bing_last),
        }

    def do_HEAD(self):
        # HEAD 复用 GET 的路由与响应头，仅不回写响应体（供探活/边缘回源校验）
        self._head_only = True
        self.do_GET()

    def do_GET(self):
        path = urlparse(self.path).path
        q = urllib.parse.parse_qs(urlparse(self.path).query)
        if not self._is_admin_path(path) and self._rate_limited(self._client_ip()):
            self._send_json(429, {"ok": False, "error": "请求过于频繁，请稍后再试"},
                            extra=[("Retry-After", "30")])
            return
        # 后台管理页/接口在维护模式下仍可访问，便于退出维护
        if not self._is_admin_path(path):
            conf = self._mt_conf()
            if MAINTENANCE or _mt_active(conf):
                self._send_maintenance()
                return
        if path in ("/admin/maintain", "/admin/", "/admin/login"):
            ok, conf = self._mt_auth(q)
            if not ok:
                self._send(200, _render_login_page().encode("utf-8"), "text/html; charset=utf-8")
                return
            self._send(200, _render_admin_page(conf).encode("utf-8"), "text/html; charset=utf-8")
            return
        if path == "/api/admin/maintain":
            ok, conf = self._mt_auth(q)
            if not ok:
                self._send_json(403, {"ok": False, "error": "forbidden"})
                return
            self._send_json(200, {
                "ok": True, "active": _mt_active(conf),
                "server_time": _now_bj().strftime("%Y-%m-%d %H:%M:%S"),
                "conf": conf,
            })
            return
        if path == "/api/site-events":
            self._handle_site_events()
            return
        if path == "/api/site":
            with _site_lock:
                self._send_json(200, {"ok": True, "site": _public_site(_load_site())})
            return
        if path == "/api/ai/config":
            _site = _load_site()
            ai_open = bool(_site.get("modules", {}).get("ai", False))
            self._send_json(200, {
                "ok": True,
                "enabled": bool(AI_ENABLED and AI_BASE_URL and AI_API_KEY),
                "model": AI_MODEL,
                "public": ai_open,
            })
            return
        if path == "/api/admin/site":
            ok, _ = self._mt_auth(q)
            if not ok:
                self._send_json(403, {"ok": False, "error": "forbidden"})
                return
            with _site_lock:
                self._send_json(200, {"ok": True, "site": _load_site()})
            return
        if path == "/api/admin/account":
            ok, _ = self._mt_auth(q)
            if not ok:
                self._send_json(403, {"ok": False, "error": "forbidden"})
                return
            admin = _load_admin()
            self._send_json(200, {"ok": True, "username": admin.get("username", "admin")})
            return
        if path == "/api/admin/ai":
            ok, _ = self._mt_auth(q)
            if not ok:
                self._send_json(403, {"ok": False, "error": "forbidden"})
                return
            self._send_json(200, {"ok": True, **_ai_summary()})
            return
        if path == "/api/admin/host":
            ok, _ = self._mt_auth(q)
            if not ok:
                self._send_json(403, {"ok": False, "error": "forbidden"})
                return
            try:
                self._send_json(200, get_host_full())
            except Exception:
                self._send_json(502, {"ok": False, "error": "host"})
            return
        if path == "/api/admin/stats":
            ok, _ = self._mt_auth(q)
            if not ok:
                self._send_json(403, {"ok": False, "error": "forbidden"})
                return
            self._send_json(200, {"ok": True, "stats": self._site_stats()})
            return
        if path == "/api/admin/check-links":
            ok, _ = self._mt_auth(q)
            if not ok:
                self._send_json(403, {"ok": False, "error": "forbidden"})
                return
            with _probe_lock:
                busy = _probe_busy
                cached = dict(_probe_results)
            want_start = q.get("start", [""])[0] == "1"
            if want_start and not busy:
                with _site_lock:
                    site = _load_site()
                def _run_probe():
                    try:
                        _probe_worker(site)
                    except Exception:
                        import traceback
                        traceback.print_exc()
                threading.Thread(target=_run_probe, daemon=True).start()
                busy = True
            self._send_json(200, {"ok": True, "busy": busy, "results": cached})
            return

        if path == "/api/admin/prewarm":
            ok, _ = self._mt_auth(q)
            if not ok:
                self._send_json(403, {"ok": False, "error": "forbidden"})
                return
            self._send_json(200, {"ok": True, "status": _prewarm_status()})
            return
        if path == "/api/admin/logs":
            ok, _ = self._mt_auth(q)
            if not ok:
                self._send_json(403, {"ok": False, "error": "forbidden"})
                return
            lines = []
            try:
                with open(ADMIN_LOG, "r", encoding="utf-8", errors="replace") as f:
                    lines = f.read().splitlines()[-100:]
                lines.reverse()
            except FileNotFoundError:
                pass
            self._send_json(200, {"ok": True, "logs": lines})
            return
        if path == "/api/admin/export":
            ok, _ = self._mt_auth(q)
            if not ok:
                self._send_json(403, {"ok": False, "error": "forbidden"})
                return
            with _site_lock:
                site = _load_site()
            admin = _load_admin()
            export = {
                "site": site,
                "maintain": self._mt_conf(),
                "account": {"username": admin.get("username", "admin")},
                "exported_at": _now_bj().strftime("%Y-%m-%d %H:%M:%S"),
            }
            body = json.dumps(export, ensure_ascii=False, indent=2).encode("utf-8")
            self._send(200, body, "application/json; charset=utf-8",
                       extra=[("Content-Disposition", 'attachment; filename="dashy-backup.json"')])
            return
        if path == "/api/weather":
            q = urllib.parse.parse_qs(urlparse(self.path).query)
            loc = _valid_loc(q.get("lon", [""])[0], q.get("lat", [""])[0])
            try:
                self._send_json(200, get_weather(loc))
            except Exception:
                self._send_json(502, {"ok": False, "error": "upstream"})
            return
        if path == "/api/weather/stats":
            with _qw_lock:
                self._send_json(200, dict(_qw_stat))
            return
        if path == "/api/typhoon":
            try:
                self._send_json(200, get_typhoon())
            except Exception:
                self._send_json(502, {"ok": False, "error": "upstream"})
            return
        if path == "/api/global-cyclone":
            try:
                self._send_json(200, get_global_cyclone())
            except Exception:
                self._send_json(502, {"ok": False, "error": "upstream"})
            return
        if path == "/api/xw/obs":
            q = urllib.parse.parse_qs(urlparse(self.path).query)
            loc = _valid_loc(q.get("lon", [""])[0], q.get("lat", [""])[0])
            try:
                self._send_json(200, get_xw_obs(loc))
            except Exception:
                self._send_json(502, {"ok": False, "error": "upstream"})
            return
        if path == "/api/xw/fc":
            q = urllib.parse.parse_qs(urlparse(self.path).query)
            loc = _valid_loc(q.get("lon", [""])[0], q.get("lat", [""])[0])
            try:
                self._send_json(200, get_xw_fc(loc))
            except Exception:
                self._send_json(502, {"ok": False, "error": "upstream"})
            return
        if path == "/api/xw/air":
            q = urllib.parse.parse_qs(urlparse(self.path).query)
            loc = _valid_loc(q.get("lon", [""])[0], q.get("lat", [""])[0])
            try:
                self._send_json(200, get_xw_air(loc))
            except Exception:
                self._send_json(502, {"ok": False, "error": "upstream"})
            return
        if path == "/api/xw/lightning":
            try:
                self._send_json(200, get_xw_lightning())
            except Exception:
                self._send_json(502, {"ok": False, "error": "upstream"})
            return
        if path == "/api/marine":
            try:
                self._send_json(200, get_marine())
            except Exception:
                self._send_json(502, {"ok": False, "error": "upstream"})
            return
        if path == "/api/eq":
            try:
                self._send_json(200, get_earthquakes())
            except Exception:
                self._send_json(502, {"ok": False, "error": "upstream"})
            return
        if path == "/api/eq/stats":
            with _eq_lock:
                self._send_json(200, dict(_eq_stat))
            return
        if path == "/api/eq/history":
            q = urllib.parse.parse_qs(urlparse(self.path).query)
            try:
                limit = int(q.get("limit", ["100"])[0])
            except ValueError:
                limit = 100
            self._send_json(200, get_eq_history(limit))
            return
        if path == "/api/nodes":
            try:
                self._send_json(200, get_nodes())
            except Exception:
                self._send_json(502, {"ok": False, "error": "probe"})
            return
        if path == "/api/nodes/stats":
            with _nodes_lock:
                self._send_json(200, dict(_nodes_stat))
            return
        if path == "/api/prop":
            try:
                self._send_json(200, get_propagation())
            except Exception:
                self._send_json(502, {"ok": False, "error": "upstream", "bands": []})
            return
        if path == "/api/prop/stats":
            with _sp_lock:
                self._send_json(200, dict(_sp_stat))
            return
        if path == "/api/kiwi":
            try:
                self._send_json(200, get_kiwi())
            except Exception:
                self._send_json(502, {"ok": False, "error": "probe", "nodes": []})
            return
        if path == "/api/kiwi/stats":
            with _kiwi_lock:
                self._send_json(200, dict(_kiwi_stat))
            return
        if path == "/api/swfreq":
            try:
                self._send_json(200, get_swfreq())
            except Exception:
                self._send_json(502, {"ok": False, "beacons": [], "bands": [], "notes": []})
            return
        if path == "/api/swfreq/stats":
            with _swf_lock:
                self._send_json(200, dict(_swf_stat))
            return
        if path == "/api/domains":
            try:
                self._send_json(200, get_domains())
            except Exception:
                self._send_json(502, {"ok": False, "error": "upstream", "items": []})
            return
        if path == "/api/domains/stats":
            with _dom_lock:
                self._send_json(200, dict(_dom_stat))
            return
        if path == "/api/thermal":
            try:
                self._send_json(200, get_thermal())
            except Exception:
                self._send_json(502, {"ok": False, "available": False, "error": "thermal"})
            return
        if path == "/api/host":
            try:
                self._send_json(200, get_host())
            except Exception:
                self._send_json(502, {"ok": False, "error": "host"})
            return
        if path == "/api/host/stats":
            with _host_lock:
                self._send_json(200, dict(_host_stat))
            return
        if path == "/api/host/now":
            try:
                self._send_json(200, get_host_now())
            except Exception:
                self._send_json(502, {"ok": False, "current": None})
            return
        if path == "/api/host/history":
            q = urllib.parse.parse_qs(urlparse(self.path).query)
            try:
                limit = int(q.get("limit", ["0"])[0])
            except ValueError:
                limit = 0
            try:
                self._send_json(200, get_host_history(limit))
            except Exception:
                self._send_json(502, {"ok": False, "entries": []})
            return
        if path == "/api/music":
            q = urllib.parse.parse_qs(urlparse(self.path).query)
            search = q.get("q", [""])[0].strip() or None
            try:
                self._send_json(200, get_music(search))
            except Exception:
                self._send_json(502, {"ok": False, "error": "upstream", "tracks": []})
            return
        if path == "/api/radio/stream":
            self._handle_radio_stream(q)
            return
        if path == "/api/radio":
            self._send_json(200, get_radio())
            return
        if path == "/api/hitokoto":
            try:
                self._send_json(200, get_hitokoto())
            except Exception:
                self._send_json(502, {"ok": False, "error": "upstream"})
            return
        if path == "/api/hitokoto/stats":
            with _hk_lock:
                self._send_json(200, dict(_hk_stat))
            return
        if path == "/api/geo":
            q = urllib.parse.parse_qs(urlparse(self.path).query)
            ip = q.get("ip", [""])[0].strip() or self._client_ip()
            try:
                self._send_json(200, get_geo(ip))
            except Exception:
                self._send_json(502, {"ok": False, "error": "upstream"})
            return
        if path == "/api/geo/stats":
            with _geo_lock:
                self._send_json(200, dict(_geo_stat))
            return
        if path == "/api/access-log":
            ok, _ = self._mt_auth(q)
            if not ok:
                self._send_json(403, {"ok": False, "error": "forbidden"})
                return
            q = urllib.parse.parse_qs(urlparse(self.path).query)
            try:
                limit = int(q.get("lines", ["50"])[0])
            except ValueError:
                limit = 50
            limit = max(1, min(limit, 100))
            total, entries = _read_access_log(limit)
            self._send_json(200, {"ok": True, "total": total, "entries": entries})
            return
        if path == "/api/indexnow/status":
            with _in_lock:
                self._send_json(200, {"ok": True, "last": dict(_in_last), "urls": len(IN_URLS)})
            return
        if path == "/api/bing/status":
            with _bing_lock:
                self._send_json(200, {"ok": True, "last": dict(_bing_last), "urls": len(IN_URLS), "configured": bool(BING_API_KEY)})
            return
        if path == "/api/indexnow":
            q = urllib.parse.parse_qs(urlparse(self.path).query)
            tok = q.get("token", [""])[0]
            if tok != IN_TRIGGER_TOKEN:
                self._send_json(403, {"ok": False, "error": "forbidden"})
                return
            res = indexnow_submit()
            with _in_lock:
                _in_last.update({"ts": time.time(), **res})
            self._send_json(200 if res.get("ok") else 502, res)
            return
        if path == "/favicon.ico":
            self.send_response(204)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        # IndexNow key 验证文件：keyLocation 指向的 <IN_KEY>.txt，由后端返回 key 文本，不落地文件
        if IN_KEY and path == "/%s.txt" % IN_KEY:
            self._send(200, IN_KEY.encode("utf-8"), "text/plain; charset=utf-8",
                       cache="public, max-age=300")
            return
        if path in ("/", "/index.html") or path in PAGE_ALIAS:
            target = os.path.join(BASE_DIR, PAGE_ALIAS.get(path, "index.html"))
        else:
            rel = path.lstrip("/")
            target = os.path.normpath(os.path.join(BASE_DIR, rel))
            if target != BASE_DIR and not target.startswith(BASE_DIR + os.sep):
                self._send(403, b"forbidden", "text/plain; charset=utf-8")
                return
        if not _is_public_static(target):
            self._send(404, b"not found", "text/plain; charset=utf-8")
            return
        if os.path.isdir(target):
            target = os.path.join(target, "index.html")
        if not os.path.isfile(target):
            self._send(404, b"not found", "text/plain; charset=utf-8")
            return
        ctype = mimetypes.guess_type(target)[0] or "application/octet-stream"
        if ctype.startswith(("text/", "image/svg")) or "html" in ctype:
            ctype += "; charset=utf-8"
        ext = os.path.splitext(target)[1].lower()
        if ext in (".html", ".htm"):
            cache = "public, max-age=60"
        elif os.path.basename(target) in ("robots.txt", "sitemap.xml"):
            cache = "public, max-age=300"
        elif ext in (".xml", ".txt", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".woff", ".woff2", ".ttf", ".otf"):
            cache = "public, max-age=86400"
        else:
            cache = "public, max-age=300"
        try:
            with open(target, "rb") as f:
                body = f.read()
            if ctype.startswith("text/html") and (path in SEO_META or path == "/index.html"):
                text = _apply_seo(path, body.decode("utf-8"))
                text = _inject_bookmarks(text, _load_site())
                body = text.encode("utf-8")
            self._send(200, body, ctype, cache=cache)
        except OSError:
            self._send(500, b"read error", "text/plain; charset=utf-8")

    def _handle_ai_chat(self):
        data = self._read_json()
        if data is None:
            self._send_json(400, {"ok": False, "error": "bad json"})
            return
        # 后台会话直接放行；未登录则要求前台 AI 模块开关已开启
        if not self._session_valid():
            _site = _load_site()
            if not bool(_site.get("modules", {}).get("ai", False)):
                self._send_json(403, {"ok": False, "error": "ai_closed"})
                return
        res = _ai_upstream_chat(data)
        if res.get("ok"):
            code = 200
        elif res.get("error") == "ai_not_configured":
            code = 503
        else:
            code = 502
        self._send_json(code, res)

    def _handle_login(self):
        ip = self._client_ip()
        now = time.time()
        with _admin_lock:
            fail = _fail.get(ip)
            if fail and fail["until"] > now:
                self._send_json(429, {"ok": False, "error": "失败次数过多，请稍后再试"})
                return
        try:
            length = int(self.headers.get("Content-Length", "0") or 0)
            raw = self.rfile.read(length) if length else b"{}"
            if self.headers.get("Content-Type", "").startswith("application/x-www-form-urlencoded"):
                form = urllib.parse.parse_qs(raw.decode("utf-8"))
                user = form.get("username", [""])[0]
                pwd = form.get("password", [""])[0]
            else:
                data = json.loads(raw.decode("utf-8") or "{}")
                user = str(data.get("username", ""))
                pwd = str(data.get("password", ""))
        except Exception:
            self._send_json(400, {"ok": False, "error": "bad request"})
            return
        admin = _load_admin()
        ok_user = secrets.compare_digest(user, str(admin.get("username", "")))
        ok_pwd = secrets.compare_digest(pwd, str(admin.get("password", "")))
        if not (ok_user and ok_pwd):
            with _admin_lock:
                f = _fail.setdefault(ip, {"n": 0, "until": 0})
                f["n"] += 1
                if f["n"] >= _FAIL_MAX:
                    f["until"] = now + _FAIL_LOCK
                    f["n"] = 0
            _admin_log("login-fail", "ip=%s user=%s" % (ip, user))
            self._send_json(401, {"ok": False, "error": "账号或密码错误"})
            return
        with _admin_lock:
            _fail.pop(ip, None)
        sid = self._issue_session()
        _admin_log("login-ok", "ip=%s" % ip)
        self._send_json(200, {"ok": True, "redirect": "/admin/maintain"},
                        extra=[("Set-Cookie", _session_cookie(sid))])

    def _read_json(self):
        try:
            length = int(self.headers.get("Content-Length", "0") or 0)
            raw = self.rfile.read(length) if length else b"{}"
            return json.loads(raw.decode("utf-8") or "{}")
        except Exception:
            return None

    def do_POST(self):
        path = urlparse(self.path).path
        q = urllib.parse.parse_qs(urlparse(self.path).query)
        if not self._is_admin_path(path) and self._rate_limited(self._client_ip()):
            self._send_json(429, {"ok": False, "error": "请求过于频繁，请稍后再试"},
                            extra=[("Retry-After", "30")])
            return
        if path == "/api/ai/chat":
            self._handle_ai_chat()
            return
        if path == "/admin/login":
            self._handle_login()
            return
        if path == "/admin/logout":
            self._drop_session()
            self._send_json(200, {"ok": True}, extra=[("Set-Cookie", _clear_cookie())])
            return
        ok, conf = self._mt_auth(q)
        if not ok:
            self._send_json(403, {"ok": False, "error": "forbidden"})
            return

        if path == "/api/admin/maintain":
            data = self._read_json()
            if data is None:
                self._send_json(400, {"ok": False, "error": "bad json"})
                return
            wins = []
            for w in data.get("windows", []) or []:
                if not isinstance(w, dict):
                    continue
                st, en = _parse_bj_dt(w.get("start")), _parse_bj_dt(w.get("end"))
                if not st or not en or st >= en:
                    continue
                wins.append({
                    "id": str(w.get("id") or secrets.token_hex(6)),
                    "start": w["start"].strip(), "end": w["end"].strip(),
                    "enabled": bool(w.get("enabled", True)),
                })
            conf["enabled"] = bool(data.get("enabled", False))
            conf["windows"] = wins
            with _mt_lock:
                _save_mt_conf(conf)
            _admin_log("maintain-save", "ip=%s" % self._client_ip())
            self._send_json(200, {"ok": True, "active": _mt_active(conf), "conf": conf})
            return

        if path == "/api/admin/site":
            data = self._read_json()
            if data is None:
                self._send_json(400, {"ok": False, "error": "bad json"})
                return
            clean = _clean_site(data)
            with _site_lock:
                _save_site(clean)
            _admin_log("site-save", "ip=%s groups=%d" % (self._client_ip(), len(clean["groups"])))
            self._send_json(200, {"ok": True, "site": clean})
            return

        if path == "/api/admin/account":
            data = self._read_json()
            if data is None:
                self._send_json(400, {"ok": False, "error": "bad json"})
                return
            admin = _load_admin()
            old = str(data.get("old_password", ""))
            if not secrets.compare_digest(old, str(admin.get("password", ""))):
                self._send_json(401, {"ok": False, "error": "旧密码不正确"})
                return
            new_user = str(data.get("username", "")).strip()
            new_pass = str(data.get("password", ""))
            global ADMIN_USER, ADMIN_PASS
            if new_user:
                ADMIN_USER = new_user
                _env_set("ADMIN_USER", new_user)
            if new_pass:
                ADMIN_PASS = new_pass
                _env_set("ADMIN_PASS", new_pass)
            _admin_log("account-change", "ip=%s user=%s" % (self._client_ip(), ADMIN_USER))
            self._send_json(200, {"ok": True, "username": ADMIN_USER})
            return

        if path == "/api/admin/ai":
            data = self._read_json()
            if data is None:
                self._send_json(400, {"ok": False, "error": "bad json"})
                return
            global AI_ENABLED, AI_BASE_URL, AI_API_KEY, AI_MODEL, AI_TIMEOUT
            base_url = str(data.get("base_url", "")).strip().rstrip("/")
            model = str(data.get("model", "")).strip()
            new_key = str(data.get("api_key", "")).strip()
            try:
                timeout = float(data.get("timeout", AI_TIMEOUT))
            except (TypeError, ValueError):
                timeout = AI_TIMEOUT
            timeout = min(max(timeout, 5), 120)
            if base_url:
                AI_BASE_URL = base_url
                _env_set("AI_BASE_URL", base_url)
            if new_key:
                AI_API_KEY = new_key
                _env_set("AI_API_KEY", new_key)
            if model:
                AI_MODEL = model
                _env_set("AI_MODEL", model)
            AI_TIMEOUT = timeout
            _env_set("AI_TIMEOUT", str(int(timeout)) if timeout == int(timeout) else str(timeout))
            AI_ENABLED = 1
            _env_set("AI_ENABLED", "1")
            _admin_log("ai-config", "ip=%s model=%s" % (self._client_ip(), AI_MODEL))
            self._send_json(200, {"ok": True, **_ai_summary()})
            return

        if path == "/api/admin/ai/test":
            t0 = time.time()
            res = _ai_upstream_chat({"message": "你好，用一句话介绍你自己。"})
            res["ms"] = round((time.time() - t0) * 1000)
            self._send_json(200 if res.get("ok") else 502, res)
            return

        if path == "/api/admin/indexnow":
            res = indexnow_submit()
            with _in_lock:
                _in_last.update({"ts": time.time(), **res})
            _admin_log("indexnow", "ip=%s ok=%s" % (self._client_ip(), res.get("ok")))
            self._send_json(200 if res.get("ok") else 502, res)
            return

        if path == "/api/admin/bing/submit":
            res = bing_submit()
            with _bing_lock:
                _bing_last.update({"ts": time.time(), **res})
            _admin_log("bing-submit", "ip=%s ok=%s" % (self._client_ip(), res.get("ok")))
            self._send_json(200 if res.get("ok") else 502, res)
            return

        if path == "/api/admin/bing/overview":
            self._send_json(200, bing_overview())
            return

        if path == "/api/admin/bing/submit-feed":
            data = self._read_json() or {}
            feed_url = str(data.get("feedUrl") or (BING_SITE + "/sitemap.xml"))
            res = bing_submit_feed(feed_url)
            _admin_log("bing-feed", "ip=%s ok=%s url=%s" % (self._client_ip(), res.get("ok"), feed_url))
            self._send_json(200 if res.get("ok") else 502, res)
            return

        if path == "/api/admin/prewarm":
            data = self._read_json()
            if data is not None and "enabled" in data:
                enabled = bool(data.get("enabled"))
                conf = _load_prewarm_conf()
                conf["enabled"] = enabled
                with _pw_lock:
                    _save_prewarm_conf(conf)
                    _pw_state["enabled"] = enabled
                _admin_log("prewarm-set", "ip=%s enabled=%s" % (self._client_ip(), enabled))
            self._send_json(200, {"ok": True, "status": _prewarm_status()})
            return

        if path == "/api/admin/prewarm/run":
            def _run_pw():
                try:
                    _prewarm_once()
                except Exception:
                    import traceback
                    traceback.print_exc()
            threading.Thread(target=_run_pw, daemon=True).start()
            self._send_json(200, {"ok": True, "started": True})
            return

        self._send_json(404, {"ok": False, "error": "not found"})


def _render_login_page():
    """后台登录页（粉色风格，纯内联，无外部依赖）。"""
    page = """<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="description" content="凌霄中枢维护后台登录入口，需账号密码鉴权后访问。">
<title>登录 · 维护后台</title><style>
*{box-sizing:border-box;margin:0;padding:0}
body{background:linear-gradient(160deg,#ffe6f0,#ffd9e8,#ffeef5);color:#4a2535;
  font-family:system-ui,-apple-system,"PingFang SC","Microsoft YaHei",sans-serif;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px}
.card{background:#fff;border:1px solid #f6d3e2;border-radius:18px;padding:26px 22px;width:100%;max-width:360px;box-shadow:0 10px 30px rgba(224,75,143,.12)}
h1{font-size:20px;margin-bottom:6px;text-align:center}
.logo-img{display:block;width:96px;height:96px;border-radius:50%;object-fit:cover;
  margin:0 auto 12px;border:2px solid #f6d3e2;box-shadow:0 6px 18px rgba(224,75,143,.18)}
.note{font-size:12px;color:#9a6678;text-align:center;margin-bottom:18px}
input{width:100%;background:#fff7fa;border:1px solid #f6d3e2;border-radius:11px;padding:11px 12px;font-size:14px;color:#4a2535;margin-bottom:12px}
button{width:100%;background:#e04b8f;color:#fff;border:0;border-radius:11px;padding:12px;font-size:15px;cursor:pointer;touch-action:manipulation;-webkit-tap-highlight-color:transparent}
button:disabled{opacity:.6;cursor:default}
.msg{font-size:13px;color:#e04b8f;text-align:center;min-height:18px;margin-top:10px}
</style></head><body>
<div class="card">
  <img class="logo-img" src="/admin-logo.png" alt="凌霄中枢">
  <h1>🔐 维护后台</h1>
  <h2 class="note">请输入账号密码登录</h2>
  <form id="f">
    <input type="text" id="username" placeholder="账号" autocomplete="username" autofocus>
    <input type="password" id="password" placeholder="密码" autocomplete="current-password">
    <button type="submit" id="btn">登录</button>
  </form>
  <div class="msg" id="msg"></div>
</div>
<script>
const form=document.getElementById("f"),btn=document.getElementById("btn"),msg=document.getElementById("msg");
let busy=false;
form.onsubmit=async(e)=>{
  e.preventDefault();
  if(busy)return;
  const username=document.getElementById("username").value.trim();
  const password=document.getElementById("password").value;
  if(!username||!password){msg.textContent="请输入账号和密码";return;}
  busy=true;btn.disabled=true;btn.textContent="登录中…";msg.textContent="";
  try{
    const r=await fetch("/admin/login",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({username,password})});
    let d={};
    try{d=await r.json();}catch(_){}
    if(d.ok){location.href=d.redirect||"/admin/maintain";}
    else{msg.textContent=d.error||("登录失败（"+r.status+"）");busy=false;btn.disabled=false;btn.textContent="登录";}
  }catch(err){msg.textContent="网络异常，请重试";busy=false;btn.disabled=false;btn.textContent="登录";}
};
</script>
</body></html>"""
    return page


def _render_admin_page(conf):
    """后台管理页：链接 / 外观 / 统计 / 运维 / 维护 多 Tab（配色随站点主题）。"""
    site = _load_site()
    _t = site.get("theme", "pink")
    if _t not in ("pink", "dark", "red"):
        _t = "pink"
    body_cls = "" if _t == "pink" else "theme-" + _t
    page = """<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="description" content="凌霄中枢站点后台管理面板，仅限授权管理员登录后使用。">
<title>后台 · 凌霄中枢</title><style>
*{box-sizing:border-box;margin:0;padding:0}
:root{
  --bg-grad:linear-gradient(160deg,#ffe6f0,#ffd9e8,#ffeef5);
  --panel:#fff; --panel2:#fff7fa; --line:#f6d3e2;
  --txt:#4a2535; --sub:#9a6678; --acc:#e04b8f; --acc-dim:#fde7ef;
}
body.theme-dark{
  --bg-grad:linear-gradient(160deg,#16181d,#1d2128,#20242c);
  --panel:#22262e; --panel2:#2c313b; --line:#3a404c;
  --txt:#eceff4; --sub:#9aa4b2; --acc:#7aa2f7; --acc-dim:rgba(122,162,247,.16);
}
body.theme-red{
  --bg-grad:linear-gradient(160deg,#4a1414,#5c1b1b,#6e2424);
  --panel:#4a1818; --panel2:#5a2020; --line:#6e2c2c;
  --txt:#fdeeee; --sub:#d9a3a3; --acc:#ff5147; --acc-dim:rgba(255,81,71,.20);
}
body{background:var(--bg-grad);color:var(--txt);font-family:system-ui,-apple-system,"PingFang SC","Microsoft YaHei",sans-serif;min-height:100vh;padding:24px 16px}
.wrap{max-width:720px;margin:0 auto}
button{touch-action:manipulation;-webkit-tap-highlight-color:transparent}
button:disabled{opacity:.55;cursor:default}
h1{font-size:21px;margin-bottom:4px}
.note{font-size:12px;color:var(--sub);margin-bottom:14px;line-height:1.7}
.admin-head{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:4px}
.admin-head h1{margin:0}
.admin-logo{width:46px;height:46px;border-radius:50%;object-fit:cover;border:2px solid var(--line);flex:none}
.tabs{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:16px}
.tabs button{background:var(--panel);border:1px solid var(--line);color:var(--sub);border-radius:11px;padding:8px 13px;font-size:13px;cursor:pointer}
.tabs button.on{background:var(--acc);color:#fff;border-color:var(--acc)}
.card{background:var(--panel);border:1px solid var(--line);border-radius:16px;padding:16px;margin-bottom:14px}
.tab{display:none}
.tab.on{display:block}
.badge{padding:3px 10px;border-radius:8px;font-size:12px;font-weight:700}
.on-b{background:var(--acc-dim);color:var(--acc)}.off-b{background:var(--panel2);color:var(--sub)}
label.row{display:flex;align-items:center;gap:10px;font-size:14px;margin:10px 0}
input,select,textarea{background:var(--panel2);border:1px solid var(--line);border-radius:9px;padding:8px 10px;font-size:13px;color:var(--txt);font-family:inherit}
textarea{width:100%;resize:vertical}
#ap-theme{flex:1;min-width:160px}
button.act{background:var(--acc);color:#fff;border:0;border-radius:11px;padding:10px 16px;font-size:14px;cursor:pointer}
button.add{background:var(--panel);border:1px solid var(--acc);color:var(--acc);border-radius:10px;padding:7px 12px;font-size:12.5px;cursor:pointer;margin-top:8px}
button.mini{flex:none;width:28px;height:28px;border:0;border-radius:8px;background:var(--acc-dim);color:var(--acc);font-size:15px;cursor:pointer}
button.ghost{background:var(--panel);border:1px solid var(--acc);color:var(--acc);border-radius:11px;padding:10px 16px;font-size:14px;cursor:pointer;text-decoration:none;display:inline-flex;align-items:center}
.bar{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin-top:12px}
.msg{font-size:13px;margin-top:10px;min-height:18px;color:var(--acc)}
.empty{color:var(--sub);font-size:13px;padding:12px 0}
.grp{border:1px dashed var(--line);border-radius:13px;padding:12px;margin-bottom:12px}
.grp-head{display:flex;gap:8px;align-items:center;margin-bottom:10px;flex-wrap:wrap}
.g-icon{width:46px}.g-title{flex:1;min-width:120px}
.lnk{display:flex;gap:6px;align-items:center;flex-wrap:wrap;padding:7px 0;border-top:1px dashed var(--line)}
.l-icon{width:46px}.l-name{flex:1;min-width:110px}.l-url{flex:1;min-width:150px}.l-desc{flex:1;min-width:120px}
.chk{font-size:12px;color:var(--sub);display:flex;align-items:center;gap:4px}
.l-status{flex:none;font-size:11.5px;font-weight:700;padding:3px 9px;border-radius:7px;min-width:96px;text-align:center}
.l-status.ok{background:rgba(31,157,85,.18);color:#35c26f}
.l-status.bad{background:rgba(217,67,58,.18);color:#ff6b62}
.l-status.idle{background:var(--panel2);color:var(--sub)}
.stat-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(140px,1fr));gap:12px;margin-bottom:12px}
.stat{background:var(--panel2);border-radius:12px;padding:12px}
.stat b{font-size:20px;display:block}.stat span{font-size:12px;color:var(--sub)}
table{width:100%;border-collapse:collapse;font-size:12.5px}
td,th{padding:6px 8px;border-bottom:1px solid var(--line);text-align:left}
.log{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:12px;color:var(--sub);white-space:pre-wrap}
.win{display:flex;align-items:center;gap:8px;flex-wrap:wrap;padding:10px 0;border-bottom:1px dashed var(--line)}
.win input[data-f=start],.win input[data-f=end]{width:150px}
</style></head><body class="__BODY_CLS__"><div class="wrap">
<div class="admin-head">
  <h1>🛠️ 站点后台</h1>
  <img class="admin-logo" src="/admin-logo.png" alt="凌霄中枢">
</div>
<h2 class="note">登录会话 12 小时有效；改动保存后即时生效。</h2>
<nav class="tabs">
  <button data-t="links" class="on">🔗 链接</button>
  <button data-t="appearance">🎨 外观</button>
  <button data-t="stats">📊 统计</button>
  <button data-t="ai">🤖 AI 助手</button>
  <button data-t="ops">🔧 运维</button>
  <button data-t="maintain">🛠️ 维护</button>
</nav>

<section id="t-links" class="tab on">
  <div class="card"><div id="links-box"></div>
  <button class="add" id="add-group">+ 加分组</button>
  <div class="bar"><button class="act" id="save-links">保存链接配置</button>
  <button class="ghost" id="check-links">检测链接可用性</button></div></div>
</section>

<section id="t-appearance" class="tab">
  <div class="card">
    <label class="row">站点标题 <input id="ap-title" style="flex:1"></label>
    <label class="row">副标题 <input id="ap-subtitle" style="flex:1"></label>
    <label class="row">公告横幅 <textarea id="ap-announcement" rows="2" placeholder="留空则不显示公告"></textarea></label>
    <label class="row">弹窗公告
      <label class="chk"><input type="checkbox" id="ap-popup-enabled"> 打开页面时弹出公告弹窗</label>
    </label>
    <label class="row">弹窗标题 <input id="ap-popup-title" style="flex:1" placeholder="如：公告 / 通知"></label>
    <label class="row">弹窗正文 <textarea id="ap-popup-text" rows="3" placeholder="支持换行；留空则不弹"></textarea></label>
    <label class="row">关闭后 N 天内不再弹 <input id="ap-popup-days" type="number" min="0" max="30" step="1" style="width:90px"></label>
    <label class="row">页脚说明 <textarea id="ap-footer" rows="2"></textarea></label>
    <label class="row">主题皮肤
      <select id="ap-theme"></select>
    </label>
    <label class="row">模块开关
      <label class="chk"><input type="checkbox" id="ap-mod-weather"> 天气</label>
      <label class="chk"><input type="checkbox" id="ap-mod-music"> 音乐</label>
      <label class="chk"><input type="checkbox" id="ap-mod-radio"> 电台直播流</label>
      <label class="chk"><input type="checkbox" id="ap-mod-eq"> 地震目录</label>
      <label class="chk"><input type="checkbox" id="ap-mod-nodes"> 节点状态</label>
      <label class="chk"><input type="checkbox" id="ap-mod-prop"> 短波传播</label>
      <label class="chk"><input type="checkbox" id="ap-mod-domains"> 到期看板</label>
      <label class="chk"><input type="checkbox" id="ap-mod-thermal"> 服务器温度</label>
      <label class="chk"><input type="checkbox" id="ap-mod-host"> 整机负载</label>
      <label class="chk"><input type="checkbox" id="ap-mod-hitokoto"> 一言每日一句</label>
      <label class="chk"><input type="checkbox" id="ap-mod-geo"> IP 归属地查询</label>
      <label class="chk"><input type="checkbox" id="ap-mod-typhoon"> 台风活动</label>
      <label class="chk"><input type="checkbox" id="ap-mod-globalcyclone"> 全球台风</label>
      <label class="chk"><input type="checkbox" id="ap-mod-xwob"> Xweather 观测</label>
      <label class="chk"><input type="checkbox" id="ap-mod-xwfc"> Xweather 预报</label>
      <label class="chk"><input type="checkbox" id="ap-mod-xwair"> Xweather 空气</label>
      <label class="chk"><input type="checkbox" id="ap-mod-xwlt"> 全球雷电</label>
      <label class="chk"><input type="checkbox" id="ap-mod-sanya"> 三亚天气海况</label>
      <label class="chk"><input type="checkbox" id="ap-mod-swfreq"> 短波频率表</label>
      <label class="chk"><input type="checkbox" id="ap-mod-translate"> 站内翻译（中英互译）</label>
      <label class="chk"><input type="checkbox" id="ap-mod-ai"> 前台 AI 助手卡片</label>
    </label>
    <div class="bar"><button class="act" id="save-appearance">保存外观</button></div>
  </div>
</section>

<section id="t-stats" class="tab">
  <div class="card" id="stats-box"><div class="empty">加载中…</div></div>
</section>

<section id="t-ai" class="tab">
  <div class="card">
    <b>接入配置</b>
    <div class="note" id="ai-cfg-status">加载中…</div>
    <label class="row">接口端点
      <input id="ai-base-url" style="flex:1" placeholder="https://api.example.com（不含 /chat/completions）" autocomplete="off">
    </label>
    <label class="row">API 密钥
      <input id="ai-api-key" type="password" style="flex:1" placeholder="留空保持原密钥不变" autocomplete="off">
    </label>
    <label class="row">模型名
      <input id="ai-model" style="flex:1" placeholder="如 bailu-2.9-preview / deepseek-chat" autocomplete="off">
    </label>
    <label class="row">超时（秒）
      <input id="ai-timeout" type="number" min="5" max="120" style="flex:1" value="30">
    </label>
    <div class="bar">
      <button class="act" id="ai-save">保存配置</button>
      <button class="ghost" id="ai-test">测试连接</button>
    </div>
  </div>
  <div class="card">
    <div class="note" id="ai-status">连接中…</div>
    <div id="ai-log" style="display:flex;flex-direction:column;gap:10px;margin:12px 0;max-height:320px;overflow-y:auto">
      <div class="empty">在这里直接向 AI 助手提问；登录后台会话免鉴权。前台主页是否展示 AI 卡片，由「外观 → 前台 AI 助手卡片」开关控制。</div>
    </div>
    <div class="bar">
      <input id="ai-input" style="flex:1" placeholder="输入问题，回车发送" autocomplete="off">
      <button class="act" id="ai-send">发送</button>
    </div>
  </div>
</section>

<section id="t-ops" class="tab">
  <div class="card">
    <b>修改账号</b>
    <label class="row">旧密码 <input type="password" id="op-old" style="flex:1"></label>
    <label class="row">新账号 <input id="op-user" style="flex:1"></label>
    <label class="row">新密码 <input type="password" id="op-pass" style="flex:1" placeholder="留空则不修改密码"></label>
    <div class="bar"><button class="act" id="save-account">保存账号</button></div>
  </div>
  <div class="card">
    <b>搜索引擎提交（IndexNow）</b>
    <div class="bar"><button class="ghost" id="btn-indexnow">立即提交</button>
    <a class="ghost" href="/api/admin/export" download="dashy-backup.json">⬇ 导出配置备份</a></div>
    <div class="msg" id="in-msg"></div>
  </div>
  <div class="card">
    <b>必应站长后台（Bing）</b>
    <div class="bar">
      <button class="ghost" id="btn-bing">提交 URL</button>
      <button class="ghost" id="btn-bing-feed">提交 Sitemap</button>
      <button class="ghost" id="btn-bing-refresh">刷新概览</button>
    </div>
    <div class="msg" id="bing-msg"></div>
    <div id="bing-overview" class="note" style="margin-top:10px"></div>
  </div>
  <div class="card">
    <b>🔥 上游缓存预热</b>
    <label class="row"><input type="checkbox" id="pw-enabled"> 启用后台自动预热（缓存将过期时主动刷新，避免访客冷启动）</label>
    <div class="bar">
      <button class="ghost" id="btn-pw-run">立即预热一轮</button>
      <span class="note" id="pw-last"></span>
    </div>
    <div id="pw-box" class="empty">加载中…</div>
    <div class="msg" id="pw-msg"></div>
  </div>
  <div class="card">
    <b>🖥️ 服务器资源明细（仅后台可见）</b>
    <div id="host-box" class="empty">加载中…</div>
  </div>
  <div class="card">
    <b>🌡️ 服务器温度（详细）</b>
    <div id="th-box" class="empty">加载中…</div>
  </div>
  <div class="card"><b>📋 访问日志（最近 50 条）</b><div id="access-logs" class="empty">加载中…</div></div>
  <div class="card"><b>操作日志</b><div class="log" id="op-logs">加载中…</div></div>
</section>

<section id="t-maintain" class="tab">
  <div class="card">
    <div class="status">当前状态：<span id="state" class="off-b">读取中…</span> <span id="clock" class="note"></span></div>
    <label class="row"><input type="checkbox" id="enabled"> 手动强制进入维护（不限时间）</label>
  </div>
  <div class="card"><b>定时维护窗口（北京时间）</b>
    <div id="wins"></div>
    <button class="add" id="add-win">+ 添加窗口</button>
  </div>
  <div class="bar"><button class="act" id="save-mt">保存维护配置</button>
  <button class="ghost" id="logout">退出登录</button></div>
</section>

<div class="msg" id="msg"></div>
</div>
<script>
function esc(s){return String(s==null?"":s).replace(/[&<>"']/g,m=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[m]));}
function msg(t){document.getElementById("msg").textContent=t;}

// 统一后台请求：会话失效跳登录；网络/解析异常抛出，由调用方提示，避免按钮静默无响应
async function apiFetch(url, opts){
  let r;
  try{ r=await fetch(url,opts); }
  catch(e){ throw new Error("网络超时，请重试"); }
  if(r.status===401||r.status===403){ location.href="/admin/maintain"; throw new Error("登录已失效"); }
  let data=null;
  const ct=r.headers.get("content-type")||"";
  if(ct.includes("application/json")){ try{data=await r.json();}catch(e){data=null;} }
  return {status:r.status, data};
}
// 提交期间禁用按钮，防止连点堆积；返回恢复函数
function busy(btn, onText){
  if(!btn) return function(){};
  const old=btn.textContent; btn.disabled=true; btn.textContent=onText||"提交中…";
  return function(){ btn.disabled=false; btn.textContent=old; };
}

document.querySelectorAll(".tabs button").forEach(b=>b.onclick=()=>{
  document.querySelectorAll(".tabs button").forEach(x=>x.classList.remove("on"));
  document.querySelectorAll(".tab").forEach(x=>x.classList.remove("on"));
  b.classList.add("on");
  document.getElementById("t-"+b.dataset.t).classList.add("on");
});

let SITE={title:"",subtitle:"",footer:"",announcement:"",popup:{enabled:false,title:"公告",text:"",days:7},theme:"pink",modules:{weather:true,music:true,radio:true,access:true},groups:[]};
let MT={enabled:false,windows:[]};
// ====== 主题配色库（200+ 浅/深色系，按色相生成）======
const HUE_NAMES=[[15,"绯红"],[45,"橙"],[70,"金黄"],[95,"黄绿"],[150,"绿"],[185,"青"],[215,"海蓝"],[260,"紫"],[300,"品红"],[330,"玫红"],[361,"绯红"]];
const PINK_NAMES=[[305,"粉紫"],[320,"梅粉"],[335,"玫粉"],[345,"樱花粉"],[355,"蜜桃粉"],[361,"草莓粉"]];
function hueName(h){for(const e of HUE_NAMES){if(h<e[0])return e[1];}return "绯红";}
function pinkName(h){for(const e of PINK_NAMES){if(h<e[0])return e[1];}return "草莓粉";}
const THEMES={};
function mkTheme(h,name,dark,s,l){
  if(!dark){
    return {name:name,dark:false,vars:{
      "--bg":`hsl(${h},${s}%,${l}%)`,"--panel":"#ffffff","--panel2":`hsl(${h},${Math.max(s-10,20)}%,${Math.max(l-3,80)}%)`,"--line":`hsl(${h},${Math.max(s-25,20)}%,${Math.max(l-8,78)}%)`,
      "--txt":`hsl(${h},30%,24%)`,"--sub":`hsl(${h},18%,48%)`,"--acc":`hsl(${h},72%,46%)`,"--acc-dim":`hsla(${h},72%,46%,.14)`,
      "--bg-grad":`linear-gradient(160deg, hsl(${h},${s}%,${l}%) 0%, hsl(${h},72%,88%) 48%, hsl(${h},70%,93%) 100%)`
    }};
  }
  return {name:name,dark:true,vars:{
    "--bg":`hsl(${h},32%,11%)`,"--panel":`hsl(${h},22%,18%)`,"--panel2":`hsl(${h},23%,23%)`,"--line":`hsl(${h},20%,29%)`,
    "--txt":`hsl(${h},22%,92%)`,"--sub":`hsl(${h},16%,66%)`,"--acc":`hsl(${h},72%,66%)`,"--acc-dim":`hsla(${h},72%,66%,.18)`,
    "--bg-grad":`linear-gradient(160deg, hsl(${h},32%,11%) 0%, hsl(${h},26%,17%) 48%, hsl(${h},24%,20%) 100%)`
  }};
}
(function(){
  for(let h=0;h<360;h+=3){
    THEMES[h+"-l"]=mkTheme(h,hueName(h)+"·浅色",false,70,96);
    THEMES[h+"-d"]=mkTheme(h,hueName(h)+"·深色",true);
  }
  for(let h=295;h<=355;h++){
    THEMES[h+"-l"]=mkTheme(h,pinkName(h)+"·浅色",false,70,96);
    THEMES[h+"-d"]=mkTheme(h,pinkName(h)+"·深色",true);
  }
  const PINK_PRESETS=[
    ["pk-sakura","樱花粉",340,80,93],
    ["pk-peach","蜜桃粉",350,78,92],
    ["pk-rose","玫瑰粉",335,70,90],
    ["pk-barbie","芭比粉",322,78,88],
    ["pk-bean","豆沙粉",355,42,86],
    ["pk-lotus","藕粉",340,32,88],
    ["pk-straw","草莓粉",345,82,90],
    ["pk-cream","奶油粉",330,50,94],
    ["pk-smoke","烟粉",350,28,87],
    ["pk-coral","珊瑚粉",12,72,90]
  ];
  for(const [id,nm,h,s,l] of PINK_PRESETS){
    THEMES[id+"-l"]=mkTheme(h,nm+"·浅色",false,s,l);
    THEMES[id+"-d"]=mkTheme(h,nm+"·深色",true);
  }
  THEMES.pink=THEMES["330-l"]; THEMES.dark=THEMES["222-d"]; THEMES.red=THEMES["0-l"];
})();
function resolveTheme(id){return THEMES[id]||THEMES.pink;}
function applyAdminTheme(t){
  const th=resolveTheme(t), b=document.body;
  b.classList.remove("theme-dark","theme-red");
  for(const k in th.vars) b.style.setProperty(k,th.vars[k]);
  if(th.dark) b.classList.add("theme-dark");
}

// ===== 链接管理 =====
function renderLinks(){
  const box=document.getElementById("links-box");
  box.innerHTML=SITE.groups.map((g,gi)=>
    '<div class="grp"><div class="grp-head">'+
      '<input class="g-icon" value="'+esc(g.icon)+'" data-g="icon" data-i="'+gi+'">'+
      '<input class="g-title" value="'+esc(g.title)+'" data-g="title" data-i="'+gi+'">'+
      '<button class="mini" data-g="del" data-i="'+gi+'" title="删除分组">×</button></div>'+
      '<div class="links">'+g.links.map((l,li)=>
        '<div class="lnk">'+
          '<input class="l-icon" value="'+esc(l.icon)+'" data-l="icon" data-g="'+gi+'" data-i="'+li+'">'+
          '<input class="l-name" value="'+esc(l.name)+'" data-l="name" data-g="'+gi+'" data-i="'+li+'">'+
          '<input class="l-url" value="'+esc(l.url)+'" data-l="url" data-g="'+gi+'" data-i="'+li+'">'+
          '<input class="l-desc" value="'+esc(l.desc)+'" data-l="desc" data-g="'+gi+'" data-i="'+li+'">'+
          '<label class="chk">隐藏 <input type="checkbox" data-l="hidden" data-g="'+gi+'" data-i="'+li+'"'+(l.hidden?"checked":"")+'></label>'+
          '<label class="chk">置顶 <input type="checkbox" data-l="pinned" data-g="'+gi+'" data-i="'+li+'"'+(l.pinned?"checked":"")+'></label>'+
          '<button class="mini" data-l="up" data-g="'+gi+'" data-i="'+li+'" title="上移">↑</button>'+
          '<button class="mini" data-l="down" data-g="'+gi+'" data-i="'+li+'" title="下移">↓</button>'+
          '<button class="mini" data-l="del" data-g="'+gi+'" data-i="'+li+'" title="删除">×</button>'+
          '<span class="l-status idle" data-l="status">未检测</span>'+
        '</div>').join("")+'</div>'+
      '<button class="add" data-g="addlink" data-i="'+gi+'">+ 加链接</button></div>'
  ).join("")||'<div class="empty">暂无分组</div>';
  bindLinks();
}
function bindLinks(){
  document.querySelectorAll("[data-g]").forEach(el=>{
    el.onclick=()=>{
      const gi=+el.dataset.i, act=el.dataset.g;
      if(act==="del"){SITE.groups.splice(gi,1);renderLinks();}
      else if(act==="addlink"){SITE.groups[gi].links.push({icon:"🔗",name:"",url:"",desc:"",hidden:false,pinned:false});renderLinks();}
    };
  });
  document.querySelectorAll(".g-icon,.g-title").forEach(el=>{
    const gi=+el.dataset.i;
    el.oninput=()=>{SITE.groups[gi][el.dataset.g]=el.value;};
  });
  document.querySelectorAll("[data-l]").forEach(el=>{
    const gi=+el.dataset.g, li=+el.dataset.i, f=el.dataset.l;
    if(f==="status")return;
    if(f==="up"){el.onclick=()=>{const a=SITE.groups[gi].links;if(li>0){[a[li-1],a[li]]=[a[li],a[li-1]];renderLinks();}};return;}
    if(f==="down"){el.onclick=()=>{const a=SITE.groups[gi].links;if(li<a.length-1){[a[li+1],a[li]]=[a[li],a[li+1]];renderLinks();}};return;}
    if(f==="del"){el.onclick=()=>{SITE.groups[gi].links.splice(li,1);renderLinks();};return;}
    const apply=()=>{const l=SITE.groups[gi].links[li];if(!l)return;l[f]=el.checked!==undefined?el.checked:el.value;};
    el.oninput=apply; el.onchange=apply;
  });
}
document.getElementById("add-group").onclick=()=>{SITE.groups.push({icon:"📁",title:"新分组",links:[]});renderLinks();};

async function saveLinks(ev){
  const restore=busy(ev&&ev.currentTarget);
  try{
    const {data}=await apiFetch("/api/admin/site",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(SITE)});
    if(data&&data.ok){SITE=data.site;renderLinks();msg("链接配置已保存");}else msg("保存失败："+((data&&data.error)||""));
  }catch(e){msg(e.message||"保存失败");}
  restore();
}
document.getElementById("save-links").onclick=saveLinks;

function renderProbe(results){
  let okN=0, allN=0;
  document.querySelectorAll(".lnk").forEach(row=>{
    const name=row.querySelector("[data-l=name]"); if(!name)return;
    const gi=+name.dataset.g, li=+name.dataset.i;
    const g=SITE.groups[gi]; if(!g)return; const l=g.links[li]; if(!l)return;
    const res=results[l.id]; const st=row.querySelector("[data-l=status]");
    if(!res){ if(st){st.className="l-status idle";st.textContent="无结果";} row.style.borderColor=""; return; }
    allN++;
    if(res.ok){
      okN++;
      if(st){st.className="l-status ok";st.textContent="✅在线 "+(res.code||"")+" · "+(res.ms||0)+"ms";}
      row.style.borderColor="#b7e6c8";
    }else{
      const info=res.code?("HTTP "+res.code):(res.error||"离线");
      if(st){st.className="l-status bad";st.textContent="❌离线 "+info;}
      row.style.borderColor="#f3b0b0";
    }
  });
  return [okN, allN];
}
document.getElementById("check-links").onclick=async(ev)=>{
  const restore=busy(ev&&ev.currentTarget,"检测中…");
  msg("正在检测…");
  try{
    await apiFetch("/api/admin/check-links?start=1");
    for(let i=0;i<25;i++){
      const {data:d}=await apiFetch("/api/admin/check-links");
      if(d&&d.ok && !d.busy && d.results && Object.keys(d.results).length){
        const [okN,allN]=renderProbe(d.results);
        msg("检测完成："+okN+" 在线 / "+(allN-okN)+" 离线（状态仅后台可见）");
        restore(); return;
      }
      await new Promise(x=>setTimeout(x,1500));
    }
    msg("检测超时，请稍后重试");
  }catch(e){msg(e.message||"检测失败");}
  restore();
};

// ===== 外观 =====
function fillThemeSelect(){
  const sel=document.getElementById("ap-theme");
  if(sel.options.length) return;
  sel.innerHTML=Object.keys(THEMES).filter(id=>THEMES[id]).map(id=>`<option value="${id}">${THEMES[id].name}</option>`).join("");
}
function fillAppearance(){
  document.getElementById("ap-title").value=SITE.title||"";
  document.getElementById("ap-subtitle").value=SITE.subtitle||"";
  document.getElementById("ap-announcement").value=SITE.announcement||"";
  document.getElementById("ap-footer").value=SITE.footer||"";
  const pop=SITE.popup||{enabled:false,title:"公告",text:"",days:7};
  document.getElementById("ap-popup-enabled").checked=!!pop.enabled;
  document.getElementById("ap-popup-title").value=pop.title||"";
  document.getElementById("ap-popup-text").value=pop.text||"";
  document.getElementById("ap-popup-days").value=(pop.days==null?7:pop.days);
  document.getElementById("ap-theme").value=SITE.theme||"pink";
  document.getElementById("ap-mod-weather").checked=!!SITE.modules.weather;
  document.getElementById("ap-mod-music").checked=!!SITE.modules.music;
  document.getElementById("ap-mod-radio").checked=!!SITE.modules.radio;
  document.getElementById("ap-mod-eq").checked=!!SITE.modules.earthquake;
  document.getElementById("ap-mod-nodes").checked=!!SITE.modules.nodes;
  document.getElementById("ap-mod-prop").checked=!!SITE.modules.propagation;
  document.getElementById("ap-mod-domains").checked=!!SITE.modules.domains;
  document.getElementById("ap-mod-thermal").checked=SITE.modules.thermal!==false;
  document.getElementById("ap-mod-host").checked=SITE.modules.host!==false;
  document.getElementById("ap-mod-hitokoto").checked=SITE.modules.hitokoto!==false;
  document.getElementById("ap-mod-geo").checked=SITE.modules.geo!==false;
  document.getElementById("ap-mod-typhoon").checked=SITE.modules.typhoon!==false;
  document.getElementById("ap-mod-globalcyclone").checked=SITE.modules.globalCyclone!==false;
  document.getElementById("ap-mod-xwob").checked=SITE.modules.xwOb!==false;
  document.getElementById("ap-mod-xwfc").checked=SITE.modules.xwFc!==false;
  document.getElementById("ap-mod-xwair").checked=SITE.modules.xwAir!==false;
  document.getElementById("ap-mod-xwlt").checked=SITE.modules.xwLt!==false;
  document.getElementById("ap-mod-sanya").checked=SITE.modules.sanya!==false;
  document.getElementById("ap-mod-swfreq").checked=SITE.modules.swfreq!==false;
  document.getElementById("ap-mod-translate").checked=!!SITE.modules.translate;
  document.getElementById("ap-mod-ai").checked=!!SITE.modules.ai;
}
async function saveAppearance(ev){
  const restore=busy(ev&&ev.currentTarget);
  SITE.title=document.getElementById("ap-title").value.trim();
  SITE.subtitle=document.getElementById("ap-subtitle").value.trim();
  SITE.announcement=document.getElementById("ap-announcement").value.trim();
  SITE.footer=document.getElementById("ap-footer").value.trim();
  let popDays=parseInt(document.getElementById("ap-popup-days").value,10);
  if(!Number.isFinite(popDays)) popDays=7;
  SITE.popup={enabled:document.getElementById("ap-popup-enabled").checked,
    title:document.getElementById("ap-popup-title").value.trim(),
    text:document.getElementById("ap-popup-text").value.trim(),
    days:popDays};
  SITE.theme=document.getElementById("ap-theme").value;
  SITE.modules={weather:document.getElementById("ap-mod-weather").checked,music:document.getElementById("ap-mod-music").checked,radio:document.getElementById("ap-mod-radio").checked,earthquake:document.getElementById("ap-mod-eq").checked,nodes:document.getElementById("ap-mod-nodes").checked,propagation:document.getElementById("ap-mod-prop").checked,domains:document.getElementById("ap-mod-domains").checked,thermal:document.getElementById("ap-mod-thermal").checked,host:document.getElementById("ap-mod-host").checked,hitokoto:document.getElementById("ap-mod-hitokoto").checked,geo:document.getElementById("ap-mod-geo").checked,typhoon:document.getElementById("ap-mod-typhoon").checked,globalCyclone:document.getElementById("ap-mod-globalcyclone").checked,xwOb:document.getElementById("ap-mod-xwob").checked,xwFc:document.getElementById("ap-mod-xwfc").checked,xwAir:document.getElementById("ap-mod-xwair").checked,xwLt:document.getElementById("ap-mod-xwlt").checked,sanya:document.getElementById("ap-mod-sanya").checked,swfreq:document.getElementById("ap-mod-swfreq").checked,translate:document.getElementById("ap-mod-translate").checked,ai:document.getElementById("ap-mod-ai").checked};
  try{
    const {data}=await apiFetch("/api/admin/site",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(SITE)});
    if(data&&data.ok){SITE=data.site;applyAdminTheme(SITE.theme);msg("外观已保存");}else msg("保存失败："+((data&&data.error)||""));
  }catch(e){msg(e.message||"保存失败");}
  restore();
}
document.getElementById("save-appearance").onclick=saveAppearance;

// ===== AI 助手 =====
const AI_LOG=document.getElementById("ai-log");
function aiBubble(role,text){
  const d=document.createElement("div");
  d.style.alignSelf=role==="user"?"flex-end":"flex-start";
  d.style.maxWidth="80%";
  d.style.padding="8px 12px";
  d.style.borderRadius="12px";
  d.style.background=role==="user"?"var(--acc)":"var(--panel2)";
  d.style.color=role==="user"?"#fff":"var(--txt)";
  d.style.whiteSpace="pre-wrap";
  d.style.wordBreak="break-word";
  d.textContent=text;
  AI_LOG.appendChild(d);
  AI_LOG.scrollTop=AI_LOG.scrollHeight;
}
function aiCfgStatusLine(d){
  if(!d) return "";
  const cfg=d.enabled?"已配置":"未配置";
  const key=d.key_set?("密钥 "+(d.key_tail||"已设置")):"未填密钥";
  return "上游："+cfg+" · 模型："+(d.model||"—")+" · "+key;
}
async function loadAiConfig(){
  const st=document.getElementById("ai-cfg-status");
  try{
    const {data}=await apiFetch("/api/admin/ai");
    if(data&&data.ok){
      document.getElementById("ai-base-url").value=data.base_url||"";
      document.getElementById("ai-model").value=data.model||"";
      document.getElementById("ai-timeout").value=data.timeout||30;
      document.getElementById("ai-api-key").value="";
      st.textContent=aiCfgStatusLine(data);
    }
  }catch(e){st.textContent="配置获取失败："+e.message;}
}
async function saveAiConfig(ev){
  const restore=busy(ev&&ev.currentTarget);
  const body={
    base_url:document.getElementById("ai-base-url").value.trim(),
    api_key:document.getElementById("ai-api-key").value.trim(),
    model:document.getElementById("ai-model").value.trim(),
    timeout:document.getElementById("ai-timeout").value
  };
  try{
    const {data}=await apiFetch("/api/admin/ai",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body)});
    if(data&&data.ok){
      document.getElementById("ai-api-key").value="";
      document.getElementById("ai-cfg-status").textContent=aiCfgStatusLine(data);
      msg("AI 配置已保存");
      loadAiStatus();
    }else msg("保存失败："+((data&&data.error)||""));
  }catch(e){msg(e.message||"保存失败");}
  restore();
}
async function testAi(ev){
  const restore=busy(ev&&ev.currentTarget);
  const st=document.getElementById("ai-cfg-status");
  try{
    const {data}=await apiFetch("/api/admin/ai/test",{method:"POST"});
    if(data&&data.ok){
      st.textContent="连接成功 · 耗时 "+(data.ms||"?")+" ms · 回复："+(String(data.reply||"").slice(0,40));
    }else{
      st.textContent="测试失败："+aiErrText(data);
    }
  }catch(e){st.textContent="测试失败："+e.message;}
  restore();
}
document.getElementById("ai-save").onclick=saveAiConfig;
document.getElementById("ai-test").onclick=testAi;
async function loadAiStatus(){
  const st=document.getElementById("ai-status");
  try{
    const {data}=await apiFetch("/api/ai/config");
    if(data&&data.ok){
      const cfg=data.enabled?"已配置":"未配置（未填写上游端点/密钥）";
      st.textContent="模型："+(data.model||"—")+" · 上游："+cfg+" · 前台卡片："+(data.public?"已开放":"未开放");
    }
  }catch(e){st.textContent="状态获取失败："+e.message;}
}
function aiErrText(d){
  const e=(d&&d.error)||"";
  const map={
    ai_not_configured:"AI 上游尚未配置，暂时无法回答",
    ai_closed:"前台 AI 助手未开放",
    empty_message:"消息内容为空",
    upstream_error:"上游 AI 服务异常"
  };
  if(map[e]) return map[e];
  const m=/^upstream_http_(\d+)$/.exec(e);
  if(m){
    const code=m[1];
    if(code==="401"||code==="403") return "上游密钥无效或无权限（HTTP "+code+"）";
    if(code==="429") return "上游限流或额度不足（HTTP 429）";
    return "上游返回错误（HTTP "+code+"）";
  }
  return (d&&d.detail)?String(d.detail):(e||"未知错误");
}
async function aiSend(){
  const inp=document.getElementById("ai-input");
  const q=inp.value.trim();
  if(!q) return;
  inp.value="";
  aiBubble("user",q);
  const btn=document.getElementById("ai-send");
  btn.disabled=true;
  try{
    const {data}=await apiFetch("/api/ai/chat",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({message:q})});
    if(data&&data.ok){aiBubble("ai",data.reply||"（无回复）");}
    else{aiBubble("ai",aiErrText(data));}
  }catch(e){aiBubble("ai","请求失败："+e.message);}
  btn.disabled=false;
}
document.getElementById("ai-send").onclick=aiSend;
document.getElementById("ai-input").addEventListener("keydown",e=>{if(e.key==="Enter")aiSend();});

// ===== 统计 =====
async function loadStats(){
  const box=document.getElementById("stats-box");
  try{
  const {data:d}=await apiFetch("/api/admin/stats");
  if(!d||!d.ok){box.innerHTML='<div class="empty">加载失败</div>';return;}
  const s=d.stats;
  const top=(s.top||[]).map(x=>'<tr><td>'+esc(x.path)+'</td><td>'+x.count+'</td></tr>').join("")||'<tr><td colspan="2" class="empty">暂无</td></tr>';
  const recent=(s.recent||[]).slice(0,10).map(e=>'<tr><td>'+esc(e.time)+'</td><td>'+esc(e.path)+'</td><td>'+esc(e.code)+'</td></tr>').join("");
  const w=s.weather||{}, m=s.music||{}, i=s.indexnow||{}, g=s.bing||{};
  const nd=s.nodes||{}, pp=s.propagation||{}, kw=s.kiwi||{}, dm=s.domains||{};
  box.innerHTML=
   '<div class="stat-grid">'+
    '<div class="stat"><b>'+s.pv+'</b><span>累计访问(PV)</span></div>'+
    '<div class="stat"><b>'+s.visitors+'</b><span>近期独立 IP</span></div>'+
    '<div class="stat"><b>'+(w.ok||0)+'/'+(w.calls||0)+'</b><span>天气成功/调用</span></div>'+
    '<div class="stat"><b>'+(m.ok||0)+'/'+(m.calls||0)+'</b><span>音乐成功/调用</span></div>'+
    '<div class="stat"><b>'+(nd.ok||0)+'/'+(nd.calls||0)+'</b><span>节点探测成功/调用</span></div>'+
    '<div class="stat"><b>'+(pp.ok||0)+'/'+(pp.calls||0)+'</b><span>传播数据成功/调用</span></div>'+
    '<div class="stat"><b>'+(kw.ok||0)+'/'+(kw.calls||0)+'</b><span>KiwiSDR 成功/调用</span></div>'+
    '<div class="stat"><b>'+(dm.ok||0)+'/'+(dm.calls||0)+'</b><span>到期查询成功/调用</span></div>'+
   '</div>'+
   '<b>热门路径</b><table><tr><th>路径</th><th>次数</th></tr>'+top+'</table>'+
   '<b style="display:block;margin-top:12px">最近访问</b><table><tr><th>时间</th><th>路径</th><th>状态</th></tr>'+recent+'</table>'+
   '<div class="note" style="margin-top:10px">IndexNow：'+(i.ok==null?"未提交":(i.ok?"已受理":"失败"))+' · '+(i.detail||"")+'</div>'+
   '<div class="note" style="margin-top:6px">Bing：'+(g.ok==null?"未提交":(g.ok?"已受理":"失败"))+' · '+(g.detail||"")+'</div>';
  }catch(e){ box.innerHTML='<div class="empty">加载失败：'+esc(e.message||"")+'</div>'; }
}

// ===== 运维 =====
async function saveAccount(ev){
  const restore=busy(ev&&ev.currentTarget);
  const body={old_password:document.getElementById("op-old").value,username:document.getElementById("op-user").value.trim(),password:document.getElementById("op-pass").value};
  try{
    const {data}=await apiFetch("/api/admin/account",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body)});
    msg(data&&data.ok?"账号已保存":("失败："+((data&&data.error)||"")));
    if(data&&data.ok){document.getElementById("op-old").value="";document.getElementById("op-pass").value="";}
  }catch(e){msg(e.message||"保存失败");}
  restore();
}
document.getElementById("save-account").onclick=saveAccount;

async function submitIndexNow(ev){
  const el=document.getElementById("in-msg"); const restore=busy(ev&&ev.currentTarget,"提交中…");
  el.textContent="提交中…";
  try{
    const {data}=await apiFetch("/api/admin/indexnow",{method:"POST"});
    el.textContent=data&&data.ok?("已受理，提交 "+(data.count||0)+" 条 URL"):("提交失败："+((data&&(data.detail||data.error))||""));
  }catch(e){el.textContent="提交失败："+(e.message||"");}
  restore();
}
document.getElementById("btn-indexnow").onclick=submitIndexNow;

async function submitBing(ev){
  const el=document.getElementById("bing-msg"); const restore=busy(ev&&ev.currentTarget,"提交中…");
  el.textContent="提交中…";
  try{
    const {data}=await apiFetch("/api/admin/bing/submit",{method:"POST"});
    el.textContent=data&&data.ok?("已受理，提交 "+(data.count||0)+" 条 URL"):("提交失败："+((data&&(data.detail||data.error||data.reason))||""));
  }catch(e){el.textContent="提交失败："+(e.message||"");}
  restore();
}
document.getElementById("btn-bing").onclick=submitBing;

async function loadBingOverview(){
  const box=document.getElementById("bing-overview"); if(!box) return;
  box.innerHTML="加载中…";
  try{
    const {data}=await apiFetch("/api/admin/bing/overview",{method:"POST"});
    const q=data.quota||{}, fd=data.feeds||{}, ul=(data.urls||{}).urls||[];
    let html="";
    if(q.ok===false){ html+="配额："+esc(q.detail||q.error||"取不到")+"<br>"; }
    else{ html+="配额：今日剩 "+(q.daily??"--")+" · 本月剩 "+(q.monthly??"--")+"<br>"; }
    if(fd.ok===false){ html+="Sitemap："+esc(fd.detail||"取不到")+"<br>"; }
    else if((fd.feeds||[]).length){
      fd.feeds.forEach(f=>{
        html+="Sitemap："+esc(f.url)+" · "+esc(f.status||"")+" · "+(f.url_count??0)+" 页 · 抓取 "+(f.last_crawled||"未抓取")+"<br>";
      });
    } else { html+="Sitemap：暂无<br>"; }
    if(ul.length){
      html+='<table style="margin-top:8px"><tr><th>URL</th><th>发现</th><th>最后抓取</th><th>大小</th></tr>';
      ul.forEach(u=>{
        const short=u.url.replace(location.origin,"")||u.url;
        html+='<tr><td>'+esc(short)+'</td><td>'+(u.discovery?esc(u.discovery):'未发现')+'</td><td>'+(u.last_crawled?esc(u.last_crawled):'—')+'</td><td>'+(u.size?u.size+' B':'—')+'</td></tr>';
      });
      html+="</table>";
    }
    box.innerHTML=html||"暂无数据";
  }catch(e){ box.innerHTML="概览加载失败："+esc(e.message||""); }
}

async function submitBingFeed(ev){
  const el=document.getElementById("bing-msg"); const restore=busy(ev&&ev.currentTarget,"提交中…");
  el.textContent="提交中…";
  try{
    const {data}=await apiFetch("/api/admin/bing/submit-feed",{method:"POST",headers:{"Content-Type":"application/json"},body:"{}"});
    el.textContent=data&&data.ok?("Sitemap 已提交"):("提交失败："+((data&&(data.detail||data.error))||""));
    if(data&&data.ok) loadBingOverview();
  }catch(e){el.textContent="提交失败："+(e.message||"");}
  restore();
}
document.getElementById("btn-bing-feed").onclick=submitBingFeed;
document.getElementById("btn-bing-refresh").onclick=loadBingOverview;

async function loadLogs(){
  try{
    const {data}=await apiFetch("/api/admin/logs");
    document.getElementById("op-logs").textContent=((data&&data.logs)||[]).join("\\n")||"暂无日志";
  }catch(e){document.getElementById("op-logs").textContent="日志加载失败";}
}

async function loadAccessLog(){
  const box=document.getElementById("access-logs");
  try{
    const {data}=await apiFetch("/api/access-log?lines=50");
    if(!data||!data.ok){box.innerHTML='<div class="empty">加载失败</div>';return;}
    const rows=(data.entries||[]).map(e=>
      '<tr><td>'+esc(e.time)+'</td><td>'+esc(e.ip)+'</td><td>'+esc(e.method)+'</td><td title="'+esc(e.ua||"")+'">'+esc(e.path)+'</td><td>'+esc(e.code)+'</td><td>'+esc(e.bytes)+'</td><td>'+esc(e.ms)+'</td></tr>'
    ).join("")||'<tr><td colspan="7" class="empty">暂无访问记录</td></tr>';
    box.innerHTML='<table><tr><th>时间</th><th>IP</th><th>方法</th><th>路径</th><th>状态</th><th>字节</th><th>耗时</th></tr>'+rows+'</table><div class="note">共 '+data.total+' 条 · 最近 '+(data.entries||[]).length+' 条</div>';
  }catch(e){box.innerHTML='<div class="empty">加载失败：'+esc(e.message||"")+'</div>';}
}

// ===== 服务器资源明细（后台） =====
async function loadHostAdmin(){
  const box=document.getElementById("host-box");
  try{
    const {data:d}=await apiFetch("/api/admin/host");
    if(!d||d.ok===false){ box.innerHTML='<div class="empty">整机指标不可用</div>'; return; }
    const load=d.load||{}, cpu=d.cpu||{}, mem=d.mem||{}, temp=d.temp||{};
    const rows=[];
    if(cpu.model) rows.push(["CPU 型号", esc(cpu.model), null]);
    if(cpu.cores!=null) rows.push(["逻辑线程", cpu.cores+" 线程", null]);
    if(cpu.usage!=null) rows.push(["CPU 占用", cpu.usage+"%（空闲 "+(cpu.idle==null?"—":cpu.idle+"%")+"）", null]);
    const over=cpu.cores!=null&&load.l1!=null&&load.l1>cpu.cores;
    const lc=over?"#d9433a":"var(--sub)";
    if(load.l1!=null) rows.push(["负载 1/5/15 分钟", load.l1+" / "+load.l5+" / "+load.l15+(over?"（过载）":""), lc]);
    if(mem) rows.push(["内存", (mem.used_mb==null?"—":mem.used_mb+" / "+mem.total_mb+" MB")+"（可用 "+(mem.avail_mb==null?"—":mem.avail_mb+" MB")+"，使用率 "+(mem.used_pct==null?"—":mem.used_pct+"%")+"）", mem.used_pct>=80?"#d9433a":"var(--sub)"]);
    if(temp.package!=null) rows.push(["CPU 封装温度", temp.package+" °C", thColorAdmin(temp.package)]);
    if(temp.max!=null) rows.push(["最高核心温度", temp.max+" °C", thColorAdmin(temp.max)]);
    box.innerHTML='<table><tr><th>项目</th><th>数值</th></tr>'+
      rows.map(r=>'<tr><td>'+esc(r[0])+'</td><td style="color:'+(r[2]||'var(--sub)')+';font-weight:700">'+r[1]+'</td></tr>').join("")+'</table>';
  }catch(e){ box.innerHTML='<div class="empty">明细加载失败：'+esc(e.message||"")+'</div>'; }
}

// ===== 服务器温度（详细） =====
function thColorAdmin(t){
  if(t==null) return "var(--sub)";
  if(t<45) return "#35c26f";
  if(t<60) return "#e08a3a";
  return "#d9433a";
}
async function loadThermalAdmin(){
  const box=document.getElementById("th-box");
  try{
    const {data}=await apiFetch("/api/thermal");
    if(!data||data.ok===false||!data.available){ box.innerHTML='<div class="empty">温度传感器不可用</div>'; return; }
    const c=data.cpu||{}, n=data.network||[];
    const rows=[["CPU 封装", c.package, null]];
    (c.cores||[]).forEach(x=>rows.push([x.label, x.temp, null]));
    n.forEach(x=>rows.push([x.label||"网卡", x.temp, x.crit]));
    box.innerHTML='<table><tr><th>探头</th><th>温度</th><th>临界线</th></tr>'+
      rows.map(r=>'<tr><td>'+esc(r[0])+'</td><td style="color:'+thColorAdmin(r[1])+';font-weight:700">'+(r[1]==null?"—":r[1]+" °C")+'</td><td>'+(r[2]==null?"—":r[2]+" °C")+'</td></tr>').join("")+'</table>';
  }catch(e){ box.innerHTML='<div class="empty">温度加载失败：'+esc(e.message||"")+'</div>'; }
}

// ===== 上游预热 =====
function fmtAge(age){
  if(age==null) return "无缓存";
  if(age<60) return age+" 秒前";
  return Math.floor(age/60)+" 分前";
}
function fmtRun(ts){
  if(!ts) return "尚未预热";
  const d=new Date(ts*1000), p=n=>String(n).padStart(2,"0");
  return p(d.getHours())+":"+p(d.getMinutes())+":"+p(d.getSeconds());
}
function renderPrewarm(st){
  document.getElementById("pw-enabled").checked=!!st.enabled;
  document.getElementById("pw-last").textContent=(st.running?"正在预热…":"上次预热 "+fmtRun(st.last_run));
  const box=document.getElementById("pw-box");
  if(!st.items||!st.items.length){box.innerHTML='<div class="empty">暂无数据</div>';return;}
  box.innerHTML='<table><tr><th>上游</th><th>状态</th><th>缓存年龄</th><th>上次结果</th></tr>'+
    st.items.map(it=>{
      let tag;
      if(!it.cached) tag='<span class="l-status idle">无缓存</span>';
      else if(it.fresh) tag='<span class="l-status ok">热</span>';
      else tag='<span class="l-status bad">凉</span>';
      let res;
      if(it.ok==null) res='<span class="l-status idle">—</span>';
      else if(it.ok) res='<span class="l-status ok">✅ '+esc(it.source||"ok")+'</span>';
      else res='<span class="l-status bad">❌ '+esc(it.err||"失败")+'</span>';
      return '<tr><td>'+esc(it.label)+'</td><td>'+tag+'</td><td>'+fmtAge(it.age)+' / '+it.ttl+'s</td><td>'+res+'</td></tr>';
    }).join("")+'</table>';
}
async function loadPrewarm(){
  try{
    const {data}=await apiFetch("/api/admin/prewarm");
    if(data&&data.ok) renderPrewarm(data.status);
  }catch(e){document.getElementById("pw-box").innerHTML='<div class="empty">加载失败：'+esc(e.message||"")+'</div>';}
}
document.getElementById("pw-enabled").onchange=async(ev)=>{
  const enabled=ev.currentTarget.checked;
  try{
    const {data}=await apiFetch("/api/admin/prewarm",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({enabled})});
    if(data&&data.ok){document.getElementById("pw-msg").textContent=enabled?"自动预热已开启":"自动预热已关闭";renderPrewarm(data.status);}
    else document.getElementById("pw-msg").textContent="保存失败";
  }catch(e){document.getElementById("pw-msg").textContent="保存失败："+e.message;}
};
document.getElementById("btn-pw-run").onclick=async(ev)=>{
  const restore=busy(ev&&ev.currentTarget,"预热中…");
  document.getElementById("pw-msg").textContent="已发起预热，后台执行中…";
  try{
    await apiFetch("/api/admin/prewarm/run",{method:"POST"});
    for(let i=0;i<12;i++){
      await new Promise(x=>setTimeout(x,1500));
      const {data}=await apiFetch("/api/admin/prewarm");
      if(data&&data.ok){renderPrewarm(data.status); if(!data.status.running){document.getElementById("pw-msg").textContent="预热完成";break;}}
    }
  }catch(e){document.getElementById("pw-msg").textContent="触发失败："+e.message;}
  restore();
};

// ===== 维护 =====
function renderMt(){
  document.getElementById("enabled").checked=MT.enabled;
  const box=document.getElementById("wins");
  box.innerHTML=MT.windows.length?MT.windows.map((w,i)=>
    '<div class="win"><label class="chk">启用 <input type="checkbox" data-f="enabled" data-i="'+i+'" '+(w.enabled?"checked":"")+'></label>'+
    '<input data-f="start" data-i="'+i+'" value="'+(w.start||"")+'" placeholder="2026-12-08 04:00">'+
    '<span>至</span><input data-f="end" data-i="'+i+'" value="'+(w.end||"")+'" placeholder="2026-12-08 04:30">'+
    '<button class="mini" data-f="del" data-i="'+i+'">×</button></div>').join("")
    :'<div class="empty">暂无定时窗口</div>';
  document.querySelectorAll('[data-f=del]').forEach(b=>b.onclick=()=>{MT.windows.splice(+b.dataset.i,1);renderMt();});
}
document.getElementById("add-win").onclick=()=>{MT.windows.push({start:"",end:"",enabled:true});renderMt();};
async function loadMt(){
  try{
    const {data}=await apiFetch("/api/admin/maintain");
    if(!data||!data.ok)return;
    MT=data.conf; document.getElementById("clock").textContent="服务器时间 "+data.server_time;
    document.getElementById("state").className=data.active?"badge on-b":"badge off-b";
    document.getElementById("state").textContent=data.active?"维护中":"正常";
    renderMt();
  }catch(e){}
}
async function saveMt(ev){
  const restore=busy(ev&&ev.currentTarget);
  document.querySelectorAll(".win").forEach(row=>{
    const i=+row.querySelector("[data-i]").dataset.i;
    if(MT.windows[i]){
      MT.windows[i].enabled=row.querySelector('[data-f=enabled]').checked;
      MT.windows[i].start=row.querySelector('[data-f=start]').value.trim();
      MT.windows[i].end=row.querySelector('[data-f=end]').value.trim();
    }
  });
  try{
    const {data}=await apiFetch("/api/admin/maintain",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(MT)});
    msg(data&&data.ok?("已保存"+(data.active?"（当前维护中）":"（当前正常）")):("失败："+((data&&data.error)||"")));
    if(data&&data.ok)loadMt();
  }catch(e){msg(e.message||"保存失败");}
  restore();
}
document.getElementById("save-mt").onclick=saveMt;
document.getElementById("logout").onclick=async()=>{try{await apiFetch("/admin/logout",{method:"POST"});}catch(e){}location.href="/admin/maintain";};

async function init(){
  try{
    const {data}=await apiFetch("/api/admin/site");
    if(data&&data.ok){SITE=data.site;}
  }catch(e){}
  applyAdminTheme(SITE.theme);
  fillThemeSelect();
  renderLinks(); fillAppearance();
  loadMt(); loadStats(); loadLogs(); loadAccessLog(); loadPrewarm(); loadHostAdmin(); loadThermalAdmin(); loadBingOverview();
  loadAiStatus();
  loadAiConfig();
}
init();
</script></body></html>"""
    return page.replace("__BODY_CLS__", body_cls)


def _make_server(bind, port, ctx=None):
    last = None
    for h in (bind, "0.0.0.0"):
        try:
            srv = ThreadingHTTPServer((h, port), Handler)
            if ctx is not None:
                srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
            return srv
        except OSError as e:
            last = e
    raise last


_PW_JOBS = [
    ("weather", "天气", lambda: get_weather()),
    ("eq", "地震", lambda: get_earthquakes()),
    ("music", "音乐榜单", lambda: get_music(None)),
    ("prop", "短波传播", lambda: get_propagation()),
    ("nodes", "节点探测", lambda: get_nodes()),
    ("kiwi", "KiwiSDR", lambda: get_kiwi()),
    ("domains", "到期看板", lambda: get_domains()),
]


def _prewarm_once():
    """跑一轮上游预热：逐项调用并记录结果；已在跑则直接返回。"""
    results = {}
    with _pw_lock:
        if _pw_state["running"]:
            return results
        _pw_state["running"] = True
    try:
        for name, _label, fn in _PW_JOBS:
            t0 = time.time()
            try:
                out = fn()
                results[name] = {"ok": True, "source": out.get("source", "?"),
                                 "err": "", "ms": round((time.time() - t0) * 1000)}
            except Exception as e:
                results[name] = {"ok": False, "source": "?",
                                 "err": "%s: %s" % (type(e).__name__, str(e)[:80]),
                                 "ms": round((time.time() - t0) * 1000)}
            time.sleep(1.5)
        with _pw_lock:
            _pw_state["last_run"] = time.time()
            _pw_state["results"] = results
    finally:
        with _pw_lock:
            _pw_state["running"] = False
    return results


def _prewarm_status():
    """汇总各上游缓存年龄、新鲜度与上次预热结果，供后台展示。"""
    now = time.time()

    def _age(ent):
        if isinstance(ent, dict) and ent.get("ts"):
            return now - ent["ts"]
        return None

    spec = [
        ("weather", "天气", lambda: _qw_cache.get(QW_LOC), QW_CACHE_TTL),
        ("eq", "地震", lambda: _eq_cache, EQ_CACHE_TTL),
        ("music", "音乐榜单", lambda: _jm_cache, JM_CACHE_TTL),
        ("prop", "短波传播", lambda: _sp_cache, SP_CACHE_TTL),
        ("nodes", "节点探测", lambda: _nodes_cache, NODES_CACHE_TTL),
        ("kiwi", "KiwiSDR", lambda: _kiwi_cache, KIWI_CACHE_TTL),
        ("domains", "到期看板", lambda: _dom_cache, DOM_CACHE_TTL),
    ]
    with _pw_lock:
        res = dict(_pw_state["results"])
        last_run = _pw_state["last_run"]
        running = _pw_state["running"]
    items = []
    for name, label, ent_fn, ttl in spec:
        ent = ent_fn()
        age = _age(ent)
        r = res.get(name, {})
        items.append({
            "name": name, "label": label, "ttl": ttl,
            "age": None if age is None else round(age),
            "fresh": age is not None and age < ttl,
            "cached": age is not None,
            "ok": r.get("ok"), "err": r.get("err", ""), "source": r.get("source", ""),
        })
    return {"enabled": _load_prewarm_conf().get("enabled", True),
            "last_run": last_run, "running": running, "items": items}


def _prewarm_loop():
    """后台预热线程：开关开启时周期主动回源刷新缓存，避免用户首请求冷启动。"""
    time.sleep(5)
    while True:
        try:
            if _load_prewarm_conf().get("enabled", True):
                _prewarm_once()
        except Exception as e:
            print("prewarm loop failed: %r" % (e,))
        time.sleep(30)


def main():
    _eq_history_load()
    # systemd 看门狗：后台线程周期喂狗；超时未喂由 systemd 杀掉重启
    wd_sec = int(os.environ.get("WATCHDOG_SEC", "30"))
    threading.Thread(target=_watchdog_loop, args=(max(5, wd_sec // 3),), daemon=True).start()
    threading.Thread(target=_indexnow_worker, daemon=True).start()
    threading.Thread(target=_prewarm_loop, daemon=True).start()
    threading.Thread(target=_host_sample_loop, daemon=True).start()
    threading.Thread(target=_host_metrics_loop, daemon=True).start()

    httpd = _make_server(HOST, PORT)
    print("dashy http on %s:%d" % (HOST, PORT))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()

    # TLS 上下文：证书/私钥存在才启用；443 与额外 HTTPS 端口共用
    cert = os.environ.get("TLS_CERT", os.path.join(BASE_DIR, "cert", "fullchain.pem"))
    key = os.environ.get("TLS_KEY", os.path.join(BASE_DIR, "cert", "privkey.pem"))
    ctx = None
    if os.path.exists(cert) and os.path.exists(key):
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(cert, key)
        except Exception as e:
            print("dashy tls ctx failed: %r" % (e,))
    else:
        print("TLS cert/key missing, https disabled")

    if ctx is not None:
        try:
            httpsd = _make_server(HOST, 443, ctx)
            print("dashy https on %s:443" % HOST)
            threading.Thread(target=httpsd.serve_forever, daemon=True).start()
        except Exception as e:
            print("dashy https 443 failed: %r" % (e,))

        # 额外 HTTPS 端口 8090（公网映射 24731→8090）；起不来不影响主站
        if EXTRA_HTTPS_PORT > 0:
            try:
                extrad = _make_server(HOST, EXTRA_HTTPS_PORT, ctx)
                print("dashy extra https on %s:%d" % (HOST, EXTRA_HTTPS_PORT))
                threading.Thread(target=extrad.serve_forever, daemon=True).start()
            except Exception as e:
                print("dashy extra https %d failed: %r" % (EXTRA_HTTPS_PORT, e))

    threading.Event().wait()


if __name__ == "__main__":
    main()
