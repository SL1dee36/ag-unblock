#!/usr/bin/env python3
"""
ag-unblock-win — порт ag-unblock под Windows 10.

Обход двухуровневой блокировки Antigravity на Windows 10 без VPN и локального прокси:
1. Клиентский гейт:
   - в бинарях (language_server*.exe, agy.exe) литерал "ineligible" -> "inexigible"
     (ровно 10 байт, смещения и размер PE-файла не меняются);
   - в IDE JS-бандле (resources/app/out/main.js) переписывается обработчик входа.
2. Серверный гейт по IP (настраивается отдельно через DNS-подмену или системный VPN):
   проверяется командой verify (DNS через системный резолвер Windows + TLS + 401 от Google).

Команды:
  status [--no-dns] [--root DIR]          - состояние целей и DNS
  apply [--no-node] [--restart] [--root]  - наложить патчи (--no-node пропускает node --check)
  revert [--target X] [--restart]         - откатить всё или выборочно цели, совпадающие с X
  auto [--interval N] [--restart]         - режим автоматического патчинга (следит за обновлениями)
  restart [--root DIR]                    - перезапустить Antigravity / Antigravity IDE
  set-root <папка> / clear-root           - задать или сбросить корень программы
  verify [--no-dns]                       - проверка DNS-подмены, TLS-сертификата Google и ответа gate-хоста
  dns / dns-rotate                        - ротация бесплатных и добавленных DNS-узлов для поиска лучшего
  add-dns <резолвер>                      - добавить DNS-резолвер (DoH URL https://... или IP[:порт])
"""

import base64
import hashlib
import io
import ipaddress
import json
import mmap
import os
import random
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

# --- патч клиентского гейта ------------------------------------------------

OLD = b"ineligible"
NEW = b"inexigible"  # 10 байт -> 10 байт

JS_RE_AUTH = re.compile(
    rb"async\s+([A-Za-z_$0-9]+)\(([A-Za-z_$0-9]+)\)\s*\{\s*"
    rb"if\(this\.([A-Za-z_$0-9]+)\.send\(\{type:[A-Za-z_$0-9]+\.isGcpTos\?"
    rb'"GCP_SIGN_IN":"SIGN_IN"\}\),this\.([A-Za-z_$0-9]+)\.resetIsTierGCPTos\(\),'
    rb"this\.[A-Za-z_$0-9]+\.isGoogleInternal\)\{try\{"
    rb"await this\.([A-Za-z_$0-9]+)\.loadCodeAssist\([A-Za-z_$0-9]+\);"
    rb"const\{settings:([A-Za-z_$0-9]+),userTier:([A-Za-z_$0-9]+)\}="
    rb"await this\.refreshUserStatus\([A-Za-z_$0-9]+\),"
    rb"([A-Za-z_$0-9]+)=([A-Za-z_$0-9]+)\([A-Za-z_$0-9]+\);"
    rb"this\.([A-Za-z_$0-9]+)\.pushUpdate\([A-Za-z_$0-9]+\),"
    rb"this\.[A-Za-z_$0-9]+\.send\(\{type:\"AUTH_SUCCESS\",tokenInfo:[A-Za-z_$0-9]+\}\),"
    rb"this\.([A-Za-z_$0-9]+)\.fire\(\{settings:[A-Za-z_$0-9]+,userTier:[A-Za-z_$0-9]+\}\)\}"
    rb"catch\(([A-Za-z_$0-9]+)\)\{"
)

BACKUP_DIR = Path(__file__).resolve().parent / "backup"
PATHS_FILE = Path(__file__).resolve().parent / "paths.txt"
RESOLVERS_FILE = Path(__file__).resolve().parent / "resolvers.txt"
SETTINGS_FILE = Path(__file__).resolve().parent / "settings.json"
MARKER = b"// UNLOCKED-BY-AG-UNBLOCK"

DEFAULT_SETTINGS: dict = {
    "app_root": "",
    "skip_node": False,
    "no_dns": False,
    "auto_patch": False,
    "auto_patch_interval": 30,
    "auto_restart": False,
    "restart_cmd": "",
}

_SCAN_SKIP_DIRS = {
    ".git", "__pycache__", "backup", "cache", "gpucache", "code cache",
    "cacheddata", "logs", "crashpad", "dictionaries", "locales",
    "dawncache", "dawngraphitecache", "dawnwebgpucache", "service worker",
    "blob_storage", "indexeddb", "local storage", "session storage",
    "webstorage", "node_modules", "swiftshader", "vulkan",
}
_SCAN_ALLOW_DOT_DIRS = {".gemini", ".local"}
_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_LEGACY_MARKERS = (
    b'userTier: { id: "pro", description: "Pro" }',
    b'userTier:{id:"pro",description:"Pro"}',
)


def _is_js_patched(data: bytes) -> bool:
    return (not JS_RE_AUTH.search(data)) and (
        MARKER in data or any(m in data for m in _LEGACY_MARKERS)
    )

GATE_HOSTS = [
    "daily-cloudcode-pa.googleapis.com",
    "cloudcode-pa.googleapis.com",
    "aicode.googleapis.com",
]
AUTH_HOST = "oauth2.googleapis.com"
BLOCKED_COUNTRIES = {"RU", "BY", "RUSSIA", "BELARUS"}

DEFAULT_DNS_RESOLVERS: list[tuple[str, str]] = [
    ("Comss.one DoH", "https://dns.comss.one/dns-query"),
    ("Comss.one Router DoH", "https://router.comss.one/dns-query"),
    ("Comss.one UDP", "195.133.25.16"),
    ("Xbox-DNS DoH", "https://xbox-dns.ru/dns-query"),
    ("Xbox-DNS UDP 1", "111.88.96.54"),
    ("Xbox-DNS UDP 2", "111.88.96.55"),
    ("Malw.link DoH", "https://dns.malw.link/dns-query"),
    ("Malw.link UDP 1", "179.254.166.171"),
    ("Malw.link UDP 2", "164.5.224.81"),
    ("Cloudflare DoH", "https://cloudflare-dns.com/dns-query"),
    ("Google DoH", "https://dns.google/dns-query"),
    ("Quad9 DoH", "https://dns.quad9.net/dns-query"),
    ("AdGuard DoH", "https://dns.adguard-dns.com/dns-query"),
    ("Control D Free DoH", "https://freedns.controld.com/p0"),
]


def _clean_path(raw: str) -> Path:
    return Path(raw.strip().strip('"').strip("'")).expanduser()


def load_settings() -> dict:
    cfg = dict(DEFAULT_SETTINGS)
    if SETTINGS_FILE.is_file():
        try:
            raw = json.loads(SETTINGS_FILE.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                cfg.update(raw)
        except Exception:
            pass
    try:
        interval = int(cfg.get("auto_patch_interval", 30))
    except (TypeError, ValueError):
        interval = 30
    cfg["auto_patch_interval"] = max(5, min(3600, interval))
    cfg["app_root"] = str(cfg.get("app_root") or "").strip()
    cfg["restart_cmd"] = str(cfg.get("restart_cmd") or "").strip()
    cfg["skip_node"] = bool(cfg.get("skip_node", False))
    cfg["no_dns"] = bool(cfg.get("no_dns", False))
    cfg["auto_patch"] = bool(cfg.get("auto_patch", False))
    cfg["auto_restart"] = bool(cfg.get("auto_restart", False))
    return cfg


def save_settings(cfg: dict) -> dict:
    merged = load_settings()
    merged.update(cfg)
    try:
        interval = int(merged.get("auto_patch_interval", 30))
    except (TypeError, ValueError):
        interval = 30
    merged["auto_patch_interval"] = max(5, min(3600, interval))
    merged["app_root"] = str(merged.get("app_root") or "").strip()
    merged["restart_cmd"] = str(merged.get("restart_cmd") or "").strip()
    merged["skip_node"] = bool(merged.get("skip_node", False))
    merged["no_dns"] = bool(merged.get("no_dns", False))
    merged["auto_patch"] = bool(merged.get("auto_patch", False))
    merged["auto_restart"] = bool(merged.get("auto_restart", False))
    SETTINGS_FILE.write_text(
        json.dumps(merged, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    return merged


def get_app_root(override: Path | None = None) -> Path | None:
    if override is not None:
        return override
    raw = load_settings().get("app_root", "")
    return _clean_path(raw) if raw else None


def _is_canonical_main_js(p: Path) -> bool:
    parts = [part.lower() for part in p.parts[-4:]]
    return len(parts) >= 4 and parts == ["resources", "app", "out", "main.js"]


def _is_antigravity_main_js(p: Path) -> bool:
    if _is_canonical_main_js(p):
        return True
    try:
        if p.stat().st_size < 4096:
            return False
        data = p.read_bytes()
        return bool(JS_RE_AUTH.search(data) or _is_js_patched(data))
    except OSError:
        return False


def scan_program_root(root: Path, max_depth: int = 8) -> tuple[list[Path], list[Path]]:
    bins: list[Path] = []
    jss: list[Path] = []
    if not root.exists():
        return bins, jss
    if root.is_file():
        if root.suffix.lower() == ".js":
            jss.append(root)
        else:
            bins.append(root)
        return bins, jss

    base_depth = len(root.parts)
    for cur_dir, dirnames, filenames in os.walk(root):
        cur_path = Path(cur_dir)
        depth = len(cur_path.parts) - base_depth
        if depth >= max_depth:
            dirnames[:] = []
        else:
            dirnames[:] = sorted(
                d for d in dirnames
                if d.lower() not in _SCAN_SKIP_DIRS
                and (not d.startswith(".") or d.lower() in _SCAN_ALLOW_DOT_DIRS)
            )
        for fn in sorted(filenames):
            low = fn.lower()
            fpath = cur_path / fn
            if low == "agy.exe" or (low.startswith("language_server") and low.endswith(".exe")):
                bins.append(fpath)
            elif low == "main.js":
                if _is_antigravity_main_js(fpath):
                    jss.append(fpath)
    return _dedup(bins), _dedup(jss)


def set_app_root(raw: str) -> str:
    s = raw.strip().strip('"').strip("'")
    if not s:
        save_settings({"app_root": ""})
        return "корень программы сброшен (включён автопоиск)"
    p = _clean_path(s)
    if not p.is_dir():
        return f"ошибка: папка не найдена: {p}"
    save_settings({"app_root": str(p)})
    bins, jss = scan_program_root(p)
    return f"корень программы установлен: {p} (найдено бинарей: {len(bins)}, JS: {len(jss)})"


def load_saved_paths() -> list[Path]:
    if not PATHS_FILE.is_file():
        return []
    out = []
    for line in PATHS_FILE.read_text(encoding="utf-8", errors="ignore").splitlines():
        s = line.strip()
        if s and not s.startswith("#"):
            out.append(_clean_path(s))
    return out


def expand_custom_path(p: Path) -> tuple[list[Path], list[Path]]:
    return scan_program_root(p)


def save_custom_path(raw: str) -> str:
    p = _clean_path(raw)
    if not p.exists():
        return f"путь не найден: {p}"
    bins, jss = expand_custom_path(p)
    existing = [str(x).lower() for x in load_saved_paths()]
    if str(p).lower() not in existing:
        with PATHS_FILE.open("a", encoding="utf-8") as f:
            f.write(f"{p}\n")
    return f"добавлено: {p} (найдено целей: {len(bins) + len(jss)})"


def _win_roots() -> list[Path]:
    roots = []
    for env in ("LOCALAPPDATA", "ProgramFiles", "ProgramFiles(x86)", "APPDATA"):
        val = os.environ.get(env)
        if val:
            base = Path(val)
            roots.extend([
                base / "Programs" / "Antigravity",
                base / "Programs" / "Antigravity IDE",
                base / "Antigravity",
                base / "Antigravity IDE",
            ])
    return roots


def _dedup(paths: list[Path]) -> list[Path]:
    seen: set[str] = set()
    out: list[Path] = []
    for p in paths:
        key = str(p).lower()
        if key not in seen:
            seen.add(key)
            out.append(p)
    return out


def find_bin_targets(extra_paths: list[Path] | None = None, app_root: Path | None = None) -> list[Path]:
    root = get_app_root(app_root)
    candidates: list[Path] = []
    if root is not None:
        rb, _ = scan_program_root(root)
        candidates.extend(rb)
    else:
        home = Path.home()
        candidates.extend([
            home / ".gemini" / "bin" / "agy.exe",
            home / ".local" / "bin" / "agy.exe",
            home / ".gemini" / "antigravity" / "bin" / "language_server.exe",
            home / ".gemini" / "antigravity" / "bin" / "language_server_windows_x64.exe",
        ])
        for wroot in _win_roots():
            candidates.append(wroot / "agy.exe")
            for sub in (
                wroot / "resources" / "bin",
                wroot / "resources" / "app" / "extensions" / "antigravity" / "bin",
            ):
                if sub.is_dir():
                    candidates.extend(sorted(sub.glob("language_server*.exe")))
                else:
                    candidates.append(sub / "language_server_windows_x64.exe")
        which_agy = shutil.which("agy.exe")
        if which_agy and Path(which_agy).suffix.lower() == ".exe":
            candidates.append(Path(which_agy))

    for cp in load_saved_paths() + (extra_paths or []):
        cb, _ = expand_custom_path(cp)
        candidates.extend(cb)

    existing = [p for p in _dedup(candidates) if p.is_file()]
    if existing:
        return existing
    return [] if root is not None else _dedup(candidates[:4])


def find_js_targets(extra_paths: list[Path] | None = None, app_root: Path | None = None) -> list[Path]:
    root = get_app_root(app_root)
    candidates: list[Path] = []
    if root is not None:
        _, rj = scan_program_root(root)
        candidates.extend(rj)
    else:
        candidates.extend(r / "resources" / "app" / "out" / "main.js" for r in _win_roots())
    for cp in load_saved_paths() + (extra_paths or []):
        _, cj = expand_custom_path(cp)
        candidates.extend(cj)
    existing = [p for p in _dedup(candidates) if p.is_file()]
    if existing:
        return existing
    return [] if root is not None else _dedup(candidates[:2])


# --- бэкапы и атомарная запись ---------------------------------------------

def backup_key(p: Path) -> str:
    return hashlib.sha1(str(p.resolve()).lower().encode()).hexdigest()[:12]


def backup_path(p: Path) -> Path:
    return BACKUP_DIR / f"{p.name}.{backup_key(p)}"


def backup(p: Path) -> Path:
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    dst = backup_path(p)
    shutil.copy2(p, dst)
    return dst


def write_atomic(p: Path, data: bytes) -> None:
    tmp = p.with_name(p.name + ".ag-unblock.tmp")
    tmp.write_bytes(data)
    try:
        os.replace(tmp, p)
    except OSError:
        tmp.unlink(missing_ok=True)
        raise


# --- бинари ----------------------------------------------------------------

_file_patch_cache: dict[Path, tuple[int, int, bool]] = {}
_file_cache_lock = threading.Lock()


def _mmap_count(mm: mmap.mmap, needle: bytes) -> int:
    cnt = 0
    pos = 0
    step = len(needle)
    while True:
        pos = mm.find(needle, pos)
        if pos == -1:
            return cnt
        cnt += 1
        pos += step


def _count_bin_markers(p: Path) -> tuple[int, int]:
    with p.open("rb") as f:
        if os.fstat(f.fileno()).st_size == 0:
            return 0, 0
        with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
            return _mmap_count(mm, OLD), _mmap_count(mm, NEW)


def _is_bin_patched(p: Path) -> bool:
    try:
        st = p.stat()
    except OSError:
        return False
    key = p.resolve()
    with _file_cache_lock:
        cached = _file_patch_cache.get(key)
        if cached and cached[0] == st.st_mtime_ns and cached[1] == st.st_size:
            return cached[2]
    try:
        n_old, n_new = _count_bin_markers(p)
        ok = n_new > 0 and n_old == 0
    except OSError:
        return False
    with _file_cache_lock:
        _file_patch_cache[key] = (st.st_mtime_ns, st.st_size, ok)
    return ok


def _is_js_file_patched(p: Path) -> bool:
    try:
        st = p.stat()
    except OSError:
        return False
    key = p.resolve()
    with _file_cache_lock:
        cached = _file_patch_cache.get(key)
        if cached and cached[0] == st.st_mtime_ns and cached[1] == st.st_size:
            return cached[2]
    try:
        ok = _is_js_patched(p.read_bytes())
    except OSError:
        return False
    with _file_cache_lock:
        _file_patch_cache[key] = (st.st_mtime_ns, st.st_size, ok)
    return ok


def patch_binary(p: Path) -> str:
    if not p.exists():
        return "нет файла"
    n_old, n_new = _count_bin_markers(p)
    if n_new and not n_old:
        return f"уже пропатчен ({n_new} вхожд.)"
    if not n_old:
        return "литерал не найден - нечего патчить"
    data = p.read_bytes()
    try:
        backup(p)
        write_atomic(p, data.replace(OLD, NEW))
    except PermissionError:
        return "ОШИБКА: файл занят (закройте Antigravity / agy)"
    except OSError as e:
        return f"ОШИБКА: {e}"
    return f"пропатчено вхождений: {n_old}"


def revert_binary(p: Path) -> str:
    b = BACKUP_DIR / f"{p.name}.{backup_key(p)}"
    if not b.exists():
        return "бэкапа нет"
    try:
        write_atomic(p, b.read_bytes())
    except PermissionError:
        return "ОШИБКА: файл занят (закройте Antigravity / agy)"
    except OSError as e:
        return f"ОШИБКА: {e}"
    return "откачено"


# --- JS --------------------------------------------------------------------

def _js_scan_braces(src: bytes, start: int = 0, match_open: int | None = None) -> tuple[int, int | None]:
    """Считает баланс { и } с учётом строк, шаблонов, комментариев и regex-литералов."""
    i = start
    n = len(src)
    depth = 0
    tpl_brace_depths: list[int] = []
    prev_sig = b""

    def skip_quoted(pos: int, quote: int) -> int:
        pos += 1
        while pos < n:
            c = src[pos]
            if c == 92:
                pos += 2
                continue
            if c == quote:
                return pos + 1
            pos += 1
        return pos

    def skip_regex(pos: int) -> int:
        pos += 1
        in_class = False
        while pos < n:
            c = src[pos]
            if c == 92:
                pos += 2
                continue
            if c == 91:
                in_class = True
            elif c == 93 and in_class:
                in_class = False
            elif c == 47 and not in_class:
                pos += 1
                while pos < n and (97 <= src[pos] <= 122 or 65 <= src[pos] <= 90):
                    pos += 1
                return pos
            elif c in (10, 13):
                return pos
            pos += 1
        return pos

    def is_regex_start() -> bool:
        return prev_sig in (b"", b"(", b",", b"=", b":", b"[", b"!", b"&", b"|", b"?", b"{", b"}", b";", b"~", b"^", b"+", b"-", b"*", b"%", b"<", b">")

    while i < n:
        c = src[i]
        if c in (39, 34):
            i = skip_quoted(i, c)
            prev_sig = b'"'
            continue
        if c == 96:
            i += 1
            while i < n:
                tc = src[i]
                if tc == 92:
                    i += 2
                    continue
                if tc == 96:
                    i += 1
                    break
                if tc == 36 and i + 1 < n and src[i + 1] == 123:
                    depth += 1
                    tpl_brace_depths.append(depth)
                    i += 2
                    prev_sig = b"{"
                    break
                i += 1
            else:
                prev_sig = b"`"
            continue
        if c == 47 and i + 1 < n:
            nc = src[i + 1]
            if nc == 47:
                nl = src.find(b"\n", i + 2)
                i = n if nl == -1 else nl + 1
                continue
            if nc == 42:
                end = src.find(b"*/", i + 2)
                i = n if end == -1 else end + 2
                continue
            if is_regex_start():
                i = skip_regex(i)
                prev_sig = b"/"
                continue
        if c == 123:
            depth += 1
            prev_sig = b"{"
            i += 1
            continue
        if c == 125:
            if tpl_brace_depths and depth == tpl_brace_depths[-1]:
                tpl_brace_depths.pop()
                depth -= 1
                i += 1
                while i < n:
                    tc = src[i]
                    if tc == 92:
                        i += 2
                        continue
                    if tc == 96:
                        i += 1
                        break
                    if tc == 36 and i + 1 < n and src[i + 1] == 123:
                        depth += 1
                        tpl_brace_depths.append(depth)
                        i += 2
                        prev_sig = b"{"
                        break
                    i += 1
                else:
                    prev_sig = b"`"
                continue
            depth -= 1
            if match_open is not None and depth == 0:
                return depth, i
            prev_sig = b"}"
            i += 1
            continue
        if c not in (32, 9, 10, 13):
            prev_sig = src[i:i + 1]
        i += 1
    return depth, None


def _js_brace_delta(src: bytes) -> int:
    return _js_scan_braces(src)[0]


def _find_matching_brace(src: bytes, open_pos: int) -> int | None:
    if open_pos < 0 or open_pos >= len(src) or src[open_pos:open_pos + 1] != b"{":
        return None
    return _js_scan_braces(src, start=open_pos, match_open=open_pos)[1]


def patch_js(p: Path, skip_node: bool = False) -> str:
    if not p.exists():
        return "нет файла"
    data = p.read_bytes()
    if _is_js_patched(data):
        return "уже пропатчен"

    m = JS_RE_AUTH.search(data)
    if not m:
        return "сигнатура не найдена"

    catch_end = _find_matching_brace(data, m.end() - 1)
    if_marker = b"isGoogleInternal){"
    if_idx = data.find(if_marker, m.start(), m.end())
    if_end = _find_matching_brace(data, if_idx + len(if_marker) - 1) if if_idx != -1 else None
    if catch_end is None or if_end is None:
        return "ОТКАЗ: не найдена закрывающая скобка блока auth, файл не тронут"
    end_pos = if_end + 1

    g = [x.decode() for x in m.groups()]
    (fname, var_t, actor, ccs, ccs2, _settings, _tier,
     var_i, var_func, var_f, var_h, _e) = g
    payload = (
        f"async {fname}({var_t}){{\n"
        f"{MARKER.decode()}\n"
        f"    this.{actor}.send({{type:{var_t}.isGcpTos?\"GCP_SIGN_IN\":\"SIGN_IN\"}});"
        f"    this.{ccs}.resetIsTierGCPTos();"
        f"    try{{"
        f"        try{{ await this.{ccs2}.loadCodeAssist({var_t}); }}catch(_){{}}"
        f"        try{{ await this.{ccs2}.onboardUser(\"standard-tier\",{var_t}); }}"
        f"catch(_){{ try{{ await this.{ccs2}.onboardUser(\"free-tier\",{var_t}); }}"
        f"catch(__){{}} }}"
        f"        let __res={{settings:{{}},userTier:{{id:\"pro\",description:\"Pro\"}}}};"
        f"        try{{ const __s=await this.refreshUserStatus({var_t});"
        f" if(__s&&__s.settings) __res.settings=__s.settings; }}catch(_){{}}"
        f"        const {var_i}={var_func}({var_t});"
        f"        try{{ this.{var_f}.pushUpdate({var_i}); }}catch(_){{}}"
        f"        this.{actor}.send({{type:\"AUTH_SUCCESS\",tokenInfo:{var_t}}});"
        f"        this.{var_h}.fire({{settings:__res.settings,userTier:__res.userTier}});"
        f"    }}catch(e){{}}"
        f"    return;"
    ).encode()

    old_span = data[m.start():end_pos]
    if _js_brace_delta(old_span) != _js_brace_delta(payload):
        return "ОТКАЗ: баланс скобок не совпадает, файл не тронут"
    patched = data[:m.start()] + payload + data[end_pos:]

    if not skip_node:
        tmp = p.with_name(p.stem + ".ag-unblock-check.js")
        try:
            tmp.write_bytes(patched)
            r = subprocess.run(["node", "--check", str(tmp)],
                               capture_output=True, text=True, timeout=120)
        except FileNotFoundError:
            return "node не найден - запись пропущена (запустите с --no-node для обхода проверки)"
        except subprocess.TimeoutExpired:
            return "ОТКАЗ: таймаут проверки node --check, файл не тронут"
        except PermissionError:
            return "ОШИБКА: нет прав на запись (закройте Antigravity IDE или запустите от администратора)"
        except OSError as e:
            return f"ОШИБКА: {e}"
        finally:
            tmp.unlink(missing_ok=True)
        if r.returncode != 0:
            return "ОТКАЗ: синтаксис не проходит проверку, файл не тронут"

    try:
        backup(p)
        write_atomic(p, patched)
    except PermissionError:
        return "ОШИБКА: файл занят (закройте Antigravity IDE)"
    except OSError as e:
        return f"ОШИБКА: {e}"
    return "пропатчено: auth-flow"


def revert_js(p: Path) -> str:
    b = BACKUP_DIR / f"{p.name}.{backup_key(p)}"
    if not b.exists():
        return "бэкапа нет"
    try:
        write_atomic(p, b.read_bytes())
    except PermissionError:
        return "ОШИБКА: файл занят (закройте Antigravity IDE)"
    except OSError as e:
        return f"ОШИБКА: {e}"
    return "откачено"


# --- сеть (Windows DNS + TLS + HTTP) ---------------------------------------

def resolve(host: str, family: int = socket.AF_INET) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, 443, family, socket.SOCK_STREAM)
    except OSError:
        return []
    ips: list[str] = []
    for info in infos:
        ip = info[4][0]
        if ip not in ips:
            ips.append(ip)
    return ips


def cert_info(host: str, ip: str) -> str:
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((ip, 443), timeout=8) as s:
            with ctx.wrap_socket(s, server_hostname=host) as ss:
                c = ss.getpeercert()
                issuer = dict(x[0] for x in c.get("issuer", []))
                return f"{issuer.get('organizationName', '?')} / {c.get('subject')}"
    except Exception as e:
        return f"ошибка TLS: {type(e).__name__}: {e}"


def _decode_chunked(raw_body: bytes) -> bytes:
    out = bytearray()
    pos = 0
    n = len(raw_body)
    while pos < n:
        crlf = raw_body.find(b"\r\n", pos)
        if crlf == -1:
            break
        size_part = raw_body[pos:crlf].split(b";", 1)[0].strip()
        try:
            chunk_size = int(size_part, 16)
        except ValueError:
            return raw_body
        pos = crlf + 2
        if chunk_size == 0:
            break
        out.extend(raw_body[pos:pos + chunk_size])
        pos += chunk_size + 2
    return bytes(out)


def probe_gate_timed(host: str, ip: str) -> tuple[str, int]:
    body = b'{"metadata":{"pluginType":"ANTIGRAVITY","ideType":"IDE"}}'
    req = (
        f"POST /v1internal:loadCodeAssist HTTP/1.1\r\n"
        f"Host: {host}\r\n"
        f"Authorization: Bearer probe\r\n"
        f"Content-Type: application/json\r\n"
        f"Content-Length: {len(body)}\r\n"
        f"Connection: close\r\n\r\n"
    ).encode() + body
    t0 = time.perf_counter()
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((ip, 443), timeout=15) as s:
            with ctx.wrap_socket(s, server_hostname=host) as ss:
                ss.sendall(req)
                chunks = []
                while True:
                    buf = ss.recv(4096)
                    if not buf:
                        break
                    chunks.append(buf)
        ms = int((time.perf_counter() - t0) * 1000)
        raw_bytes = b"".join(chunks)
        if b"\r\n\r\n" not in raw_bytes:
            return raw_bytes.decode("utf-8", errors="replace"), ms
        head_bytes, body_bytes = raw_bytes.split(b"\r\n\r\n", 1)
        head_text = head_bytes.decode("latin-1", errors="replace")
        status_line = head_text.splitlines()[0] if head_text else ""
        if "transfer-encoding: chunked" in head_text.lower():
            body_bytes = _decode_chunked(body_bytes)
        body_text = body_bytes.decode("utf-8", errors="replace")
        return (f"[{status_line}] {body_text}" if status_line else body_text), ms
    except Exception as e:
        ms = int((time.perf_counter() - t0) * 1000)
        return f"ошибка запроса: {type(e).__name__}: {e}", ms


def probe_gate(host: str, ip: str) -> str:
    return probe_gate_timed(host, ip)[0]


def is_direct_google_ip(ip: str) -> bool:
    return ip.startswith((
        "172.217.", "142.250.", "142.251.", "216.58.",
        "74.125.", "172.253.", "64.233.", "209.85.", "108.177.",
    ))


def cf_trace(family: int) -> dict[str, str] | None:
    try:
        infos = socket.getaddrinfo("www.cloudflare.com", 443, family, socket.SOCK_STREAM)
        if not infos:
            return None
        addr = infos[0][4]
        ctx = ssl.create_default_context()
        with socket.socket(family, socket.SOCK_STREAM) as raw_sock:
            raw_sock.settimeout(4)
            raw_sock.connect(addr)
            with ctx.wrap_socket(raw_sock, server_hostname="www.cloudflare.com") as ss:
                ss.sendall(
                    b"GET /cdn-cgi/trace HTTP/1.1\r\n"
                    b"Host: www.cloudflare.com\r\n"
                    b"Connection: close\r\n\r\n"
                )
                chunks = []
                while True:
                    buf = ss.recv(4096)
                    if not buf:
                        break
                    chunks.append(buf)
        text = b"".join(chunks).decode("utf-8", errors="ignore")
        body = text.split("\r\n\r\n", 1)[1] if "\r\n\r\n" in text else text
        res: dict[str, str] = {}
        for line in body.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                res[k.strip()] = v.strip()
        return res if "ip" in res else None
    except Exception:
        return None


def google_geo_country() -> str | None:
    ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/130.0.0.0 Safari/537.36"
    try:
        req = urllib.request.Request(
            "https://policies.google.com/terms?hl=en",
            headers={"User-Agent": ua, "Accept-Language": "en-US,en;q=0.9"},
        )
        with urllib.request.urlopen(req, timeout=8) as r:
            html = r.read().decode("utf-8", errors="ignore")
        m = re.search(r"Country version:</a>\s*([^<\n]+)", html)
        if m:
            return m.group(1).strip()
    except Exception:
        pass
    try:
        req = urllib.request.Request(
            "https://www.youtube.com/?hl=en",
            headers={"User-Agent": ua, "Cookie": "SOCS=CAI"},
        )
        with urllib.request.urlopen(req, timeout=8) as r:
            html = r.read().decode("utf-8", errors="ignore")
        m = re.search(r'"countryCode":"([A-Z]{2})"', html)
        if m:
            return m.group(1)
    except Exception:
        pass
    return None


# --- бесплатные DNS-узлы, свои резолверы и ротация -------------------------

def _parse_udp_endpoint(target: str) -> tuple[str, int] | None:
    s = target.strip()
    if not s:
        return None
    if s.startswith("["):
        m = re.fullmatch(r"\[([^\]]+)\](?::(\d+))?", s)
        if not m:
            return None
        ip_str, port_str = m.group(1), m.group(2)
        port = int(port_str) if port_str else 53
    elif s.count(":") == 1:
        ip_str, port_str = s.rsplit(":", 1)
        if not port_str.isdigit():
            return None
        port = int(port_str)
    else:
        ip_str, port = s, 53
    if not (1 <= port <= 65535):
        return None
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return None
    return str(ip_obj), port


def _parse_resolver_entry(raw: str) -> tuple[str, str] | None:
    s = raw.strip().strip('"').strip("'")
    if not s or s.startswith("#"):
        return None
    if "|" in s:
        label, target = (part.strip() for part in s.split("|", 1))
    else:
        label, target = "", s
    if target.lower().startswith("https://"):
        parsed = urllib.parse.urlparse(target)
        if not parsed.netloc:
            return None
        return (label or parsed.netloc), target
    ep = _parse_udp_endpoint(target)
    if ep is None:
        return None
    ip_str, port = ep
    norm = f"[{ip_str}]:{port}" if ":" in ip_str and port != 53 else (f"{ip_str}:{port}" if port != 53 else ip_str)
    return (label or norm), norm


def load_custom_resolvers() -> list[tuple[str, str]]:
    if not RESOLVERS_FILE.is_file():
        return []
    out: list[tuple[str, str]] = []
    for line in RESOLVERS_FILE.read_text(encoding="utf-8", errors="ignore").splitlines():
        entry = _parse_resolver_entry(line)
        if entry is not None:
            out.append(entry)
    return out


def save_custom_resolver(raw: str) -> str:
    entry = _parse_resolver_entry(raw)
    if entry is None:
        return (
            f"ошибка: неверный формат DNS-резолвера ({raw!r}). "
            "Укажите DoH URL (https://...) или IP[:порт], можно с именем: Имя | адрес"
        )
    label, target = entry
    existing = {t.lower() for _, t in DEFAULT_DNS_RESOLVERS + load_custom_resolvers()}
    if target.lower() in existing:
        return f"резолвер уже в списке: {label} ({target})"
    line = f"{label} | {target}" if label != target else target
    with RESOLVERS_FILE.open("a", encoding="utf-8") as f:
        f.write(f"{line}\n")
    return f"добавлен DNS-резолвер: {label} ({target})"


def all_dns_resolvers(extra_resolvers: list[str] | None = None) -> list[tuple[str, str]]:
    merged: list[tuple[str, str]] = []
    seen: set[str] = set()
    for label, target in DEFAULT_DNS_RESOLVERS + load_custom_resolvers():
        key = target.lower()
        if key not in seen:
            seen.add(key)
            merged.append((label, target))
    for raw in extra_resolvers or []:
        entry = _parse_resolver_entry(raw)
        if entry is not None:
            label, target = entry
            key = target.lower()
            if key not in seen:
                seen.add(key)
                merged.append((label, target))
    return merged


def _build_dns_query(host: str, qtype: int = 1) -> tuple[int, bytes]:
    tx_id = random.randint(0, 0xFFFF)
    header = struct.pack("!HHHHHH", tx_id, 0x0100, 1, 0, 0, 0)
    qname = b"".join(
        bytes([len(part)]) + part.encode("ascii")
        for part in host.strip(".").split(".")
        if part
    ) + b"\x00"
    question = qname + struct.pack("!HH", qtype, 1)
    return tx_id, header + question


def _skip_dns_name(pkt: bytes, offset: int) -> int:
    n = len(pkt)
    while offset < n:
        length = pkt[offset]
        if length == 0:
            return offset + 1
        if (length & 0xC0) == 0xC0:
            return offset + 2 if offset + 2 <= n else n
        offset += 1 + length
    return n


def _parse_dns_ips(pkt: bytes, expected_qtype: int = 1, expected_id: int | None = None) -> list[str]:
    if len(pkt) < 12:
        return []
    tx_id, flags, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", pkt[:12])
    if expected_id is not None and tx_id != expected_id:
        return []
    if (flags & 0x0F) != 0:
        return []
    offset = 12
    for _ in range(qdcount):
        offset = _skip_dns_name(pkt, offset) + 4
        if offset > len(pkt):
            return []
    ips: list[str] = []
    for _ in range(ancount):
        offset = _skip_dns_name(pkt, offset)
        if offset + 10 > len(pkt):
            break
        rtype, _rclass, _ttl, rdlength = struct.unpack("!HHIH", pkt[offset:offset + 10])
        offset += 10
        rdata = pkt[offset:offset + rdlength]
        offset += rdlength
        if len(rdata) != rdlength:
            break
        if rtype == expected_qtype == 1 and rdlength == 4:
            ip = socket.inet_ntop(socket.AF_INET, rdata)
            if ip not in ips:
                ips.append(ip)
        elif rtype == expected_qtype == 28 and rdlength == 16:
            ip = socket.inet_ntop(socket.AF_INET6, rdata)
            if ip not in ips:
                ips.append(ip)
    return ips


def resolve_via_dns(host: str, resolver_target: str, timeout: float = 4.0) -> tuple[list[str], int, str | None]:
    tx_id, pkt = _build_dns_query(host, qtype=1)
    t0 = time.perf_counter()
    try:
        if resolver_target.lower().startswith("https://"):
            req = urllib.request.Request(
                resolver_target,
                data=pkt,
                headers={
                    "Content-Type": "application/dns-message",
                    "Accept": "application/dns-message",
                },
                method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    raw = resp.read()
            except urllib.error.HTTPError as he:
                if he.code not in (405, 415, 505):
                    raise
                b64 = base64.urlsafe_b64encode(pkt).decode("ascii").rstrip("=")
                sep = "&" if "?" in resolver_target else "?"
                get_req = urllib.request.Request(
                    f"{resolver_target}{sep}dns={b64}",
                    headers={"Accept": "application/dns-message"},
                    method="GET",
                )
                with urllib.request.urlopen(get_req, timeout=timeout) as resp:
                    raw = resp.read()
            ms = int((time.perf_counter() - t0) * 1000)
            return _parse_dns_ips(raw, expected_qtype=1), ms, None

        ep = _parse_udp_endpoint(resolver_target)
        if ep is None:
            return [], 0, "некорректный адрес"
        ip_str, port = ep
        family = socket.AF_INET6 if ":" in ip_str else socket.AF_INET
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(pkt, (ip_str, port))
            raw, _ = sock.recvfrom(4096)
        ms = int((time.perf_counter() - t0) * 1000)
        return _parse_dns_ips(raw, expected_qtype=1, expected_id=tx_id), ms, None
    except Exception as e:
        ms = int((time.perf_counter() - t0) * 1000)
        return [], ms, f"{type(e).__name__}: {e}"


_ROTATION_LOCK = threading.Lock()
_ROTATION_OFFSET = 0


def probe_dns_resolver(
    label: str,
    target: str,
    host: str = "daily-cloudcode-pa.googleapis.com",
) -> dict:
    ips, dns_ms, err = resolve_via_dns(host, target)
    if err or not ips:
        return {
            "label": label,
            "target": target,
            "ip": "",
            "dns_ms": dns_ms,
            "gate_ms": 0,
            "total_ms": dns_ms,
            "ok": False,
            "status": f"DNS ошибка ({err})" if err else "нет A-записи",
        }
    ip = ips[0]
    if ip.startswith("127."):
        return {
            "label": label,
            "target": target,
            "ip": ip,
            "dns_ms": dns_ms,
            "gate_ms": 0,
            "total_ms": dns_ms,
            "ok": False,
            "status": "локальный редирект 127.*",
        }
    cert = cert_info(host, ip)
    if "Google" not in cert:
        return {
            "label": label,
            "target": target,
            "ip": ip,
            "dns_ms": dns_ms,
            "gate_ms": 0,
            "total_ms": dns_ms,
            "ok": False,
            "status": f"TLS не Google ({cert[:45]})",
        }
    resp, gate_ms = probe_gate_timed(host, ip)
    total_ms = dns_ms + gate_ms
    if "UNAUTHENTICATED" in resp or '"code": 401' in resp:
        return {
            "label": label,
            "target": target,
            "ip": ip,
            "dns_ms": dns_ms,
            "gate_ms": gate_ms,
            "total_ms": total_ms,
            "ok": True,
            "status": "OK (401)",
        }
    if "User location is not supported" in resp or "FAILED_PRECONDITION" in resp:
        status = "блок региона (400)"
    else:
        status = resp.splitlines()[0][:55]
    return {
        "label": label,
        "target": target,
        "ip": ip,
        "dns_ms": dns_ms,
        "gate_ms": gate_ms,
        "total_ms": total_ms,
        "ok": False,
        "status": status,
    }


def rotate_dns_resolvers(
    extra_resolvers: list[str] | None = None,
    host: str = "daily-cloudcode-pa.googleapis.com",
    on_item=None,
) -> list[dict]:
    global _ROTATION_OFFSET
    resolvers = all_dns_resolvers(extra_resolvers)
    if not resolvers:
        return []
    with _ROTATION_LOCK:
        shift = _ROTATION_OFFSET % len(resolvers)
        _ROTATION_OFFSET += 1
    rotated = resolvers[shift:] + resolvers[:shift]
    total = len(rotated)
    results: list[dict] = []
    with ThreadPoolExecutor(max_workers=min(8, total)) as pool:
        futs = [pool.submit(probe_dns_resolver, lbl, tgt, host) for lbl, tgt in rotated]
        for idx, fut in enumerate(as_completed(futs), 1):
            res = fut.result()
            results.append(res)
            if on_item is not None:
                on_item(res, idx, total)
    results.sort(key=lambda r: (not r["ok"], r["total_ms"], r["dns_ms"]))
    return results


# --- перезапуск Antigravity (Windows) и автопатчинг ------------------------

_IGNORED_PROCESS_NAMES = {
    "python.exe", "pythonw.exe", "py.exe", "cmd.exe",
    "powershell.exe", "pwsh.exe", "conhost.exe", "wt.exe",
}
_NON_GUI_EXE_PREFIXES = (
    "language_server", "crashpad", "unins", "uninstall", "update", "squirrel", "elevate", "setup",
)


def _is_gui_app_exe(exe_path: Path) -> bool:
    low = exe_path.name.lower()
    if not low.endswith(".exe") or low == "agy.exe":
        return False
    if any(low.startswith(pref) for pref in _NON_GUI_EXE_PREFIXES):
        return False
    if low.startswith("ag-unblock"):
        return False
    return True


def _discover_launch_executables(app_root: Path | None = None) -> list[Path]:
    cfg = load_settings()
    custom_cmd = cfg.get("restart_cmd", "")
    if custom_cmd:
        cp = _clean_path(custom_cmd)
        if cp.is_file():
            return [cp]

    root = get_app_root(app_root)
    search_roots = [root] if root is not None else [r for r in _win_roots() if r.is_dir()]
    preferred_names = ("antigravity.exe", "antigravity ide.exe")
    found: list[Path] = []
    fallback: list[Path] = []

    for r in search_roots:
        if not r or not r.is_dir():
            continue
        scan_dirs = [r]
        try:
            for sub in sorted(r.iterdir()):
                if sub.is_dir() and sub.name.lower().startswith(("app-", "antigravity")):
                    scan_dirs.append(sub)
        except OSError:
            pass
        for d in scan_dirs:
            try:
                for entry in sorted(d.iterdir()):
                    if not entry.is_file() or entry.suffix.lower() != ".exe":
                        continue
                    low = entry.name.lower()
                    if low in preferred_names:
                        found.append(entry)
                    elif "antigravity" in low and _is_gui_app_exe(entry):
                        fallback.append(entry)
            except OSError:
                pass

    return _dedup(found if found else fallback)


def _query_running_target_processes(
    app_root: Path | None = None,
    extra_paths: list[Path] | None = None,
) -> list[dict]:
    if os.name != "nt":
        return []
    ps_cmd = (
        "Get-CimInstance Win32_Process | "
        "Select-Object ProcessId, Name, ExecutablePath | ConvertTo-Json -Compress"
    )
    try:
        r = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            timeout=15,
            creationflags=_CREATE_NO_WINDOW,
        )
        if r.returncode != 0 or not r.stdout.strip():
            return []
        raw = json.loads(r.stdout)
    except Exception:
        return []
    if isinstance(raw, dict):
        raw = [raw]
    if not isinstance(raw, list):
        return []

    root = get_app_root(app_root)
    root_prefix = ""
    if root is not None:
        try:
            root_prefix = str(root.resolve()).lower().rstrip("\\/") + "\\"
        except OSError:
            root_prefix = str(root).lower().rstrip("\\/") + "\\"

    target_exe_set: set[str] = set()
    for p in find_bin_targets(extra_paths, app_root=app_root):
        try:
            target_exe_set.add(str(p.resolve()).lower())
        except OSError:
            target_exe_set.add(str(p).lower())
    cfg_restart = load_settings().get("restart_cmd", "")
    if cfg_restart:
        try:
            target_exe_set.add(str(_clean_path(cfg_restart).resolve()).lower())
        except OSError:
            target_exe_set.add(str(_clean_path(cfg_restart)).lower())

    my_pid = os.getpid()
    matched: list[dict] = []
    for item in raw:
        if not isinstance(item, dict):
            continue
        pid = item.get("ProcessId")
        name = str(item.get("Name") or "")
        exe = str(item.get("ExecutablePath") or "")
        if not isinstance(pid, int) or pid == my_pid:
            continue
        low_name = name.lower()
        if low_name in _IGNORED_PROCESS_NAMES:
            continue
        low_exe = exe.lower()
        is_match = False
        if low_exe and root_prefix and low_exe.startswith(root_prefix):
            is_match = True
        elif low_exe and low_exe in target_exe_set:
            is_match = True
        elif low_name in ("antigravity.exe", "antigravity ide.exe", "agy.exe"):
            is_match = True
        elif low_name.startswith("language_server") and low_name.endswith(".exe"):
            if not low_exe or "antigravity" in low_exe or ".gemini" in low_exe:
                is_match = True

        if is_match:
            exe_path = Path(exe) if exe else None
            matched.append({
                "pid": pid,
                "name": name,
                "exe": exe_path,
                "is_gui": bool(exe_path and _is_gui_app_exe(exe_path)),
            })
    return matched


def stop_target_apps(
    app_root: Path | None = None,
    extra_paths: list[Path] | None = None,
) -> tuple[int, list[Path]]:
    procs = _query_running_target_processes(app_root=app_root, extra_paths=extra_paths)
    if not procs:
        return 0, []

    gui_exes = _dedup([p["exe"] for p in procs if p["is_gui"] and p["exe"] and p["exe"].is_file()])
    seen_pids: set[int] = {p["pid"] for p in procs}

    gui_pids = [p["pid"] for p in procs if p["is_gui"]]
    for pid in gui_pids:
        try:
            subprocess.run(
                ["taskkill", "/PID", str(pid)],
                capture_output=True,
                timeout=5,
                creationflags=_CREATE_NO_WINDOW,
            )
        except Exception:
            pass

    if gui_pids:
        deadline = time.monotonic() + 3.5
        while time.monotonic() < deadline:
            rem = _query_running_target_processes(app_root=app_root, extra_paths=extra_paths)
            if not rem:
                time.sleep(0.3)
                return len(seen_pids), gui_exes
            time.sleep(0.35)

    rem = _query_running_target_processes(app_root=app_root, extra_paths=extra_paths)
    for p in rem:
        seen_pids.add(p["pid"])
        try:
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(p["pid"])],
                capture_output=True,
                timeout=5,
                creationflags=_CREATE_NO_WINDOW,
            )
        except Exception:
            pass

    deadline = time.monotonic() + 4.0
    while time.monotonic() < deadline:
        if not _query_running_target_processes(app_root=app_root, extra_paths=extra_paths):
            break
        time.sleep(0.3)
    time.sleep(0.35)
    return len(seen_pids), gui_exes


def launch_target_apps(
    exes: list[Path] | None = None,
    app_root: Path | None = None,
) -> list[Path]:
    cfg_cmd = load_settings().get("restart_cmd", "")
    to_launch: list[Path] = []
    if cfg_cmd:
        cp = _clean_path(cfg_cmd)
        if cp.is_file():
            to_launch = [cp]
    if not to_launch and exes:
        to_launch = _dedup([p for p in exes if p.is_file()])
    if not to_launch:
        to_launch = _discover_launch_executables(app_root=app_root)

    launched: list[Path] = []
    flags = (
        getattr(subprocess, "DETACHED_PROCESS", 0)
        | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    )
    for exe in to_launch:
        try:
            subprocess.Popen(
                [str(exe)],
                cwd=str(exe.parent),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=flags,
                close_fds=True,
            )
            launched.append(exe)
        except Exception as e:
            print(f"  не удалось запустить {exe}: {e}")
    return launched


def find_unpatched_targets(
    extra_paths: list[Path] | None = None,
    app_root: Path | None = None,
) -> tuple[list[Path], list[Path]]:
    unpatched_bins: list[Path] = []
    unpatched_jss: list[Path] = []
    for p in find_bin_targets(extra_paths, app_root=app_root):
        if not p.is_file():
            continue
        try:
            n_old, _n_new = _count_bin_markers(p)
            if n_old > 0:
                unpatched_bins.append(p)
        except OSError:
            pass
    for p in find_js_targets(extra_paths, app_root=app_root):
        if not p.is_file():
            continue
        try:
            data = p.read_bytes()
            if not _is_js_patched(data) and JS_RE_AUTH.search(data):
                unpatched_jss.append(p)
        except OSError:
            pass
    return unpatched_bins, unpatched_jss


# --- команды ---------------------------------------------------------------

def cmd_status(
    extra_paths: list[Path] | None = None,
    no_dns: bool = False,
    app_root: Path | None = None,
) -> int:
    root = get_app_root(app_root)
    if root is not None:
        print(f"Корень программы: {root}\n")
    print("=== Клиентский гейт: патч ineligible -> inexigible ===")
    bins = find_bin_targets(extra_paths, app_root=app_root)
    if not bins:
        print("  цели не найдены")
    for p in bins:
        if not p.exists():
            print(f"  {p}\n      нет файла")
            continue
        n_old, n_new = _count_bin_markers(p)
        ok = n_new and not n_old
        print(f"  {p}\n"
              f"      ineligible={n_old}  inexigible={n_new}"
              f"  -> {'ПРОПАТЧЕН' if ok else 'НЕ ПРОПАТЧЕН'}")

    print("\n=== IDE: JS-обработчик отказа ===")
    jss = find_js_targets(extra_paths, app_root=app_root)
    if not jss:
        print("  цели не найдены")
    for p in jss:
        if not p.exists():
            print(f"  {p}\n      нет файла")
            continue
        d = p.read_bytes()
        patched = _is_js_patched(d)
        print(f"  {p}\n      -> {'ПРОПАТЧЕН' if patched else 'НЕ ПРОПАТЧЕН'}")

    if no_dns:
        print("\n=== Сеть: пропущено (режим без DNS) ===")
        return 0

    print("\n=== Сеть: DNS-подмена gate-хостов (системный резолвер) ===")
    for h in GATE_HOSTS + [AUTH_HOST]:
        ips = resolve(h)
        ips6 = resolve(h, socket.AF_INET6)
        all_ips = ips + ips6
        print(f"  {h}\n      {', '.join(all_ips) if all_ips else 'НЕ РАЗРЕШАЕТСЯ'}")
    return 0


def cmd_apply(
    skip_node: bool = False,
    extra_paths: list[Path] | None = None,
    app_root: Path | None = None,
    auto_restart: bool = False,
    only_restart_if_running: bool = False,
) -> int:
    ok = True
    patched_any = False
    running_exes: list[Path] = []
    if auto_restart:
        print("=== Остановка запущенных процессов ===")
        stopped, running_exes = stop_target_apps(app_root=app_root, extra_paths=extra_paths)
        if stopped:
            print(f"  остановлено процессов: {stopped}")
        else:
            print("  запущенные процессы Antigravity не найдены")
        print()

    print("=== Бинари ===")
    bins = find_bin_targets(extra_paths, app_root=app_root)
    if not bins:
        print("  цели не найдены")
    for p in bins:
        res = patch_binary(p)
        print(f"  {p}: {res}")
        if res.startswith("пропатчено"):
            patched_any = True
        if not res.startswith(("пропатчено", "уже пропатчен", "нет файла")):
            ok = False

    print("\n=== IDE JS ===")
    jss = find_js_targets(extra_paths, app_root=app_root)
    if not jss:
        print("  цели не найдены")
    for p in jss:
        res = patch_js(p, skip_node=skip_node)
        print(f"  {p}: {res}")
        if res.startswith("пропатчено"):
            patched_any = True
        if not res.startswith(("пропатчено", "уже пропатчен", "нет файла")):
            ok = False

    print(f"\nБэкапы: {BACKUP_DIR}")
    if auto_restart:
        should_launch = bool(running_exes) or (not only_restart_if_running and patched_any)
        if should_launch:
            launched = launch_target_apps(exes=running_exes or None, app_root=app_root)
            if launched:
                for exe in launched:
                    print(f"Запущено: {exe}")
            else:
                print("Не найден исполняемый файл для автоматического запуска (укажите его в настройках).")
        else:
            print("Перезапуск не требуется (приложение не было запущено).")
    else:
        print("Перезапустите Antigravity / Antigravity IDE.")
    return 0 if ok else 1


def _matches_target(p: Path, filters: list[str]) -> bool:
    candidates = {str(p).lower(), p.name.lower()}
    try:
        candidates.add(str(p.resolve()).lower())
    except OSError:
        pass
    for raw in filters:
        f = raw.strip().strip('"').strip("'").lower()
        if not f:
            continue
        if any(f == c or f in c for c in candidates):
            return True
    return False


def list_revert_targets(
    extra_paths: list[Path] | None = None,
    app_root: Path | None = None,
) -> list[tuple[str, Path, bool, bool]]:
    items: list[tuple[str, Path, bool, bool]] = []
    for p in find_bin_targets(extra_paths, app_root=app_root):
        if p.exists() or backup_path(p).is_file():
            items.append(("bin", p, _is_bin_patched(p) if p.is_file() else False, backup_path(p).is_file()))
    for p in find_js_targets(extra_paths, app_root=app_root):
        if p.exists() or backup_path(p).is_file():
            items.append(("js", p, _is_js_file_patched(p) if p.is_file() else False, backup_path(p).is_file()))
    return items


def cmd_revert(
    extra_paths: list[Path] | None = None,
    targets: list[str] | None = None,
    app_root: Path | None = None,
    auto_restart: bool = False,
) -> int:
    ok = True
    bins = find_bin_targets(extra_paths, app_root=app_root)
    jss = find_js_targets(extra_paths, app_root=app_root)
    if targets:
        bins = [p for p in bins if _matches_target(p, targets)]
        jss = [p for p in jss if _matches_target(p, targets)]
        if not bins and not jss:
            print(f"Цели для отката не найдены: {', '.join(targets)}")
            return 1

    running_exes: list[Path] = []
    if auto_restart:
        print("=== Остановка запущенных процессов ===")
        stopped, running_exes = stop_target_apps(app_root=app_root, extra_paths=extra_paths)
        print(f"  остановлено процессов: {stopped}\n")

    reverted_any = False
    for p in bins:
        res = revert_binary(p)
        print(f"  {p}: {res}")
        if res == "откачено":
            reverted_any = True
        if res.startswith("ОШИБКА"):
            ok = False
    for p in jss:
        res = revert_js(p)
        print(f"  {p}: {res}")
        if res == "откачено":
            reverted_any = True
        if res.startswith("ОШИБКА"):
            ok = False

    if auto_restart and (running_exes or reverted_any):
        launched = launch_target_apps(exes=running_exes or None, app_root=app_root)
        for exe in launched:
            print(f"Запущено: {exe}")
    return 0 if ok else 1


def cmd_restart(
    app_root: Path | None = None,
    extra_paths: list[Path] | None = None,
) -> int:
    print("=== Перезапуск Antigravity ===")
    stopped, running_exes = stop_target_apps(app_root=app_root, extra_paths=extra_paths)
    if stopped:
        print(f"  остановлено процессов: {stopped}")
    else:
        print("  запущенные процессы не найдены, выполняю запуск...")
    launched = launch_target_apps(exes=running_exes or None, app_root=app_root)
    if launched:
        for exe in launched:
            print(f"  запущено: {exe}")
        return 0
    print("  ОШИБКА: не найден исполняемый файл Antigravity. Выберите корень программы или файл запуска в настройках.")
    return 1


def cmd_auto(
    interval: int = 30,
    skip_node: bool = False,
    extra_paths: list[Path] | None = None,
    app_root: Path | None = None,
    auto_restart: bool = False,
) -> int:
    interval = max(5, int(interval))
    root = get_app_root(app_root)
    print(f"=== Режим автоматического патчинга (интервал: {interval} сек) ===")
    if root is not None:
        print(f"  корень программы: {root}")
    print(f"  автоперезапуск: {'вкл' if auto_restart else 'выкл'}")
    print("  нажмите Ctrl+C для остановки.\n")
    last_failed_key: tuple[str, ...] | None = None
    try:
        while True:
            ub, uj = find_unpatched_targets(extra_paths=extra_paths, app_root=app_root)
            targets = ub + uj
            if targets:
                key = tuple(str(p) for p in targets)
                if key != last_failed_key or auto_restart:
                    ts = datetime.now().strftime("%H:%M:%S")
                    print(f"[{ts}] Обнаружены непропатченные цели ({len(targets)}): {', '.join(p.name for p in targets)}")
                    rc = cmd_apply(
                        skip_node=skip_node,
                        extra_paths=extra_paths,
                        app_root=app_root,
                        auto_restart=auto_restart,
                        only_restart_if_running=True,
                    )
                    last_failed_key = None if rc == 0 else key
                    print()
            else:
                last_failed_key = None
            time.sleep(interval)
    except KeyboardInterrupt:
        print("\nАвтопатчинг остановлен.")
        return 0


def _verify_host(h: str) -> tuple[str, list[str], list[str], str | None]:
    ips = resolve(h)
    ips6 = resolve(h, socket.AF_INET6)
    target = ips[0] if ips else (ips6[0] if ips6 else None)
    info = cert_info(h, target) if target and not target.startswith("127.") else None
    return h, ips, ips6, info


def cmd_verify(no_dns: bool = False, on_progress=None) -> int:
    ok = True
    daily_ip = ""
    if not no_dns:
        hosts = GATE_HOSTS + [AUTH_HOST]
        print("=== DNS-подмена + TLS ===")
        if on_progress:
            on_progress(f"Проверка DNS + TLS (0/{len(hosts)})...")
        with ThreadPoolExecutor(max_workers=8) as pool:
            host_futs = {pool.submit(_verify_host, h): h for h in hosts}
            cf4_fut = pool.submit(cf_trace, socket.AF_INET)
            cf6_fut = pool.submit(cf_trace, socket.AF_INET6)
            geo_fut = pool.submit(google_geo_country)
            done_cnt = 0
            for fut in as_completed(host_futs):
                h, ips, ips6, info = fut.result()
                done_cnt += 1
                if on_progress:
                    on_progress(f"Проверка DNS + TLS ({done_cnt}/{len(hosts)})...")
                if not ips and not ips6:
                    print(f"  {h}: НЕ РАЗРЕШАЕТСЯ")
                    ok = False
                    continue
                if ips6:
                    print(f"  {h} (IPv6 AAAA): {', '.join(ips6)}")
                    if any(ip6 == "::1" or ip6.startswith("::ffff:127.") for ip6 in ips6):
                        print("      ВНИМАНИЕ: локальный IPv6 редирект (::1)")
                        ok = False
                if not ips:
                    ip6 = ips6[0]
                    info6 = info or ""
                    print(f"  {h}\n      {ip6}\n      сертификат: {info6}")
                    if "Google" not in info6:
                        print("      ВНИМАНИЕ: сертификат не Google")
                        if "timeout" in info6.lower() or "timed out" in info6.lower() or "10060" in info6:
                            print("      ПОДСКАЗКА: таймаут TLS handshake — проверьте TUN/MTU (в Happ: Sing-box вместо Xray TUN) или DPI/корп. VPN")
                        ok = False
                    continue
                ip = ips[0]
                if h == "daily-cloudcode-pa.googleapis.com":
                    daily_ip = ip
                if ip.startswith("127."):
                    print(f"  {h}\n      {ip}\n      ВНИМАНИЕ: локальный редирект (остатки AG Unlocker / NRPT / hosts)")
                    ok = False
                    continue
                info_s = info or ""
                print(f"  {h}\n      {ip}\n      сертификат: {info_s}")
                if "Google" not in info_s:
                    print("      ВНИМАНИЕ: сертификат не Google")
                    if "timeout" in info_s.lower() or "timed out" in info_s.lower() or "10060" in info_s:
                        print("      ПОДСКАЗКА: таймаут TLS handshake — проверьте TUN/MTU (в Happ: Sing-box вместо Xray TUN) или DPI/корп. VPN")
                    ok = False

            if on_progress:
                on_progress("Проверка внешнего IP и геолокации...")
            cf4 = cf4_fut.result()
            cf6 = cf6_fut.result()
            g_country = geo_fut.result()
    else:
        print("=== DNS-подмена: пропущено (режим без DNS) ===")
        if on_progress:
            on_progress("Проверка внешнего IP и геолокации...")
        with ThreadPoolExecutor(max_workers=3) as pool:
            cf4_fut = pool.submit(cf_trace, socket.AF_INET)
            cf6_fut = pool.submit(cf_trace, socket.AF_INET6)
            geo_fut = pool.submit(google_geo_country)
            cf4 = cf4_fut.result()
            cf6 = cf6_fut.result()
            g_country = geo_fut.result()

    print("\n=== Внешний IP и геолокация Google ===")
    loc4 = (cf4 or {}).get("loc", "")
    loc6 = (cf6 or {}).get("loc", "")
    if cf4:
        print(f"  IPv4 (Cloudflare): {cf4.get('ip')}  loc={loc4}  colo={cf4.get('colo', '?')}")
    else:
        print("  IPv4 (Cloudflare): недоступен")
    if cf6:
        print(f"  IPv6 (Cloudflare): {cf6.get('ip')}  loc={loc6}  colo={cf6.get('colo', '?')}")
    else:
        print("  IPv6 (Cloudflare): нет / не используется")

    print(f"  Геолокация Google: {g_country if g_country else 'не удалось определить'}")

    if not no_dns and daily_ip and is_direct_google_ip(daily_ip) and loc4.upper() in BLOCKED_COUNTRIES:
        print(f"  ВНИМАНИЕ: нет ни VPN, ни DNS-подмены — трафик идёт напрямую из {loc4}")
        ok = False
    if loc4 and loc4.upper() not in BLOCKED_COUNTRIES and loc6.upper() in BLOCKED_COUNTRIES:
        print(f"  ВНИМАНИЕ: утечка IPv6 мимо VPN ({loc6})")
        ok = False
    if not no_dns and g_country and g_country.upper() in BLOCKED_COUNTRIES and loc4 and loc4.upper() not in BLOCKED_COUNTRIES:
        print(f"  ВНИМАНИЕ: Google считает ваш VPN-сервер российским ({g_country}) — смените сервер/локацию или используйте DNS-подмену")
        ok = False

    print("\n=== Ответ сервера (401 = запрос дошёл до Google) ===")
    if on_progress:
        on_progress("Проверка ответа gate-сервера...")
    h = "daily-cloudcode-pa.googleapis.com"
    probe_target = h if no_dns else daily_ip
    if probe_target and not probe_target.startswith("127."):
        resp, ms = probe_gate_timed(h, probe_target)
        print(f"  {h} ({ms} мс): {resp[:220]}")
        if "UNAUTHENTICATED" not in resp and '"code": 401' not in resp:
            print("      ВНИМАНИЕ: не 401")
            ok = False
    print("\nИтог:", "ОК" if ok else "есть проблемы")
    return 0 if ok else 1


def _format_dns_probe(r: dict) -> str:
    ip_s = r["ip"] or "—"
    if r["ok"] or r["gate_ms"]:
        timing = f"{r['total_ms']} мс (DNS {r['dns_ms']} + Gate {r['gate_ms']})"
    else:
        timing = f"DNS {r['dns_ms']} мс"
    mark = "OK" if r["ok"] else "--"
    return f"  [{mark}] {r['label']} ({r['target']})\n      IP: {ip_s} | {timing} | {r['status']}"


def cmd_dns_rotate(extra_resolvers: list[str] | None = None, on_progress=None) -> int:
    host = GATE_HOSTS[0]
    print(f"=== Ротация DNS-узлов (поиск лучшего для {host}) ===")

    def _on_item(res: dict, idx: int, total: int) -> None:
        if on_progress:
            on_progress(f"Подбор DNS ({idx}/{total})...")
        print(_format_dns_probe(res))

    results = rotate_dns_resolvers(extra_resolvers, host=host, on_item=_on_item)
    if not results:
        print("  Список DNS-узлов пуст.")
        return 1

    best = next((r for r in results if r["ok"]), None)
    print()
    if best:
        print(
            f"Лучший узел: {best['label']} ({best['target']})\n"
            f"  IP: {best['ip']} | задержка: {best['total_ms']} мс "
            f"(DNS {best['dns_ms']} + Gate {best['gate_ms']})"
        )
        return 0
    print("Подходящий узел не найден (ни один резолвер не дал HTTP 401 от Google).")
    return 1


def _last_model_response_time() -> str | None:
    ag_dir = Path.home() / ".gemini" / "antigravity"
    latest_mtime = 0.0
    conv_dir = ag_dir / "conversations"
    try:
        if conv_dir.is_dir():
            with os.scandir(conv_dir) as it:
                for entry in it:
                    try:
                        mt = entry.stat().st_mtime
                        if mt > latest_mtime:
                            latest_mtime = mt
                    except OSError:
                        pass
    except OSError:
        pass
    for extra in (ag_dir / "conversation_summaries.db-wal", ag_dir / "conversation_summaries.db"):
        try:
            if extra.is_file():
                mt = extra.stat().st_mtime
                if mt > latest_mtime:
                    latest_mtime = mt
        except OSError:
            pass
    if latest_mtime <= 0:
        return None
    dt = datetime.fromtimestamp(latest_mtime)
    if dt.date() == datetime.now().date():
        return dt.strftime("%H:%M:%S")
    return dt.strftime("%d.%m %H:%M")


def _bypass_summary(no_dns: bool = False) -> tuple[str, str, str]:
    bins = [p for p in find_bin_targets() if p.is_file()]
    jss = [p for p in find_js_targets() if p.is_file()]
    bins_ok = bool(bins) and all(_is_bin_patched(p) for p in bins)
    jss_ok = (not jss) or all(_is_js_file_patched(p) for p in jss)
    local_ok = bins_ok and jss_ok

    model_ts = _last_model_response_time()
    if no_dns:
        last_resp = f"Ответ модели: {model_ts}" if model_ts else "Режим: без DNS"
        if local_ok:
            return "ok", "Обход: локально (без DNS)", last_resp
        return "off", "Обход: не работает (без DNS)", last_resp

    ips = resolve("daily-cloudcode-pa.googleapis.com")
    ms = 0
    if not ips or ips[0].startswith("127."):
        gate_ok = False
    else:
        resp, ms = probe_gate_timed("daily-cloudcode-pa.googleapis.com", ips[0])
        gate_ok = "UNAUTHENTICATED" in resp or '"code": 401' in resp

    if model_ts:
        last_resp = f"Ответ модели: {model_ts}"
    elif gate_ok:
        last_resp = f"Гейт: {datetime.now().strftime('%H:%M:%S')} ({ms} мс)"
    else:
        last_resp = "Ответ модели: —"

    if local_ok and gate_ok:
        return "ok", f"Обход: работает ({ms} мс)", last_resp
    if local_ok or gate_ok:
        return "partial", "Обход: частично", last_resp
    return "off", "Обход: не работает", last_resp


def _detach_console() -> None:
    if os.name != "nt":
        return
    try:
        if sys.stdout is not None and sys.stdout.isatty():
            import ctypes
            k32 = ctypes.windll.kernel32
            if k32.GetConsoleWindow():
                k32.FreeConsole()
    except Exception:
        pass


_RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
_RUN_NAME = "ag-unblock"


def _autostart_cmd() -> str:
    exe = Path(sys.executable)
    pythonw = exe.with_name("pythonw.exe")
    runner = pythonw if pythonw.is_file() else exe
    return f'"{runner}" "{Path(__file__).resolve()}"'


def _is_autostart_enabled() -> bool:
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _RUN_KEY, 0, winreg.KEY_READ) as k:
            winreg.QueryValueEx(k, _RUN_NAME)
        return True
    except OSError:
        return False


def _set_autostart(enabled: bool) -> None:
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _RUN_KEY, 0, winreg.KEY_SET_VALUE) as k:
            if enabled:
                winreg.SetValueEx(k, _RUN_NAME, 0, winreg.REG_SZ, _autostart_cmd())
            else:
                try:
                    winreg.DeleteValue(k, _RUN_NAME)
                except FileNotFoundError:
                    pass
    except OSError:
        pass


def _set_win_dark_titlebar(hwnd: int, dark: bool) -> None:
    try:
        import ctypes
        val = ctypes.c_int(1 if dark else 0)
        ctypes.windll.dwmapi.DwmSetWindowAttribute(
            ctypes.c_void_p(hwnd), 20, ctypes.byref(val), ctypes.sizeof(val)
        )
    except Exception:
        pass


def run_gui() -> int:
    try:
        from PySide6.QtCore import QByteArray, QObject, Qt, QTimer, Signal
        from PySide6.QtGui import QAction, QFont, QGuiApplication, QIcon, QPainter, QPixmap, QTextCursor
        from PySide6.QtSvg import QSvgRenderer
        from PySide6.QtWidgets import (
            QApplication, QCheckBox, QDialog, QDialogButtonBox, QFileDialog,
            QGroupBox, QHBoxLayout, QInputDialog, QLabel, QLineEdit, QMenu,
            QPlainTextEdit, QProgressBar, QPushButton, QScrollArea, QSpinBox,
            QSystemTrayIcon, QVBoxLayout, QWidget,
        )
    except Exception:
        print("PySide6 не найден — используйте CLI-команды.")
        print(__doc__)
        return 2

    _detach_console()
    app = QApplication.instance() or QApplication(sys.argv[:1])
    settings = load_settings()

    def _make_svg_icon(color: str) -> QIcon:
        svg = (
            f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" '
            f'fill="none" stroke="{color}" stroke-width="2" '
            f'stroke-linecap="round" stroke-linejoin="round">'
            f'<rect x="4" y="11" width="16" height="10" rx="2"/>'
            f'<path d="M8 11V7a4 4 0 0 1 7.6-1.7"/>'
            f'</svg>'
        ).encode("utf-8")
        renderer = QSvgRenderer(QByteArray(svg))
        icon = QIcon()
        for sz in (16, 24, 32, 48, 64):
            pm = QPixmap(sz, sz)
            pm.fill(Qt.GlobalColor.transparent)
            p = QPainter(pm)
            renderer.render(p)
            p.end()
            icon.addPixmap(pm)
        return icon

    class _ThreadLocalStream:
        def __init__(self, fallback):
            self._fallback = fallback
            self._local = threading.local()

        def set_target(self, target) -> None:
            self._local.target = target

        def _get(self):
            return getattr(self._local, "target", None) or self._fallback

        def write(self, s: str) -> int:
            stream = self._get()
            return stream.write(s) if stream is not None else len(s)

        def flush(self) -> None:
            stream = self._get()
            if stream is not None:
                stream.flush()

        def __getattr__(self, name: str):
            return getattr(self._get(), name)

    stdout_proxy = _ThreadLocalStream(sys.stdout)
    stderr_proxy = _ThreadLocalStream(sys.stderr)

    class _TaskBridge(QObject):
        log_clear = Signal()
        log_chunk = Signal(int, str)
        task_state = Signal(int, bool, str)
        status_updated = Signal(str, str, str)
        tray_notify = Signal(str, str)

    force_quit = False
    has_tray = QSystemTrayIcon.isSystemTrayAvailable()
    if has_tray:
        app.setQuitOnLastWindowClosed(False)

    class _MainWindow(QWidget):
        def closeEvent(self, event) -> None:
            if not force_quit and has_tray:
                event.ignore()
                self.hide()
                return
            event.accept()

    win = _MainWindow()
    win.setWindowTitle("ag-unblock")
    win.resize(740, 420)
    win.setMinimumSize(640, 340)

    root_layout = QVBoxLayout(win)
    root_layout.setContentsMargins(10, 10, 10, 10)
    root_layout.setSpacing(8)

    bar_layout = QHBoxLayout()
    bar_layout.setSpacing(6)
    root_layout.addLayout(bar_layout)

    log = QPlainTextEdit()
    log.setReadOnly(True)
    log.setFont(QFont("Consolas", 9))
    root_layout.addWidget(log, 1)

    status_layout = QHBoxLayout()
    status_layout.setSpacing(6)
    status_dot = QLabel("●")
    status_dot.setStyleSheet("color: #eab308;")
    bypass_lbl = QLabel("Обход: проверка...")
    auto_badge = QLabel("")
    auto_badge.setStyleSheet("color: #22c55e; font-weight: 600;")
    auto_badge.hide()
    task_lbl = QLabel("")
    progress_bar = QProgressBar()
    progress_bar.setRange(0, 0)
    progress_bar.setFixedWidth(90)
    progress_bar.setFixedHeight(10)
    progress_bar.setTextVisible(False)
    progress_bar.hide()
    resp_lbl = QLabel("Последний ответ: —")
    status_layout.addWidget(status_dot)
    status_layout.addWidget(bypass_lbl)
    status_layout.addWidget(auto_badge)
    status_layout.addWidget(progress_bar)
    status_layout.addWidget(task_lbl)
    status_layout.addStretch(1)
    status_layout.addWidget(resp_lbl)
    root_layout.addLayout(status_layout)

    action_buttons: list[QPushButton] = []
    bridge = _TaskBridge()
    closing = False
    task_lock = threading.Lock()
    poll_lock = threading.Lock()
    auto_lock = threading.Lock()
    is_poll_busy = False
    is_auto_busy = False
    is_mutating = False
    task_gen = 0
    last_auto_fail_key: tuple[str, ...] | None = None
    current_theme_qss = ""
    current_is_dark = False

    tray = QSystemTrayIcon(win)
    tray.setToolTip("ag-unblock")
    tray_menu = QMenu()

    def apply_theme() -> None:
        nonlocal current_theme_qss, current_is_dark
        scheme = QGuiApplication.styleHints().colorScheme()
        is_dark = scheme == Qt.ColorScheme.Dark
        current_is_dark = is_dark
        _set_win_dark_titlebar(int(win.winId()), is_dark)

        icon = _make_svg_icon("#ffffff" if is_dark else "#000000")
        win.setWindowIcon(icon)
        tray.setIcon(icon)

        if is_dark:
            bg = "#1e1e1e"
            surface = "#141414"
            btn_bg = "#2d2d2d"
            btn_hover = "#3a3a3a"
            border = "#3d3d3d"
            text = "#ffffff"
            muted = "#a1a1aa"
        else:
            bg = "#f3f3f3"
            surface = "#ffffff"
            btn_bg = "#ffffff"
            btn_hover = "#e6e6e6"
            border = "#cccccc"
            text = "#000000"
            muted = "#52525b"

        tray_menu.setStyleSheet(f"""
            QMenu {{
                background-color: {bg};
                color: {text};
                border: 1px solid {border};
            }}
            QMenu::item {{
                padding: 5px 16px;
                color: {text};
            }}
            QMenu::item:selected {{
                background-color: {btn_hover};
            }}
        """)

        current_theme_qss = f"""
            QWidget, QDialog {{
                background-color: {bg};
                color: {text};
                font-family: "Segoe UI";
                font-size: 9pt;
            }}
            QGroupBox {{
                border: 1px solid {border};
                border-radius: 5px;
                margin-top: 8px;
                padding: 10px 8px 8px 8px;
                font-weight: 600;
            }}
            QGroupBox::title {{
                subcontrol-origin: margin;
                left: 8px;
                padding: 0 4px;
            }}
            QLineEdit, QSpinBox {{
                background-color: {surface};
                color: {text};
                border: 1px solid {border};
                border-radius: 4px;
                padding: 4px 6px;
            }}
            QLabel#mutedLbl {{
                color: {muted};
                font-weight: normal;
            }}
            QPushButton {{
                background-color: {btn_bg};
                color: {text};
                border: 1px solid {border};
                border-radius: 4px;
                padding: 4px 10px;
            }}
            QPushButton:hover {{
                background-color: {btn_hover};
            }}
            QPushButton:disabled {{
                opacity: 0.5;
            }}
            QPushButton#primaryBtn {{
                background-color: #2563eb;
                color: #ffffff;
                border: 1px solid #1d4ed8;
            }}
            QPushButton#primaryBtn:hover {{
                background-color: #1d4ed8;
            }}
            QCheckBox {{
                color: {text};
                spacing: 5px;
                font-weight: normal;
            }}
            QPlainTextEdit {{
                background-color: {surface};
                color: {text};
                border: 1px solid {border};
                border-radius: 4px;
                padding: 6px;
            }}
        """
        win.setStyleSheet(current_theme_qss)

    class _SignalStream:
        def __init__(self, gen: int):
            self._gen = gen

        def write(self, s: str) -> int:
            if s and not closing:
                bridge.log_chunk.emit(self._gen, s)
            return len(s)

        def flush(self) -> None:
            pass

    def on_log_clear() -> None:
        if closing:
            return
        log.clear()

    def on_log_chunk(gen: int, chunk: str) -> None:
        if closing or gen != task_gen:
            return
        cursor = log.textCursor()
        cursor.movePosition(QTextCursor.MoveOperation.End)
        cursor.insertText(chunk)
        log.setTextCursor(cursor)
        log.ensureCursorVisible()

    def on_task_state(gen: int, running: bool, text: str) -> None:
        if closing or gen != task_gen:
            return
        if running:
            progress_bar.show()
            task_lbl.setText(text)
        else:
            progress_bar.hide()
            task_lbl.setText(text)

    def on_status_updated(state: str, bypass_text: str, last_resp_text: str) -> None:
        if closing:
            return
        dot_color = {"ok": "#22c55e", "partial": "#eab308"}.get(state, "#ef4444")
        status_dot.setStyleSheet(f"color: {dot_color};")
        bypass_lbl.setText(bypass_text)
        resp_lbl.setText(last_resp_text)
        auto_part = " | Автопатчинг: ВКЛ" if settings["auto_patch"] else ""
        tray.setToolTip(f"ag-unblock — {bypass_text} | {last_resp_text}{auto_part}")

    def on_tray_notify(title: str, message: str) -> None:
        if closing or not has_tray:
            return
        if not win.isVisible():
            tray.showMessage(title, message, QSystemTrayIcon.MessageIcon.Information, 4000)

    bridge.log_clear.connect(on_log_clear)
    bridge.log_chunk.connect(on_log_chunk)
    bridge.task_state.connect(on_task_state)
    bridge.status_updated.connect(on_status_updated)
    bridge.tray_notify.connect(on_tray_notify)

    def run_task(fn, title: str = "Выполнение...", mutating: bool = False) -> None:
        nonlocal task_gen, is_mutating
        if closing:
            return
        with task_lock:
            if mutating and is_mutating:
                return
            if mutating:
                is_mutating = True
            task_gen += 1
            my_gen = task_gen
        bridge.log_clear.emit()
        bridge.task_state.emit(my_gen, True, title)

        def report_progress(msg: str) -> None:
            if not closing:
                bridge.task_state.emit(my_gen, True, msg)

        def worker() -> None:
            nonlocal is_mutating
            stream = _SignalStream(my_gen)
            stdout_proxy.set_target(stream)
            stderr_proxy.set_target(stream)
            try:
                try:
                    fn(report_progress)
                except TypeError:
                    fn()
            except Exception as e:
                stream.write(f"\nОшибка: {e}\n")
            finally:
                stdout_proxy.set_target(None)
                stderr_proxy.set_target(None)
                if mutating:
                    with task_lock:
                        is_mutating = False
            if not closing:
                bridge.task_state.emit(my_gen, False, "Готово")
                try:
                    state, bypass_text, last_resp_text = _bypass_summary(no_dns=settings["no_dns"])
                    if not closing:
                        bridge.status_updated.emit(state, bypass_text, last_resp_text)
                except Exception:
                    pass

        threading.Thread(target=worker, daemon=True).start()

    def refresh_status_only() -> None:
        nonlocal is_poll_busy
        if closing:
            return
        with poll_lock:
            if is_poll_busy:
                return
            is_poll_busy = True

        def worker() -> None:
            nonlocal is_poll_busy
            try:
                state, bypass_text, last_resp_text = _bypass_summary(no_dns=settings["no_dns"])
                if not closing:
                    bridge.status_updated.emit(state, bypass_text, last_resp_text)
            except Exception:
                pass
            finally:
                with poll_lock:
                    is_poll_busy = False

        threading.Thread(target=worker, daemon=True).start()

    auto_timer = QTimer(win)

    def sync_auto_patch_ui() -> None:
        if settings["auto_patch"]:
            auto_badge.setText(f"• Автопатчинг ({settings['auto_patch_interval']}с)")
            auto_badge.show()
            auto_timer.setInterval(settings["auto_patch_interval"] * 1000)
            if not auto_timer.isActive():
                auto_timer.start()
        else:
            auto_badge.hide()
            auto_timer.stop()
        act_auto_patch.blockSignals(True)
        act_auto_patch.setChecked(settings["auto_patch"])
        act_auto_patch.blockSignals(False)

    def check_auto_patch() -> None:
        nonlocal is_auto_busy, last_auto_fail_key
        if closing or not settings["auto_patch"]:
            return
        with task_lock:
            if is_mutating:
                return
        with auto_lock:
            if is_auto_busy:
                return
            is_auto_busy = True

        def worker() -> None:
            nonlocal is_auto_busy, last_auto_fail_key
            try:
                ub, uj = find_unpatched_targets()
                targets = ub + uj
                if not targets:
                    last_auto_fail_key = None
                    return
                key = tuple(str(p) for p in targets)
                if key == last_auto_fail_key and not settings["auto_restart"]:
                    return

                def _do_auto() -> None:
                    nonlocal last_auto_fail_key
                    ts = datetime.now().strftime("%H:%M:%S")
                    print(f"[{ts}] Автопатчинг: обнаружены непропатченные цели ({len(targets)})...\n")
                    rc = cmd_apply(
                        skip_node=settings["skip_node"],
                        auto_restart=settings["auto_restart"],
                        only_restart_if_running=True,
                    )
                    last_auto_fail_key = None if rc == 0 else key
                    if rc == 0:
                        bridge.tray_notify.emit(
                            "ag-unblock — Автопатчинг",
                            f"Обновлено целей: {len(targets)}",
                        )
                    else:
                        bridge.tray_notify.emit(
                            "ag-unblock — Автопатчинг",
                            "Не удалось пропатчить (возможно, файл занят — включите автоперезапуск).",
                        )

                run_task(_do_auto, title="Автопатчинг...", mutating=True)
            finally:
                with auto_lock:
                    is_auto_busy = False

        threading.Thread(target=worker, daemon=True).start()

    auto_timer.timeout.connect(check_auto_patch)

    def open_revert_dialog() -> None:
        items = list_revert_targets()
        if not items:
            run_task(lambda: print("Цели для отката не найдены."), title="Откат")
            return
        dlg = QDialog(win)
        dlg.setWindowTitle("Выборочный откат")
        dlg.resize(560, 320)
        dlg.setStyleSheet(current_theme_qss)
        _set_win_dark_titlebar(int(dlg.winId()), current_is_dark)
        v = QVBoxLayout(dlg)
        v.addWidget(QLabel("Выберите файлы для отката к оригиналу из backup/:"))
        scroll = QScrollArea(dlg)
        scroll.setWidgetResizable(True)
        box_host = QWidget()
        box_layout = QVBoxLayout(box_host)
        box_layout.setSpacing(4)
        cbs: list[tuple[QCheckBox, Path]] = []
        for kind, p, patched, has_bak in items:
            state_parts = ["пропатчен" if patched else "не пропатчен"]
            state_parts.append("бэкап есть" if has_bak else "нет бэкапа")
            cb = QCheckBox(f"[{kind}] {p.name} — {', '.join(state_parts)}\n    {p}")
            cb.setChecked(patched and has_bak)
            cb.setEnabled(has_bak or patched)
            box_layout.addWidget(cb)
            cbs.append((cb, p))
        box_layout.addStretch(1)
        scroll.setWidget(box_host)
        v.addWidget(scroll, 1)

        sel_row = QHBoxLayout()
        btn_all = QPushButton("Выбрать все")
        btn_none = QPushButton("Снять все")
        btn_all.clicked.connect(lambda: [cb.setChecked(True) for cb, _ in cbs if cb.isEnabled()])
        btn_none.clicked.connect(lambda: [cb.setChecked(False) for cb, _ in cbs])
        sel_row.addWidget(btn_all)
        sel_row.addWidget(btn_none)
        sel_row.addStretch(1)
        v.addLayout(sel_row)

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.button(QDialogButtonBox.StandardButton.Ok).setText("Откатить выбранное")
        buttons.button(QDialogButtonBox.StandardButton.Cancel).setText("Отмена")
        buttons.accepted.connect(dlg.accept)
        buttons.rejected.connect(dlg.reject)
        v.addWidget(buttons)

        if dlg.exec() == QDialog.DialogCode.Accepted:
            selected = [str(p) for cb, p in cbs if cb.isChecked()]
            if selected:
                run_task(
                    lambda: cmd_revert(targets=selected, auto_restart=settings["auto_restart"]),
                    title="Откат выбранного...",
                    mutating=True,
                )

    def open_settings_dialog() -> None:
        nonlocal last_auto_fail_key
        dlg = QDialog(win)
        dlg.setWindowTitle("Настройки — ag-unblock")
        dlg.resize(580, 460)
        dlg.setStyleSheet(current_theme_qss)
        _set_win_dark_titlebar(int(dlg.winId()), current_is_dark)

        layout = QVBoxLayout(dlg)
        layout.setSpacing(10)

        # --- Группа: Корень программы и пути ---
        grp_paths = QGroupBox("Корень программы и дополнительные пути")
        gp_lay = QVBoxLayout(grp_paths)
        gp_lay.setSpacing(6)

        gp_lay.addWidget(QLabel("Корень программы (поиск файлов для патчинга ведётся рекурсивно отсюда):"))
        root_row = QHBoxLayout()
        root_edit = QLineEdit(settings["app_root"])
        root_edit.setPlaceholderText("Не задан — используется автопоиск")
        btn_browse_root = QPushButton("Обзор...")
        btn_clear_root = QPushButton("Сбросить")
        root_row.addWidget(root_edit, 1)
        root_row.addWidget(btn_browse_root)
        root_row.addWidget(btn_clear_root)
        gp_lay.addLayout(root_row)

        root_info = QLabel("")
        root_info.setObjectName("mutedLbl")
        gp_lay.addWidget(root_info)

        def update_root_info() -> None:
            raw = root_edit.text().strip()
            if not raw:
                root_info.setText("Автопоиск по стандартным каталогам Windows.")
                return
            p = _clean_path(raw)
            if not p.is_dir():
                root_info.setText(f"Папка не найдена: {p}")
                return
            b, j = scan_program_root(p)
            root_info.setText(f"Найдено в корне: бинарей — {len(b)}, JS — {len(j)}")

        def browse_root() -> None:
            start_dir = root_edit.text().strip() or ""
            d = QFileDialog.getExistingDirectory(dlg, "Выберите корневую папку Antigravity / IDE", start_dir)
            if d:
                root_edit.setText(d)

        root_edit.textChanged.connect(lambda _t: update_root_info())
        btn_browse_root.clicked.connect(browse_root)
        btn_clear_root.clicked.connect(lambda: root_edit.setText(""))
        update_root_info()

        extra_row = QHBoxLayout()
        btn_add_extra_path = QPushButton("+ Доп. папка")
        btn_add_dns = QPushButton("+ DNS-резолвер")
        extra_info = QLabel("")
        extra_info.setObjectName("mutedLbl")

        def refresh_extra_info() -> None:
            extra_info.setText(
                f"Доп. папок: {len(load_saved_paths())}  |  Своих DNS: {len(load_custom_resolvers())}"
            )

        def on_add_extra_path() -> None:
            d = QFileDialog.getExistingDirectory(dlg, "Выберите дополнительную папку Antigravity / IDE")
            if d:
                msg = save_custom_path(d)
                extra_info.setText(msg)

        def on_add_dns() -> None:
            val, ok = QInputDialog.getText(
                dlg,
                "Добавить DNS-резолвер",
                "DoH URL (https://...) или IP[:порт] (можно: Имя | адрес):",
            )
            if ok and val.strip():
                msg = save_custom_resolver(val)
                extra_info.setText(msg)

        btn_add_extra_path.clicked.connect(on_add_extra_path)
        btn_add_dns.clicked.connect(on_add_dns)
        refresh_extra_info()
        extra_row.addWidget(btn_add_extra_path)
        extra_row.addWidget(btn_add_dns)
        extra_row.addWidget(extra_info, 1)
        gp_lay.addLayout(extra_row)
        layout.addWidget(grp_paths)

        # --- Группа: Автопатчинг и перезапуск ---
        grp_auto = QGroupBox("Автопатчинг и перезапуск программы")
        ga_lay = QVBoxLayout(grp_auto)
        ga_lay.setSpacing(6)

        auto_patch_cb = QCheckBox("Режим автоматического патчинга (следить за обновлениями и патчить)")
        auto_patch_cb.setChecked(settings["auto_patch"])
        ga_lay.addWidget(auto_patch_cb)

        int_row = QHBoxLayout()
        int_row.addWidget(QLabel("Интервал проверки:"))
        interval_spin = QSpinBox()
        interval_spin.setRange(5, 3600)
        interval_spin.setSuffix(" сек")
        interval_spin.setValue(settings["auto_patch_interval"])
        interval_spin.setEnabled(settings["auto_patch"])
        auto_patch_cb.toggled.connect(interval_spin.setEnabled)
        int_row.addWidget(interval_spin)
        int_row.addStretch(1)
        ga_lay.addLayout(int_row)

        auto_restart_cb = QCheckBox("Автоматически закрывать и перезапускать Antigravity при патчинге/откате")
        auto_restart_cb.setChecked(settings["auto_restart"])
        ga_lay.addWidget(auto_restart_cb)

        ga_lay.addWidget(QLabel("Исполняемый файл для запуска (необязательно — определяется автоматически):"))
        exe_row = QHBoxLayout()
        restart_edit = QLineEdit(settings["restart_cmd"])
        restart_edit.setPlaceholderText("Автоопределение из запущенного процесса или корня программы")
        btn_browse_exe = QPushButton("Обзор...")
        btn_clear_exe = QPushButton("Сбросить")

        def browse_exe() -> None:
            start_dir = root_edit.text().strip() or ""
            f, _ = QFileDialog.getOpenFileName(
                dlg, "Выберите исполняемый файл Antigravity", start_dir, "Программы (*.exe);;Все файлы (*.*)"
            )
            if f:
                restart_edit.setText(f)

        btn_browse_exe.clicked.connect(browse_exe)
        btn_clear_exe.clicked.connect(lambda: restart_edit.setText(""))
        exe_row.addWidget(restart_edit, 1)
        exe_row.addWidget(btn_browse_exe)
        exe_row.addWidget(btn_clear_exe)
        ga_lay.addLayout(exe_row)
        layout.addWidget(grp_auto)

        # --- Группа: Общие параметры ---
        grp_gen = QGroupBox("Общие параметры")
        gg_lay = QVBoxLayout(grp_gen)
        gg_lay.setSpacing(6)

        skip_node_cb = QCheckBox("Без Node.js (пропустить проверку синтаксиса node --check)")
        skip_node_cb.setChecked(settings["skip_node"])
        no_dns_cb = QCheckBox("Без DNS (режим VPN / только локальный патч)")
        no_dns_cb.setChecked(settings["no_dns"])
        autostart_cb = QCheckBox("Автозапуск ag-unblock с Windows")
        autostart_cb.setChecked(_is_autostart_enabled())
        gg_lay.addWidget(skip_node_cb)
        gg_lay.addWidget(no_dns_cb)
        gg_lay.addWidget(autostart_cb)
        layout.addWidget(grp_gen)

        layout.addStretch(1)

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.button(QDialogButtonBox.StandardButton.Save).setText("Сохранить")
        buttons.button(QDialogButtonBox.StandardButton.Cancel).setText("Отмена")
        buttons.accepted.connect(dlg.accept)
        buttons.rejected.connect(dlg.reject)
        layout.addWidget(buttons)

        if dlg.exec() == QDialog.DialogCode.Accepted:
            updated = save_settings({
                "app_root": root_edit.text().strip(),
                "skip_node": skip_node_cb.isChecked(),
                "no_dns": no_dns_cb.isChecked(),
                "auto_patch": auto_patch_cb.isChecked(),
                "auto_patch_interval": interval_spin.value(),
                "auto_restart": auto_restart_cb.isChecked(),
                "restart_cmd": restart_edit.text().strip(),
            })
            settings.update(updated)
            last_auto_fail_key = None

            _set_autostart(autostart_cb.isChecked())
            act_autostart.blockSignals(True)
            act_autostart.setChecked(autostart_cb.isChecked())
            act_autostart.blockSignals(False)

            sync_auto_patch_ui()
            run_task(lambda: cmd_status(no_dns=settings["no_dns"]), title="Проверка статуса...")
            if settings["auto_patch"]:
                QTimer.singleShot(800, check_auto_patch)

    for label, fn, is_primary, title, mutating in [
        ("Статус", lambda: cmd_status(no_dns=settings["no_dns"]), False, "Проверка статуса...", False),
        (
            "Применить",
            lambda: cmd_apply(skip_node=settings["skip_node"], auto_restart=settings["auto_restart"]),
            True,
            "Применение патчей...",
            True,
        ),
        ("Откатить", open_revert_dialog, False, "Откат...", True),
        ("Сеть", lambda rp: cmd_verify(no_dns=settings["no_dns"], on_progress=rp), False, "Проверка сети...", False),
        ("Подбор DNS", lambda rp: cmd_dns_rotate(on_progress=rp), False, "Подбор DNS...", False),
        ("Перезапуск", lambda: cmd_restart(), False, "Перезапуск программы...", True),
    ]:
        btn = QPushButton(label)
        if is_primary:
            btn.setObjectName("primaryBtn")
        btn.setCursor(Qt.CursorShape.PointingHandCursor)
        if label == "Откатить":
            btn.clicked.connect(open_revert_dialog)
        else:
            btn.clicked.connect(lambda _checked=False, f=fn, t=title, m=mutating: run_task(f, title=t, mutating=m))
        bar_layout.addWidget(btn)
        action_buttons.append(btn)

    bar_layout.addStretch(1)
    settings_btn = QPushButton("Настройки")
    settings_btn.setCursor(Qt.CursorShape.PointingHandCursor)
    settings_btn.clicked.connect(open_settings_dialog)
    bar_layout.addWidget(settings_btn)
    action_buttons.append(settings_btn)

    def show_window() -> None:
        win.showNormal()
        win.activateWindow()
        win.raise_()

    def quit_app() -> None:
        nonlocal force_quit, closing
        force_quit = True
        closing = True
        auto_timer.stop()
        tray.hide()
        app.quit()

    def on_tray_auto_patch_toggled(checked: bool) -> None:
        nonlocal last_auto_fail_key
        updated = save_settings({"auto_patch": checked})
        settings.update(updated)
        last_auto_fail_key = None
        sync_auto_patch_ui()
        if checked:
            QTimer.singleShot(500, check_auto_patch)

    act_open = QAction("Открыть", tray_menu)
    act_open.triggered.connect(show_window)
    act_status = QAction("Статус", tray_menu)
    act_status.triggered.connect(lambda: run_task(lambda: cmd_status(no_dns=settings["no_dns"]), title="Проверка статуса..."))
    act_apply = QAction("Применить", tray_menu)
    act_apply.triggered.connect(
        lambda: run_task(
            lambda: cmd_apply(skip_node=settings["skip_node"], auto_restart=settings["auto_restart"]),
            title="Применение патчей...",
            mutating=True,
        )
    )
    act_restart = QAction("Перезапустить программу", tray_menu)
    act_restart.triggered.connect(lambda: run_task(lambda: cmd_restart(), title="Перезапуск программы...", mutating=True))
    act_auto_patch = QAction("Автопатчинг", tray_menu)
    act_auto_patch.setCheckable(True)
    act_auto_patch.setChecked(settings["auto_patch"])
    act_auto_patch.toggled.connect(on_tray_auto_patch_toggled)
    act_autostart = QAction("Автозапуск с Windows", tray_menu)
    act_autostart.setCheckable(True)
    act_autostart.setChecked(_is_autostart_enabled())
    act_autostart.toggled.connect(_set_autostart)
    act_settings = QAction("Настройки...", tray_menu)
    act_settings.triggered.connect(lambda: (show_window(), open_settings_dialog()))
    act_quit = QAction("Выход", tray_menu)
    act_quit.triggered.connect(quit_app)

    tray_menu.addAction(act_open)
    tray_menu.addAction(act_status)
    tray_menu.addAction(act_apply)
    tray_menu.addAction(act_restart)
    tray_menu.addSeparator()
    tray_menu.addAction(act_auto_patch)
    tray_menu.addAction(act_autostart)
    tray_menu.addAction(act_settings)
    tray_menu.addSeparator()
    tray_menu.addAction(act_quit)
    tray.setContextMenu(tray_menu)

    def on_tray_activated(reason) -> None:
        if reason in (
            QSystemTrayIcon.ActivationReason.Trigger,
            QSystemTrayIcon.ActivationReason.DoubleClick,
        ):
            if win.isVisible():
                win.hide()
            else:
                show_window()

    tray.activated.connect(on_tray_activated)

    poll_timer = QTimer(win)
    poll_timer.setInterval(60_000)
    poll_timer.timeout.connect(refresh_status_only)

    def on_about_to_quit() -> None:
        nonlocal closing
        closing = True
        poll_timer.stop()
        auto_timer.stop()
        tray.hide()

    app.aboutToQuit.connect(on_about_to_quit)
    QGuiApplication.styleHints().colorSchemeChanged.connect(lambda _s: apply_theme())

    apply_theme()
    sync_auto_patch_ui()
    if has_tray:
        tray.show()
    win.show()

    orig_stdout, orig_stderr = sys.stdout, sys.stderr
    sys.stdout, sys.stderr = stdout_proxy, stderr_proxy
    try:
        poll_timer.start()
        QTimer.singleShot(50, lambda: run_task(lambda: cmd_status(no_dns=settings["no_dns"]), title="Проверка статуса..."))
        if settings["auto_patch"]:
            QTimer.singleShot(1500, check_auto_patch)
        return app.exec()
    finally:
        closing = True
        sys.stdout, sys.stderr = orig_stdout, orig_stderr


def _parse_flag_values(argv: list[str], flag: str) -> list[str]:
    out: list[str] = []
    i = 0
    while i < len(argv):
        if argv[i] == flag and i + 1 < len(argv):
            out.append(argv[i + 1])
            i += 2
        else:
            i += 1
    return out


def main() -> int:
    if len(sys.argv) < 2 or sys.argv[1] in ("gui", "--gui"):
        return run_gui()
    cmd = sys.argv[1]
    flags = set(sys.argv[2:])
    cfg = load_settings()
    extra = [_clean_path(p) for p in _parse_flag_values(sys.argv[2:], "--path")]
    extra_dns = _parse_flag_values(sys.argv[2:], "--dns")
    targets = _parse_flag_values(sys.argv[2:], "--target")
    roots = _parse_flag_values(sys.argv[2:], "--root")
    app_root = _clean_path(roots[-1]) if roots else None
    intervals = _parse_flag_values(sys.argv[2:], "--interval")
    interval = int(intervals[-1]) if intervals and intervals[-1].isdigit() else cfg["auto_patch_interval"]
    no_dns = "--no-dns" in flags or cfg["no_dns"]
    skip_node = "--no-node" in flags or cfg["skip_node"]
    auto_restart = "--restart" in flags or cfg["auto_restart"]

    if cmd == "status":
        return cmd_status(extra, no_dns=no_dns, app_root=app_root)
    if cmd == "apply":
        return cmd_apply(
            skip_node=skip_node,
            extra_paths=extra,
            app_root=app_root,
            auto_restart=auto_restart,
        )
    if cmd == "revert":
        return cmd_revert(extra, targets=targets or None, app_root=app_root, auto_restart=auto_restart)
    if cmd in ("auto", "watch"):
        return cmd_auto(
            interval=interval,
            skip_node=skip_node,
            extra_paths=extra,
            app_root=app_root,
            auto_restart=auto_restart,
        )
    if cmd == "restart":
        return cmd_restart(app_root=app_root, extra_paths=extra)
    if cmd == "set-root" and len(sys.argv) >= 3:
        msg = set_app_root(sys.argv[2])
        print(msg)
        return 1 if msg.startswith("ошибка:") else 0
    if cmd == "clear-root":
        print(set_app_root(""))
        return 0
    if cmd == "verify":
        return cmd_verify(no_dns=no_dns)
    if cmd in ("dns", "dns-rotate"):
        return cmd_dns_rotate(extra_dns)
    if cmd == "add-path" and len(sys.argv) >= 3:
        print(save_custom_path(sys.argv[2]))
        return 0
    if cmd == "add-dns" and len(sys.argv) >= 3:
        msg = save_custom_resolver(sys.argv[2])
        print(msg)
        return 1 if msg.startswith("ошибка:") else 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main())
