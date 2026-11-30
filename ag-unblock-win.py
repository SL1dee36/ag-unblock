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
  status              - состояние целей и DNS
  apply [--no-node]   - наложить патчи (--no-node пропускает node --check, если node не установлен)
  revert              - откатить всё из backup/
  verify              - проверка DNS-подмены, TLS-сертификата Google и ответа gate-хоста
  dns / dns-rotate    - ротация бесплатных и добавленных DNS-узлов для поиска лучшего
  add-dns <резолвер>  - добавить DNS-резолвер (DoH URL https://... или IP[:порт])
"""

import base64
import hashlib
import io
import ipaddress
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
from concurrent.futures import ThreadPoolExecutor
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
MARKER = b"// UNLOCKED-BY-AG-UNBLOCK"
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
    bins: list[Path] = []
    jss: list[Path] = []
    if p.is_file():
        if p.suffix.lower() == ".js":
            jss.append(p)
        else:
            bins.append(p)
        return bins, jss
    if p.is_dir():
        for sub in (p / "resources" / "bin", p / "resources" / "app" / "extensions" / "antigravity" / "bin", p / "bin", p):
            if sub.is_dir():
                for pat in ("language_server*.exe", "agy.exe"):
                    for f in sorted(sub.glob(pat)):
                        if f.is_file():
                            bins.append(f)
        main_js = p / "resources" / "app" / "out" / "main.js"
        if main_js.is_file():
            jss.append(main_js)
    return bins, jss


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


def find_bin_targets(extra_paths: list[Path] | None = None) -> list[Path]:
    home = Path.home()
    candidates: list[Path] = [
        home / ".gemini" / "bin" / "agy.exe",
        home / ".local" / "bin" / "agy.exe",
        home / ".gemini" / "antigravity" / "bin" / "language_server.exe",
        home / ".gemini" / "antigravity" / "bin" / "language_server_windows_x64.exe",
    ]
    for root in _win_roots():
        candidates.append(root / "agy.exe")
        for sub in (
            root / "resources" / "bin",
            root / "resources" / "app" / "extensions" / "antigravity" / "bin",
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
    return existing if existing else _dedup(candidates[:4])


def find_js_targets(extra_paths: list[Path] | None = None) -> list[Path]:
    candidates = [r / "resources" / "app" / "out" / "main.js" for r in _win_roots()]
    for cp in load_saved_paths() + (extra_paths or []):
        _, cj = expand_custom_path(cp)
        candidates.extend(cj)
    existing = [p for p in _dedup(candidates) if p.is_file()]
    return existing if existing else _dedup(candidates[:2])


# --- бэкапы и атомарная запись ---------------------------------------------

def backup_key(p: Path) -> str:
    return hashlib.sha1(str(p.resolve()).lower().encode()).hexdigest()[:12]


def backup(p: Path) -> Path:
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    dst = BACKUP_DIR / f"{p.name}.{backup_key(p)}"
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
) -> list[dict]:
    global _ROTATION_OFFSET
    resolvers = all_dns_resolvers(extra_resolvers)
    if not resolvers:
        return []
    with _ROTATION_LOCK:
        shift = _ROTATION_OFFSET % len(resolvers)
        _ROTATION_OFFSET += 1
    rotated = resolvers[shift:] + resolvers[:shift]
    with ThreadPoolExecutor(max_workers=min(8, len(rotated))) as pool:
        results = list(pool.map(lambda item: probe_dns_resolver(item[0], item[1], host), rotated))
    results.sort(key=lambda r: (not r["ok"], r["total_ms"], r["dns_ms"]))
    return results


# --- команды ---------------------------------------------------------------

def cmd_status(extra_paths: list[Path] | None = None) -> int:
    print("=== Клиентский гейт: патч ineligible -> inexigible ===")
    for p in find_bin_targets(extra_paths):
        if not p.exists():
            print(f"  {p}\n      нет файла")
            continue
        n_old, n_new = _count_bin_markers(p)
        ok = n_new and not n_old
        print(f"  {p}\n"
              f"      ineligible={n_old}  inexigible={n_new}"
              f"  -> {'ПРОПАТЧЕН' if ok else 'НЕ ПРОПАТЧЕН'}")

    print("\n=== IDE: JS-обработчик отказа ===")
    for p in find_js_targets(extra_paths):
        if not p.exists():
            print(f"  {p}\n      нет файла")
            continue
        d = p.read_bytes()
        patched = _is_js_patched(d)
        print(f"  {p}\n      -> {'ПРОПАТЧЕН' if patched else 'НЕ ПРОПАТЧЕН'}")

    print("\n=== Сеть: DNS-подмена gate-хостов (системный резолвер) ===")
    for h in GATE_HOSTS + [AUTH_HOST]:
        ips = resolve(h)
        ips6 = resolve(h, socket.AF_INET6)
        all_ips = ips + ips6
        print(f"  {h}\n      {', '.join(all_ips) if all_ips else 'НЕ РАЗРЕШАЕТСЯ'}")
    return 0


def cmd_apply(skip_node: bool = False, extra_paths: list[Path] | None = None) -> int:
    ok = True
    print("=== Бинари ===")
    for p in find_bin_targets(extra_paths):
        res = patch_binary(p)
        print(f"  {p}: {res}")
        if not res.startswith(("пропатчено", "уже пропатчен", "нет файла")):
            ok = False
    print("\n=== IDE JS ===")
    for p in find_js_targets(extra_paths):
        res = patch_js(p, skip_node=skip_node)
        print(f"  {p}: {res}")
        if not res.startswith(("пропатчено", "уже пропатчен", "нет файла")):
            ok = False
    print(f"\nБэкапы: {BACKUP_DIR}")
    print("Перезапустите Antigravity / Antigravity IDE.")
    return 0 if ok else 1


def cmd_revert(extra_paths: list[Path] | None = None) -> int:
    ok = True
    for p in find_bin_targets(extra_paths):
        res = revert_binary(p)
        print(f"  {p}: {res}")
        if res.startswith("ОШИБКА"):
            ok = False
    for p in find_js_targets(extra_paths):
        res = revert_js(p)
        print(f"  {p}: {res}")
        if res.startswith("ОШИБКА"):
            ok = False
    return 0 if ok else 1


def _verify_host(h: str) -> tuple[str, list[str], list[str], str | None]:
    ips = resolve(h)
    ips6 = resolve(h, socket.AF_INET6)
    target = ips[0] if ips else (ips6[0] if ips6 else None)
    info = cert_info(h, target) if target and not target.startswith("127.") else None
    return h, ips, ips6, info


def cmd_verify() -> int:
    ok = True
    daily_ip = ""
    hosts = GATE_HOSTS + [AUTH_HOST]
    with ThreadPoolExecutor(max_workers=8) as pool:
        host_futs = [pool.submit(_verify_host, h) for h in hosts]
        cf4_fut = pool.submit(cf_trace, socket.AF_INET)
        cf6_fut = pool.submit(cf_trace, socket.AF_INET6)
        geo_fut = pool.submit(google_geo_country)
        host_results = [f.result() for f in host_futs]
        cf4 = cf4_fut.result()
        cf6 = cf6_fut.result()
        g_country = geo_fut.result()

    print("=== DNS-подмена + TLS ===")
    for h, ips, ips6, info in host_results:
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

    if daily_ip and is_direct_google_ip(daily_ip) and loc4.upper() in BLOCKED_COUNTRIES:
        print(f"  ВНИМАНИЕ: нет ни VPN, ни DNS-подмены — трафик идёт напрямую из {loc4}")
        ok = False
    if loc4 and loc4.upper() not in BLOCKED_COUNTRIES and loc6.upper() in BLOCKED_COUNTRIES:
        print(f"  ВНИМАНИЕ: утечка IPv6 мимо VPN ({loc6})")
        ok = False
    if g_country and g_country.upper() in BLOCKED_COUNTRIES and loc4 and loc4.upper() not in BLOCKED_COUNTRIES:
        print(f"  ВНИМАНИЕ: Google считает ваш VPN-сервер российским ({g_country}) — смените сервер/локацию или используйте DNS-подмену")
        ok = False

    print("\n=== Ответ сервера (401 = запрос дошёл до Google) ===")
    h = "daily-cloudcode-pa.googleapis.com"
    if daily_ip and not daily_ip.startswith("127."):
        resp, ms = probe_gate_timed(h, daily_ip)
        print(f"  {h} ({ms} мс): {resp[:220]}")
        if "UNAUTHENTICATED" not in resp and '"code": 401' not in resp:
            print("      ВНИМАНИЕ: не 401")
            ok = False
    print("\nИтог:", "ОК" if ok else "есть проблемы")
    return 0 if ok else 1


def cmd_dns_rotate(extra_resolvers: list[str] | None = None) -> int:
    host = GATE_HOSTS[0]
    print(f"=== Ротация DNS-узлов (поиск лучшего для {host}) ===")
    results = rotate_dns_resolvers(extra_resolvers, host=host)
    if not results:
        print("  Список DNS-узлов пуст.")
        return 1
    for r in results:
        ip_s = r["ip"] or "—"
        if r["ok"]:
            timing = f"{r['total_ms']} мс (DNS {r['dns_ms']} + Gate {r['gate_ms']})"
        elif r["gate_ms"]:
            timing = f"{r['total_ms']} мс (DNS {r['dns_ms']} + Gate {r['gate_ms']})"
        else:
            timing = f"DNS {r['dns_ms']} мс"
        mark = "OK" if r["ok"] else "--"
        print(f"  [{mark}] {r['label']} ({r['target']})\n      IP: {ip_s} | {timing} | {r['status']}")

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


def _bypass_summary() -> tuple[str, str, str]:
    bins = [p for p in find_bin_targets() if p.is_file()]
    jss = [p for p in find_js_targets() if p.is_file()]
    bins_ok = bool(bins) and all(_is_bin_patched(p) for p in bins)
    jss_ok = (not jss) or all(_is_js_file_patched(p) for p in jss)
    local_ok = bins_ok and jss_ok

    ips = resolve("daily-cloudcode-pa.googleapis.com")
    ms = 0
    if not ips or ips[0].startswith("127."):
        gate_ok = False
    else:
        resp, ms = probe_gate_timed("daily-cloudcode-pa.googleapis.com", ips[0])
        gate_ok = "UNAUTHENTICATED" in resp or '"code": 401' in resp

    model_ts = _last_model_response_time()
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
        from PySide6.QtGui import QAction, QFont, QGuiApplication, QIcon, QPainter, QPixmap
        from PySide6.QtSvg import QSvgRenderer
        from PySide6.QtWidgets import (
            QApplication, QCheckBox, QFileDialog, QHBoxLayout, QInputDialog, QLabel, QMenu,
            QPlainTextEdit, QPushButton, QSystemTrayIcon, QVBoxLayout, QWidget,
        )
    except Exception:
        print("PySide6 не найден — используйте CLI-команды.")
        print(__doc__)
        return 2

    _detach_console()
    app = QApplication.instance() or QApplication(sys.argv[:1])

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
        finished = Signal(str)
        status_updated = Signal(str, str, str)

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
    win.resize(720, 410)
    win.setMinimumSize(620, 320)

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
    resp_lbl = QLabel("Последний ответ: —")
    status_layout.addWidget(status_dot)
    status_layout.addWidget(bypass_lbl)
    status_layout.addStretch(1)
    status_layout.addWidget(resp_lbl)
    root_layout.addLayout(status_layout)

    skip_node_cb = QCheckBox("Без Node.js")
    skip_node_cb.setChecked(False)

    action_buttons: list[QPushButton] = []
    bridge = _TaskBridge()
    closing = False
    busy_lock = threading.Lock()
    is_busy = False

    tray = QSystemTrayIcon(win)
    tray.setToolTip("ag-unblock")
    tray_menu = QMenu()

    def apply_theme() -> None:
        scheme = QGuiApplication.styleHints().colorScheme()
        is_dark = scheme == Qt.ColorScheme.Dark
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
        else:
            bg = "#f3f3f3"
            surface = "#ffffff"
            btn_bg = "#ffffff"
            btn_hover = "#e6e6e6"
            border = "#cccccc"
            text = "#000000"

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

        win.setStyleSheet(f"""
            QWidget {{
                background-color: {bg};
                color: {text};
                font-family: "Segoe UI";
                font-size: 9pt;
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
            }}
            QPlainTextEdit {{
                background-color: {surface};
                color: {text};
                border: 1px solid {border};
                border-radius: 4px;
                padding: 6px;
            }}
        """)

    def on_done(out: str) -> None:
        if closing:
            return
        log.setPlainText(out)
        for b in action_buttons:
            b.setEnabled(True)

    def on_status_updated(state: str, bypass_text: str, last_resp_text: str) -> None:
        if closing:
            return
        dot_color = {"ok": "#22c55e", "partial": "#eab308"}.get(state, "#ef4444")
        status_dot.setStyleSheet(f"color: {dot_color};")
        bypass_lbl.setText(bypass_text)
        resp_lbl.setText(last_resp_text)
        tray.setToolTip(f"ag-unblock — {bypass_text} | {last_resp_text}")

    bridge.finished.connect(on_done)
    bridge.status_updated.connect(on_status_updated)

    def run_task(fn) -> None:
        nonlocal is_busy
        if closing:
            return
        with busy_lock:
            if is_busy:
                return
            is_busy = True
        for b in action_buttons:
            b.setEnabled(False)
        log.setPlainText("Выполняется...\n")

        def worker() -> None:
            nonlocal is_busy
            buf = io.StringIO()
            stdout_proxy.set_target(buf)
            stderr_proxy.set_target(buf)
            try:
                fn()
            except Exception as e:
                buf.write(f"\nОшибка: {e}\n")
            finally:
                stdout_proxy.set_target(None)
                stderr_proxy.set_target(None)
            if not closing:
                bridge.finished.emit(buf.getvalue())
                try:
                    state, bypass_text, last_resp_text = _bypass_summary()
                    if not closing:
                        bridge.status_updated.emit(state, bypass_text, last_resp_text)
                except Exception:
                    pass
            with busy_lock:
                is_busy = False

        threading.Thread(target=worker, daemon=True).start()

    def refresh_status_only() -> None:
        nonlocal is_busy
        if closing:
            return
        with busy_lock:
            if is_busy:
                return
            is_busy = True

        def worker() -> None:
            nonlocal is_busy
            try:
                state, bypass_text, last_resp_text = _bypass_summary()
                if not closing:
                    bridge.status_updated.emit(state, bypass_text, last_resp_text)
            except Exception:
                pass
            finally:
                with busy_lock:
                    is_busy = False

        threading.Thread(target=worker, daemon=True).start()

    def add_folder() -> None:
        d = QFileDialog.getExistingDirectory(win, "Выберите папку установки Antigravity / IDE")
        if d:
            msg = save_custom_path(d)
            run_task(lambda: (print(msg + "\n"), cmd_status()))

    def add_dns() -> None:
        val, ok = QInputDialog.getText(
            win,
            "Добавить DNS-резолвер",
            "DoH URL (https://...) или IP[:порт] (можно: Имя | адрес):",
        )
        if ok and val.strip():
            msg = save_custom_resolver(val)
            run_task(lambda: (print(msg + "\n"), cmd_dns_rotate()))

    for label, fn, is_primary in [
        ("Статус", cmd_status, False),
        ("Применить", lambda: cmd_apply(skip_node=skip_node_cb.isChecked()), True),
        ("Откатить", cmd_revert, False),
        ("Сеть", cmd_verify, False),
        ("Подбор DNS", cmd_dns_rotate, False),
        ("+ Папка", add_folder, False),
        ("+ DNS", add_dns, False),
    ]:
        btn = QPushButton(label)
        if is_primary:
            btn.setObjectName("primaryBtn")
        btn.setCursor(Qt.CursorShape.PointingHandCursor)
        if label == "+ Папка":
            btn.clicked.connect(add_folder)
        elif label == "+ DNS":
            btn.clicked.connect(add_dns)
        else:
            btn.clicked.connect(lambda _checked=False, f=fn: run_task(f))
        bar_layout.addWidget(btn)
        action_buttons.append(btn)

    bar_layout.addStretch(1)
    bar_layout.addWidget(skip_node_cb)

    def show_window() -> None:
        win.showNormal()
        win.activateWindow()
        win.raise_()

    def quit_app() -> None:
        nonlocal force_quit, closing
        force_quit = True
        closing = True
        tray.hide()
        app.quit()

    act_open = QAction("Открыть", tray_menu)
    act_open.triggered.connect(show_window)
    act_status = QAction("Статус", tray_menu)
    act_status.triggered.connect(lambda: run_task(cmd_status))
    act_apply = QAction("Применить", tray_menu)
    act_apply.triggered.connect(lambda: run_task(lambda: cmd_apply(skip_node=skip_node_cb.isChecked())))
    act_autostart = QAction("Автозапуск с Windows", tray_menu)
    act_autostart.setCheckable(True)
    act_autostart.setChecked(_is_autostart_enabled())
    act_autostart.toggled.connect(_set_autostart)
    act_quit = QAction("Выход", tray_menu)
    act_quit.triggered.connect(quit_app)

    tray_menu.addAction(act_open)
    tray_menu.addAction(act_status)
    tray_menu.addAction(act_apply)
    tray_menu.addSeparator()
    tray_menu.addAction(act_autostart)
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
        tray.hide()

    app.aboutToQuit.connect(on_about_to_quit)
    QGuiApplication.styleHints().colorSchemeChanged.connect(lambda _s: apply_theme())

    apply_theme()
    if has_tray:
        tray.show()
    win.show()

    orig_stdout, orig_stderr = sys.stdout, sys.stderr
    sys.stdout, sys.stderr = stdout_proxy, stderr_proxy
    try:
        poll_timer.start()
        QTimer.singleShot(50, lambda: run_task(cmd_status))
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
    extra = [_clean_path(p) for p in _parse_flag_values(sys.argv[2:], "--path")]
    extra_dns = _parse_flag_values(sys.argv[2:], "--dns")
    if cmd == "status":
        return cmd_status(extra)
    if cmd == "apply":
        return cmd_apply(skip_node="--no-node" in flags, extra_paths=extra)
    if cmd == "revert":
        return cmd_revert(extra)
    if cmd == "verify":
        return cmd_verify()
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
