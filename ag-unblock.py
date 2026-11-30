#!/usr/bin/env python3
"""
ag-unblock — обход региональных ограничений Antigravity в РФ.

Суть: блокировка двухуровневая, и ломается только верхний уровень.

1. Клиентский гейт.
   Сервер возвращает в ответе loadCodeAssist поле failureDetails с
   вариантом "ineligible". Клиент на это поле завязывает проверку:
   показывает "аккаунт недоступен", пустой userTier и модели
   "Unavailable". Имя поля - литерал в бинаре language_server (и в
   JS-бандле IDE). Переименование "ineligible" -> "inexigible"
   (та же длина, 10 байт) делает так, что клиент это поле больше не
   узнаёт и идёт дальше как обычно. Размер бинаря и смещения не
   меняются, поэтому файл остаётся валидным.

2. Серверный гейт по IP.
   Ошибка FAILED_PRECONDITION "User location is not supported for the
   API use" приходит по TCP-соединению к gate-хостам. Обходится
   DNS-подменой или системным VPN: имя разрешается в адрес зарубежного
   фронтенда Google, поэтому соединение приходит с поддерживаемого IP.
   TLS остаётся подлинным (сертификат Google), перехвата и подмены
   сертификатов нет. Настраивается отдельно на уровне системы —
   проверить можно командой verify.

Что НЕ делается: системный DNS не меняется, прокси/свой VPN не
поднимается, сертификаты не ставятся.

Команды:
  status [--no-dns]   - что пропатчено, что нет, и что с сетью
  apply               - наложить патчи (с бэкапами)
  revert [--target X] - откатить всё или выборочно цели, совпадающие с X
  verify [--no-dns]   - сетевая проверка: DNS-подмена + TLS + ответ сервера
  dns / dns-rotate    - ротация бесплатных и добавленных DNS-узлов для поиска лучшего
  add-dns <резолвер>  - добавить DNS-резолвер (DoH URL https://... или IP[:порт])
"""

import base64
import hashlib
import io
import ipaddress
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
from pathlib import Path

# --- патч клиентского гейта ------------------------------------------------

OLD = b"ineligible"
NEW = b"inexigible"  # та же длина (10 байт) - смещения в бинаре сохраняются

# Правка IDE (JS): клиентский обработчик отказа по ineligible.
# Регулярка и подстановка - те же, что в Unlocker (confeden/Antigravity),
# проверены на сборке IDE 2.7.0.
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

# --- пути ------------------------------------------------------------------

def _real_home() -> Path:
    sudo_user = os.environ.get("SUDO_USER")
    if sudo_user and sudo_user != "root" and getattr(os, "geteuid", lambda: -1)() == 0:
        try:
            import pwd
            return Path(pwd.getpwnam(sudo_user).pw_dir)
        except Exception:
            pass
    return Path.home()


HOME = _real_home()
DEFAULT_BIN_TARGETS = [
    Path("/opt/antigravity-Linux/resources/bin/language_server"),  # Antigravity 2.0
    HOME / ".gemini/bin/agy",      # Antigravity CLI и бэкенд IDE (OneLS)
    HOME / ".local/bin/agy",
]

DEFAULT_JS_TARGETS = [
    Path("/opt/antigravity-ide-Linux/resources/app/out/main.js"),
]

# Бэкапы и пользовательские пути лежат рядом с инструментом.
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
    s = raw.strip().strip('"').strip("'")
    if s == "~":
        return HOME
    if s.startswith("~/"):
        return HOME / s[2:]
    return Path(s).expanduser()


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
                for pat in ("language_server*", "agy"):
                    for f in sorted(sub.glob(pat)):
                        if f.is_file() and f.suffix.lower() not in (".json", ".js", ".txt", ".tmp"):
                            bins.append(f)
        main_js = p / "resources" / "app" / "out" / "main.js"
        if main_js.is_file():
            jss.append(main_js)
    return bins, jss


def _dedup(paths: list[Path]) -> list[Path]:
    seen: set[str] = set()
    out: list[Path] = []
    for p in paths:
        k = str(p)
        if k not in seen:
            seen.add(k)
            out.append(p)
    return out


def collect_targets(extra_paths: list[Path] | None = None) -> tuple[list[Path], list[Path]]:
    bins = list(DEFAULT_BIN_TARGETS)
    jss = list(DEFAULT_JS_TARGETS)
    for cp in load_saved_paths() + (extra_paths or []):
        cb, cj = expand_custom_path(cp)
        bins.extend(cb)
        jss.extend(cj)
    return _dedup(bins), _dedup(jss)


def save_custom_path(raw: str) -> str:
    p = _clean_path(raw)
    if not p.exists():
        return f"путь не найден: {p}"
    bins, jss = expand_custom_path(p)
    existing = [str(x) for x in load_saved_paths()]
    if str(p) not in existing:
        with PATHS_FILE.open("a", encoding="utf-8") as f:
            f.write(f"{p}\n")
    found = len(bins) + len(jss)
    return f"добавлено: {p} (найдено целей: {found})"


def backup_key(p: Path) -> str:
    return hashlib.sha1(str(p.resolve()).encode()).hexdigest()[:12]


def backup(p: Path) -> Path:
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    dst = BACKUP_DIR / f"{p.name}.{backup_key(p)}"
    shutil.copy2(p, dst)
    return dst


def write_atomic(p: Path, data: bytes) -> None:
    tmp = p.with_name(p.name + ".ag-unblock.tmp")
    try:
        st = p.stat()
        tmp.write_bytes(data)
        os.chmod(tmp, st.st_mode)
        if getattr(os, "geteuid", lambda: -1)() == 0:
            os.chown(tmp, st.st_uid, st.st_gid)
        os.replace(tmp, p)
    except OSError:
        tmp.unlink(missing_ok=True)
        raise


# --- бинари ----------------------------------------------------------------

def patch_binary(p: Path) -> str:
    if not p.exists():
        return "нет файла"
    data = p.read_bytes()
    n_old = data.count(OLD)
    n_new = data.count(NEW)
    if n_new and not n_old:
        return f"уже пропатчен ({n_new} вхожд.)"
    if not n_old:
        return "литерал не найден - нечего патчить"
    try:
        backup(p)
        write_atomic(p, data.replace(OLD, NEW))
    except OSError as e:
        return f"ОШИБКА: {e}"
    return f"пропатчено вхождений: {n_old}"


def revert_binary(p: Path) -> str:
    b = BACKUP_DIR / f"{p.name}.{backup_key(p)}"
    if not b.exists():
        return "бэкапа нет"
    try:
        write_atomic(p, b.read_bytes())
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
            if c == 92:  # '\\'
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
            if c == 92:  # '\\'
                pos += 2
                continue
            if c == 91:  # '['
                in_class = True
            elif c == 93 and in_class:  # ']'
                in_class = False
            elif c == 47 and not in_class:  # '/'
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
        if c in (39, 34):  # ' or "
            i = skip_quoted(i, c)
            prev_sig = b'"'
            continue
        if c == 96:  # `
            i += 1
            while i < n:
                tc = src[i]
                if tc == 92:
                    i += 2
                    continue
                if tc == 96:
                    i += 1
                    break
                if tc == 36 and i + 1 < n and src[i + 1] == 123:  # ${
                    depth += 1
                    tpl_brace_depths.append(depth)
                    i += 2
                    prev_sig = b"{"
                    break
                i += 1
            else:
                prev_sig = b"`"
            continue
        if c == 47 and i + 1 < n:  # /
            nc = src[i + 1]
            if nc == 47:  # //
                nl = src.find(b"\n", i + 2)
                i = n if nl == -1 else nl + 1
                continue
            if nc == 42:  # /*
                end = src.find(b"*/", i + 2)
                i = n if end == -1 else end + 2
                continue
            if is_regex_start():
                i = skip_regex(i)
                prev_sig = b"/"
                continue
        if c == 123:  # {
            depth += 1
            prev_sig = b"{"
            i += 1
            continue
        if c == 125:  # }
            if tpl_brace_depths and depth == tpl_brace_depths[-1]:
                tpl_brace_depths.pop()
                depth -= 1
                i += 1
                # continue template string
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


def patch_js(p: Path) -> str:
    """Правка IDE: обработчик входа не должен упираться в ineligible.

    Подмена участка сохраняет баланс скобок: заменяемый участок оставляет
    тело функции открытым (net +1), значит и замена должна давать net +1,
    иначе весь бандл перестаёт парситься.
    """
    if not p.exists():
        return "нет файла"
    data = p.read_bytes()
    if _is_js_patched(data):
        return "уже пропатчен"
    orig = data
    changed = []

    m = JS_RE_AUTH.search(data)
    if m:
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
        data = data[: m.start()] + payload + data[end_pos:]
        changed.append("auth-flow")

    if data == orig:
        return "сигнатура не найдена"

    # Проверка синтаксиса ДО записи на диск: сломанный бандл не запустится.
    # Имя временного файла обязательно с расширением .js - node --check
    # отказывается проверять файлы с другими расширениями.
    tmp = p.with_name(p.stem + ".ag-unblock-check.js")
    try:
        tmp.write_bytes(data)
        r = subprocess.run(["node", "--check", str(tmp)],
                           capture_output=True, text=True, timeout=120)
    except FileNotFoundError:
        return "node не найден - запись пропущена (нужна проверка синтаксиса)"
    except subprocess.TimeoutExpired:
        return "ОТКАЗ: таймаут проверки node --check, файл не тронут"
    except OSError as e:
        return f"ОШИБКА: {e}"
    finally:
        tmp.unlink(missing_ok=True)
    if r.returncode != 0:
        return "ОТКАЗ: синтаксис не проходит проверку, файл не тронут"

    try:
        backup(p)
        write_atomic(p, data)
    except OSError as e:
        return f"ОШИБКА: {e}"
    return "пропатчено: " + ", ".join(changed)


def revert_js(p: Path) -> str:
    b = BACKUP_DIR / f"{p.name}.{backup_key(p)}"
    if not b.exists():
        return "бэкапа нет"
    try:
        write_atomic(p, b.read_bytes())
    except OSError as e:
        return f"ОШИБКА: {e}"
    return "откачено"


# --- сеть ------------------------------------------------------------------

def resolve(host: str, family: int = socket.AF_INET) -> list[str]:
    try:
        out = subprocess.run(["getent", "ahosts", host],
                             capture_output=True, text=True, timeout=10).stdout
    except Exception:
        return []
    ips = []
    for line in out.splitlines():
        ip = line.split()[0]
        is_v6 = ":" in ip
        if family == socket.AF_INET and is_v6:
            continue
        if family == socket.AF_INET6 and not is_v6:
            continue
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


# --- команды ---------------------------------------------------------------

def cmd_status(extra_paths: list[Path] | None = None, no_dns: bool = False) -> int:
    bins, jss = collect_targets(extra_paths)
    print("=== Клиентский гейт: патч ineligible -> inexigible ===")
    for p in bins:
        if not p.exists():
            print(f"  {p}\n      нет файла")
            continue
        d = p.read_bytes()
        n_old = d.count(OLD)
        n_new = d.count(NEW)
        ok = n_new and not n_old
        print(f"  {p}\n"
              f"      ineligible={n_old}  inexigible={n_new}"
              f"  -> {'ПРОПАТЧЕН' if ok else 'НЕ ПРОПАТЧЕН'}")

    print("\n=== IDE: JS-обработчик отказа ===")
    for p in jss:
        if not p.exists():
            print(f"  {p}\n      нет файла")
            continue
        d = p.read_bytes()
        # Признак правки: в бандле больше нет исходной сигнатуры
        # (обработчик переписан) и есть маркер MARKER.
        patched = _is_js_patched(d)
        print(f"  {p}\n      -> {'ПРОПАТЧЕН' if patched else 'НЕ ПРОПАТЧЕН'}")

    if no_dns:
        print("\n=== Сеть: пропущено (режим без DNS) ===")
        return 0

    print("\n=== Сеть: DNS-подмена gate-хостов (ничего не меняем) ===")
    for h in GATE_HOSTS + [AUTH_HOST]:
        ips = resolve(h)
        ips6 = resolve(h, socket.AF_INET6)
        all_ips = ips + ips6
        print(f"  {h}\n      {', '.join(all_ips) if all_ips else 'НЕ РАЗРЕШАЕТСЯ'}")
    return 0


def cmd_apply(extra_paths: list[Path] | None = None) -> int:
    bins, jss = collect_targets(extra_paths)
    ok = True
    print("=== Бинари ===")
    for p in bins:
        res = patch_binary(p)
        print(f"  {p}: {res}")
        if not res.startswith(("пропатчено", "уже пропатчен", "нет файла")):
            ok = False
    print("\n=== IDE JS ===")
    for p in jss:
        res = patch_js(p)
        print(f"  {p}: {res}")
        if not res.startswith(("пропатчено", "уже пропатчен", "нет файла")):
            ok = False
    print(f"\nБэкапы: {BACKUP_DIR}")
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


def list_revert_targets(extra_paths: list[Path] | None = None) -> list[tuple[str, Path, bool, bool]]:
    bins, jss = collect_targets(extra_paths)
    items: list[tuple[str, Path, bool, bool]] = []
    for p in bins:
        if p.exists() or backup_path(p).is_file():
            patched = False
            if p.is_file():
                d = p.read_bytes()
                patched = bool(d.count(NEW) and not d.count(OLD))
            items.append(("bin", p, patched, backup_path(p).is_file()))
    for p in jss:
        if p.exists() or backup_path(p).is_file():
            patched = _is_js_patched(p.read_bytes()) if p.is_file() else False
            items.append(("js", p, patched, backup_path(p).is_file()))
    return items


def cmd_revert(extra_paths: list[Path] | None = None, targets: list[str] | None = None) -> int:
    bins, jss = collect_targets(extra_paths)
    if targets:
        bins = [p for p in bins if _matches_target(p, targets)]
        jss = [p for p in jss if _matches_target(p, targets)]
        if not bins and not jss:
            print(f"Цели для отката не найдены: {', '.join(targets)}")
            return 1
    ok = True
    for p in bins:
        res = revert_binary(p)
        print(f"  {p}: {res}")
        if res.startswith("ОШИБКА"):
            ok = False
    for p in jss:
        res = revert_js(p)
        print(f"  {p}: {res}")
        if res.startswith("ОШИБКА"):
            ok = False
    return 0 if ok else 1


def cmd_verify(no_dns: bool = False, on_progress=None) -> int:
    ok = True
    daily_ip = ""
    if not no_dns:
        print("=== DNS-подмена + TLS ===")
        hosts = GATE_HOSTS + [AUTH_HOST]
        for idx, h in enumerate(hosts, 1):
            if on_progress:
                on_progress(f"Проверка DNS + TLS ({idx}/{len(hosts)})...")
            ips = resolve(h)
            ips6 = resolve(h, socket.AF_INET6)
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
                info6 = cert_info(h, ip6)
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
            info = cert_info(h, ip)
            print(f"  {h}\n      {ip}\n      сертификат: {info}")
            if "Google" not in info:
                print("      ВНИМАНИЕ: сертификат не Google")
                if "timeout" in info.lower() or "timed out" in info.lower() or "10060" in info:
                    print("      ПОДСКАЗКА: таймаут TLS handshake — проверьте TUN/MTU (в Happ: Sing-box вместо Xray TUN) или DPI/корп. VPN")
                ok = False
    else:
        print("=== DNS-подмена: пропущено (режим без DNS) ===")

    print("\n=== Внешний IP и геолокация Google ===")
    if on_progress:
        on_progress("Проверка внешнего IP и геолокации...")
    cf4 = cf_trace(socket.AF_INET)
    cf6 = cf_trace(socket.AF_INET6)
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

    g_country = google_geo_country()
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


def run_gui() -> int:
    try:
        import tkinter as tk
        from tkinter import filedialog, scrolledtext, simpledialog
    except Exception:
        print("tkinter не найден — используйте CLI-команды.")
        print(__doc__)
        return 2

    try:
        root = tk.Tk()
    except tk.TclError:
        print("Нет графической сессии — используйте CLI-команды.")
        print(__doc__)
        return 2

    root.title("ag-unblock")
    root.geometry("780x520")
    root.configure(bg="#18181b")

    top = tk.Frame(root, bg="#18181b")
    top.pack(fill=tk.X, padx=12, pady=(10, 6))
    tk.Label(top, text="ag-unblock (Linux)", fg="#f4f4f5", bg="#18181b",
             font=("TkDefaultFont", 13, "bold")).pack(side=tk.LEFT)
    status_lbl = tk.Label(top, text="", fg="#a1a1aa", bg="#18181b", font=("TkDefaultFont", 9))
    status_lbl.pack(side=tk.RIGHT)
    no_dns_var = tk.BooleanVar(value=False)
    tk.Checkbutton(
        top, text="Без DNS", variable=no_dns_var,
        bg="#18181b", fg="#e4e4f5", selectcolor="#27272a",
        activebackground="#18181b", activeforeground="#ffffff",
    ).pack(side=tk.RIGHT, padx=(0, 12))

    btns = tk.Frame(root, bg="#18181b")
    btns.pack(fill=tk.X, padx=12, pady=6)

    log = scrolledtext.ScrolledText(
        root, bg="#09090b", fg="#e4e4e7", insertbackground="#e4e4e7",
        font=("Monospace", 10), relief=tk.FLAT, padx=8, pady=8, state=tk.DISABLED
    )
    log.pack(fill=tk.BOTH, expand=True, padx=12, pady=6)

    action_buttons: list[tk.Button] = []
    closing = False
    task_lock = threading.Lock()
    task_gen = 0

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

    def on_close() -> None:
        nonlocal closing
        closing = True
        root.destroy()

    root.protocol("WM_DELETE_WINDOW", on_close)

    def clear_log() -> None:
        log.configure(state=tk.NORMAL)
        log.delete("1.0", tk.END)
        log.configure(state=tk.DISABLED)

    def append_chunk(text: str) -> None:
        log.configure(state=tk.NORMAL)
        log.insert(tk.END, text)
        log.see(tk.END)
        log.configure(state=tk.DISABLED)

    class _TkStream:
        def __init__(self, gen: int):
            self._gen = gen

        def write(self, s: str) -> int:
            if s and not closing:
                def _ui() -> None:
                    if not closing and self._gen == task_gen:
                        try:
                            append_chunk(s)
                        except tk.TclError:
                            pass
                try:
                    root.after(0, _ui)
                except (tk.TclError, RuntimeError):
                    pass
            return len(s)

        def flush(self) -> None:
            pass

    def run_task(fn, title: str = "Выполняется...") -> None:
        nonlocal task_gen
        if closing:
            return
        with task_lock:
            task_gen += 1
            my_gen = task_gen
        clear_log()
        status_lbl.configure(text=title)

        def report_progress(msg: str) -> None:
            if not closing:
                def _ui() -> None:
                    if not closing and my_gen == task_gen:
                        try:
                            status_lbl.configure(text=msg)
                        except tk.TclError:
                            pass
                try:
                    root.after(0, _ui)
                except (tk.TclError, RuntimeError):
                    pass

        def worker() -> None:
            stream = _TkStream(my_gen)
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

            def done() -> None:
                if closing or my_gen != task_gen:
                    return
                try:
                    status_lbl.configure(text="Готово")
                except tk.TclError:
                    pass

            if not closing:
                try:
                    root.after(0, done)
                except (tk.TclError, RuntimeError):
                    pass

        threading.Thread(target=worker, daemon=True).start()

    def open_revert_dialog() -> None:
        items = list_revert_targets()
        if not items:
            run_task(lambda: print("Цели для отката не найдены."), title="Откат")
            return
        dlg = tk.Toplevel(root)
        dlg.title("Выборочный откат")
        dlg.geometry("560x320")
        dlg.configure(bg="#18181b")
        tk.Label(dlg, text="Выберите файлы для отката:", bg="#18181b", fg="#f4f4f5").pack(anchor="w", padx=12, pady=8)
        vars_list: list[tuple[tk.BooleanVar, Path]] = []
        for kind, p, patched, has_bak in items:
            v = tk.BooleanVar(value=patched and has_bak)
            state_s = f"{'пропатчен' if patched else 'не пропатчен'}, {'бэкап есть' if has_bak else 'нет бэкапа'}"
            cb = tk.Checkbutton(
                dlg, text=f"[{kind}] {p.name} ({state_s}) — {p}",
                variable=v, bg="#18181b", fg="#e4e4e7", selectcolor="#27272a",
                activebackground="#18181b", activeforeground="#ffffff", anchor="w",
            )
            if not (has_bak or patched):
                cb.configure(state=tk.DISABLED)
            cb.pack(fill=tk.X, padx=12, pady=2)
            vars_list.append((v, p))

        def do_revert() -> None:
            selected = [str(p) for v, p in vars_list if v.get()]
            dlg.destroy()
            if selected:
                run_task(lambda: cmd_revert(targets=selected), title="Откат выбранного...")

        btn_row = tk.Frame(dlg, bg="#18181b")
        btn_row.pack(fill=tk.X, padx=12, pady=10)
        tk.Button(btn_row, text="Откатить выбранное", command=do_revert, bg="#2563eb", fg="#ffffff", relief=tk.FLAT, padx=10, pady=4).pack(side=tk.RIGHT)
        tk.Button(btn_row, text="Отмена", command=dlg.destroy, bg="#27272a", fg="#f4f4f5", relief=tk.FLAT, padx=10, pady=4).pack(side=tk.RIGHT, padx=(0, 8))

    def add_folder() -> None:
        d = filedialog.askdirectory(title="Выберите папку установки Antigravity / IDE")
        if d:
            msg = save_custom_path(d)
            run_task(lambda: (print(msg + "\n"), cmd_status(no_dns=no_dns_var.get())), title="Проверка статуса...")

    def add_dns() -> None:
        val = simpledialog.askstring(
            "Добавить DNS-резолвер",
            "DoH URL (https://...) или IP[:порт] (можно: Имя | адрес):",
            parent=root,
        )
        if val and val.strip():
            msg = save_custom_resolver(val)
            run_task(lambda rp: (print(msg + "\n"), cmd_dns_rotate(on_progress=rp)), title="Подбор DNS...")

    for label, fn, bg, title in [
        ("Статус", lambda: cmd_status(no_dns=no_dns_var.get()), "#27272a", "Проверка статуса..."),
        ("Применить патч", cmd_apply, "#2563eb", "Применение патчей..."),
        ("Откатить", open_revert_dialog, "#27272a", "Откат..."),
        ("Проверить сеть", lambda rp: cmd_verify(no_dns=no_dns_var.get(), on_progress=rp), "#27272a", "Проверка сети..."),
        ("Подбор DNS", lambda rp: cmd_dns_rotate(on_progress=rp), "#27272a", "Подбор DNS..."),
        ("+ Папка", add_folder, "#27272a", ""),
        ("+ DNS", add_dns, "#27272a", ""),
    ]:
        if label == "+ Папка":
            cmd = add_folder
        elif label == "+ DNS":
            cmd = add_dns
        elif label == "Откатить":
            cmd = open_revert_dialog
        else:
            cmd = lambda f=fn, t=title: run_task(f, title=t)
        b = tk.Button(btns, text=label, command=cmd,
                      bg=bg, fg="#f4f4f5", activebackground="#3f3f46",
                      activeforeground="#ffffff", relief=tk.FLAT, padx=12, pady=6,
                      cursor="hand2")
        b.pack(side=tk.LEFT, padx=(0, 8))
        action_buttons.append(b)

    orig_stdout, orig_stderr = sys.stdout, sys.stderr
    sys.stdout, sys.stderr = stdout_proxy, stderr_proxy
    try:
        root.after(100, lambda: run_task(cmd_status))
        root.mainloop()
    finally:
        closing = True
        sys.stdout, sys.stderr = orig_stdout, orig_stderr
    return 0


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
    targets = _parse_flag_values(sys.argv[2:], "--target")
    no_dns = "--no-dns" in flags
    if cmd == "status":
        return cmd_status(extra, no_dns=no_dns)
    if cmd == "apply":
        return cmd_apply(extra)
    if cmd == "revert":
        return cmd_revert(extra, targets=targets or None)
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
