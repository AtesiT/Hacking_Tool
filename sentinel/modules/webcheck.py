"""Модуль 5. Проверка веб-сайта: заголовки, TLS-сертификат, скрытые пути."""
from __future__ import annotations

import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path

from rich.progress import BarColumn, Progress, SpinnerColumn, TextColumn
from rich.table import Table

from ..core import ui

NAME = "webcheck"
TITLE = "🌍 Проверка веб-сайта"

DATA_DIR = Path(__file__).resolve().parent.parent.parent / "data" / "wordlists"
DIRS_FILE = DATA_DIR / "small_dirs.txt"

UA = {"User-Agent": "Sentinel-Audit/0.1 (own-site security check)"}

SECURITY_HEADERS = {
    "strict-transport-security": ("HSTS", "заставляет браузер ходить только по HTTPS"),
    "content-security-policy": ("CSP", "ограничивает, откуда грузятся скрипты"),
    "x-frame-options": ("X-Frame-Options", "защита от clickjacking"),
    "x-content-type-options": ("X-Content-Type-Options", "защита от MIME-сниффинга"),
    "referrer-policy": ("Referrer-Policy", "контроль утечки Referer"),
}


def normalize_url(raw: str) -> str:
    raw = raw.strip()
    if not raw.startswith(("http://", "https://")):
        raw = "http://" + raw
    return raw


def fetch(url: str, timeout: int = 10) -> dict:
    req = urllib.request.Request(url, headers=UA, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return {"ok": True, "status": r.status, "url": r.url,
                    "headers": {k.lower(): v for k, v in r.headers.items()},
                    "snippet": r.read(2048).decode("utf-8", errors="replace")}
    except urllib.error.HTTPError as e:
        return {"ok": True, "status": e.code, "url": url,
                "headers": {k.lower(): v for k, v in (e.headers or {}).items()},
                "snippet": ""}
    except Exception as e:
        return {"ok": False, "error": f"{type(e).__name__}: {e}"}


def ssl_info(host: str, port: int = 443, timeout: int = 8) -> dict:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert() or {}
                cipher = tls.cipher()
                proto = tls.version()
    except Exception as e:
        return {"ok": False, "error": f"{type(e).__name__}: {e}"}
    end = None
    days_left = None
    if cert.get("notAfter"):
        try:
            end = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
            days_left = (end - datetime.utcnow()).days
        except ValueError:
            pass

    def _name(field):
        return ", ".join(f"{k}={v}" for items in cert.get(field, []) for k, v in items)

    return {"ok": True, "subject": _name("subject"), "issuer": _name("issuer"),
            "not_after": end.strftime("%Y-%m-%d") if end else "?",
            "days_left": days_left, "protocol": proto or "?",
            "cipher": cipher[0] if cipher else "?"}


def load_dir_wordlist() -> list[str]:
    try:
        return [l.strip() for l in DIRS_FILE.read_text(encoding="utf-8").splitlines()
                if l.strip() and not l.startswith("#")]
    except FileNotFoundError:
        return ["admin", "login", "backup", "api", "robots.txt"]


def _probe_dir(base: str, path: str, timeout: int) -> tuple[str, int | None, int]:
    url = base.rstrip("/") + "/" + path
    req = urllib.request.Request(url, headers=UA, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read(65536)
            return path, r.status, len(body)
    except urllib.error.HTTPError as e:
        return path, e.code, 0
    except Exception:
        return path, None, 0


def dir_enum(base: str, words: list[str], threads: int = 20,
             timeout: int = 6, progress_cb=None) -> list[tuple[str, int, int]]:
    found: list[tuple[str, int, int]] = []
    done = 0
    with ThreadPoolExecutor(max_workers=threads) as pool:
        futures = {pool.submit(_probe_dir, base, w, timeout): w for w in words}
        for fut in as_completed(futures):
            try:
                path, status, size = fut.result()
            except Exception:
                path, status, size = futures[fut], None, 0
            if status is not None and status != 404:
                found.append((path, status, size))
            done += 1
            if progress_cb:
                progress_cb(done, len(words))
    found.sort()
    return found


def guess_tech(headers: dict, snippet: str) -> str:
    bits = []
    if headers.get("server"):
        bits.append(f"Server: {headers['server']}")
    if headers.get("x-powered-by"):
        bits.append(f"Powered-By: {headers['x-powered-by']}")
    low = snippet.lower()
    for marker, name in [("wp-content", "WordPress"), ("joomla", "Joomla"),
                         ("drupal", "Drupal"), ("django", "Django"),
                         ("laravel", "Laravel"), ("react", "React"),
                         ("next.js", "Next.js"), ("nginx", "nginx")]:
        if marker in low and all(name not in b for b in bits):
            bits.append(f"похоже на {name}")
    return "; ".join(bits) if bits else "не опознано"


def run(ctx: dict) -> None:
    ui.title(TITLE)
    ui.hint("Проверяем сайт как врач: заголовки безопасности, срок TLS-сертификата "
            "и очевидные служебные пути. Только свой сайт или сайт с разрешением!")
    raw = ui.ask_text("Адрес сайта", default="https://example.com")
    if raw.strip() == "/q":
        return
    url = normalize_url(raw)
    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname or ""
    if not host:
        ui.error("Не могу понять адрес. Пример: https://mysite.local")
        return
    report = ctx["report"]
    report.note_target(url)
    c = ui.console()

    # 1. Заголовки
    with c.status("Запрашиваем главную страницу…"):
        resp = fetch(url)
    if not resp["ok"]:
        ui.error(f"Не удалось открыть сайт: {resp['error']}")
        ui.pause()
        return
    c.print(f"Статус: [bold]{resp['status']}[/bold] · Итоговый URL: {resp['url']}")
    c.print(f"Технологии: {guess_tech(resp['headers'], resp['snippet'])}")
    table = Table(title="Security-заголовки")
    table.add_column("Заголовок")
    table.add_column("Статус")
    table.add_column("Зачем")
    for hdr, (short, why) in SECURITY_HEADERS.items():
        present = hdr in resp["headers"]
        table.add_row(short, "[green]есть ✔[/green]" if present else "[red]нет ✘[/red]", why)
        if not present:
            report.add(NAME, url, "low", f"Нет заголовка {short}",
                       detail=f"{short}: {why}.",
                       recommendation=f"Добавьте {short} в конфиг веб-сервера.")
    c.print(table)
    if resp["url"].startswith("http://"):
        report.add(NAME, url, "medium", "Сайт доступен по HTTP без редиректа на HTTPS",
                   detail=f"Открылся {resp['url']}",
                   recommendation="Настройте редирект на HTTPS + HSTS.")

    # 2. TLS
    if parsed.scheme == "https" and host:
        with c.status("Читаем TLS-сертификат…"):
            cert = ssl_info(host, parsed.port or 443)
        if cert["ok"]:
            c.print(ui.kv_table("TLS-сертификат", [
                ("Кому", cert["subject"] or "?"),
                ("Кем выдан", cert["issuer"] or "?"),
                ("Действует до", cert["not_after"]),
                ("Осталось дней", str(cert["days_left"])),
                ("Протокол/шифр", f"{cert['protocol']} / {cert['cipher']}"),
            ]))
            if cert["days_left"] is not None and cert["days_left"] < 0:
                report.add(NAME, url, "high", "TLS-сертификат просрочен!",
                           recommendation="Срочно перевыпустите сертификат.")
            elif cert["days_left"] is not None and cert["days_left"] < 30:
                report.add(NAME, url, "medium",
                           f"Сертификат истекает через {cert['days_left']} дн.",
                           recommendation="Продлите сертификат заранее.")
        else:
            ui.warn(f"Не прочитали сертификат: {cert['error']}")

    # 3. Перебор путей
    if ui.ask_yesno("Поискать служебные пути (admin, backup, .git…)?", default=True):
        words = load_dir_wordlist()
        with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"),
                      BarColumn(), TextColumn("{task.completed}/{task.total}"),
                      transient=True, console=c) as bar:
            task = bar.add_task("Перебираем пути…", total=len(words))
            found = dir_enum(url, words, progress_cb=lambda d, t: bar.update(task, completed=d))
        if found:
            t2 = Table(title=f"Найдено путей: {len(found)} (404 скрыты)")
            t2.add_column("Путь", style="bold")
            t2.add_column("Статус")
            t2.add_column("Размер")
            for path, status, size in found:
                style = "red" if status == 200 else "yellow"
                t2.add_row(path, f"[{style}]{status}[/{style}]", str(size))
                sev = "medium" if status == 200 else "low"
                report.add(NAME, url, sev, f"Доступен путь /{path} (HTTP {status})",
                           detail=f"Размер ответа ~{size} байт.",
                           recommendation="Проверьте, должен ли этот путь быть публичным.")
            c.print(t2)
        else:
            ui.ok("Ничего интересного из короткого словаря не нашлось.")
    ui.pause()
