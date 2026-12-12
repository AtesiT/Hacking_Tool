"""Модуль 2. Сканирование TCP-портов + определение сервисов (мини-nmap)."""
from __future__ import annotations

import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass

from rich.progress import BarColumn, Progress, SpinnerColumn, TextColumn
from rich.table import Table

from ..core import ui
from ..core.profiles import ScanProfile
from ..core.utils import jitter

NAME = "portscan"
TITLE = "🔌 Сканирование портов"

# Порт -> название сервиса (порядок = популярность)
COMMON_PORTS: dict[int, str] = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 111: "RPCbind", 135: "MSRPC", 139: "NetBIOS",
    143: "IMAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS", 587: "SMTP-sub",
    631: "IPP/CUPS", 636: "LDAPS", 993: "IMAPS", 995: "POP3S", 1080: "SOCKS",
    1433: "MSSQL", 1521: "Oracle DB", 1723: "PPTP", 1883: "MQTT", 2049: "NFS",
    2181: "ZooKeeper", 2375: "Docker API", 2376: "Docker TLS", 2379: "etcd",
    3000: "HTTP-dev", 3128: "Squid proxy", 3268: "AD GlobalCat", 3306: "MySQL",
    3389: "RDP", 4369: "EPMD", 4505: "Salt", 5000: "Flask/UPnP", 5060: "SIP",
    5432: "PostgreSQL", 5555: "ADB Android", 5601: "Kibana", 5672: "RabbitMQ",
    5800: "VNC-HTTP", 5900: "VNC", 5985: "WinRM", 6000: "X11", 61616: "ActiveMQ",
    6379: "Redis", 6443: "Kubernetes", 8000: "HTTP-alt", 8006: "Proxmox",
    8008: "HTTP-alt", 8009: "AJP", 8080: "HTTP-proxy", 8089: "HTTP-alt",
    8090: "HTTP-alt", 8161: "ActiveMQ-admin", 8443: "HTTPS-alt", 8888: "HTTP-alt",
    9000: "Sonar/PHP-FPM", 9042: "Cassandra", 9090: "Cockpit/Prom", 9092: "Kafka",
    9200: "Elasticsearch", 10000: "Webmin", 10050: "Zabbix", 10250: "Kubelet",
    11211: "Memcached", 15672: "RabbitMQ-mgmt", 27017: "MongoDB",
}

TOP20 = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 995,
         1723, 3306, 3389, 5900, 8080, 8443]
TOP100 = list(COMMON_PORTS.keys())
WEB_PORTS = {80, 443, 3000, 5000, 8000, 8008, 8080, 8081, 8443, 8888, 9000}

PORT_SETS = {
    "top20": ("Топ-20 (быстро и тихо)", TOP20),
    "top100": ("Топ-100 популярных", TOP100),
    "top1024": ("Все порты 1–1024 (долго, шумно)", list(range(1, 1025))),
}


@dataclass
class PortResult:
    port: int
    is_open: bool
    service: str = ""
    banner: str = ""


def _grab_banner(sock: socket.socket, port: int, profile: ScanProfile) -> str:
    """Прочитать баннер сервиса, для веба — спросить HTTP-заголовки."""
    if not profile.banner_grab:
        return ""
    sock.settimeout(1.5)
    try:
        data = sock.recv(2048)
    except Exception:
        data = b""
    if not data and profile.http_probe and port in WEB_PORTS:
        try:
            sock.sendall(b"HEAD / HTTP/1.0\r\nHost: scan\r\n\r\n")
            data = sock.recv(2048)
        except Exception:
            data = b""
    try:
        text = data.decode("utf-8", errors="replace")
    except Exception:
        return ""
    one_line = " ".join(text.split())[:200]
    return one_line


def scan_one(ip: str, port: int, profile: ScanProfile) -> PortResult:
    delay = jitter(profile.delay_min, profile.delay_max)
    if delay:
        time.sleep(delay)
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(profile.conn_timeout)
    try:
        s.connect((ip, port))
    except Exception:
        try:
            s.close()
        except Exception:
            pass
        return PortResult(port=port, is_open=False)
    try:
        banner = _grab_banner(s, port, profile)
    finally:
        try:
            s.close()
        except Exception:
            pass
    return PortResult(port=port, is_open=True,
                      service=COMMON_PORTS.get(port, "?"), banner=banner)


def scan_host(ip: str, ports: list[int], profile: ScanProfile, progress_cb=None) -> list[PortResult]:
    results: list[PortResult] = []
    done = 0
    with ThreadPoolExecutor(max_workers=max(1, profile.threads)) as pool:
        futures = {pool.submit(scan_one, ip, p, profile): p for p in ports}
        for fut in as_completed(futures):
            try:
                results.append(fut.result())
            except Exception:
                results.append(PortResult(port=futures[fut], is_open=False))
            done += 1
            if progress_cb:
                progress_cb(done, len(ports))
    results.sort(key=lambda r: r.port)
    return results


def show_results(ip: str, results: list[PortResult]) -> list[PortResult]:
    c = ui.console()
    opened = [r for r in results if r.is_open]
    table = Table(title=f"{ip}: открыто портов {len(opened)} из {len(results)}")
    table.add_column("Порт", style="bold")
    table.add_column("Сервис")
    table.add_column("Баннер / заголовок")
    for r in opened:
        table.add_row(str(r.port), r.service or "?", r.banner or "[dim]молчит[/dim]")
    if opened:
        c.print(table)
    else:
        ui.ok("Открытых портов не найдено (хост может фильтровать пробы).")
    return opened


def run(ctx: dict) -> None:
    ui.title(TITLE)
    ui.hint("Сканируем TCP-порты: стучимся в каждый и слушаем ответ (баннер). "
            "Так nmap определяет сервисы. UDP здесь не трогаем — это отдельная тема.")
    last_hosts = ctx.get("last_hosts") or []
    default_host = last_hosts[0].ip if last_hosts else "127.0.0.1"
    target = ui.ask_target(default=default_host)
    if target is None:
        return
    if len(target.ips) > 5:
        ui.warn(f"Целей {len(target.ips)} — возьмём первые 5, иначе будет очень долго.")
    hosts = target.ips[:5]
    profile: ScanProfile = ctx["profile"]
    choice = ui.ask_choice("Набор портов",
                           choices=list(PORT_SETS.keys()),
                           default=profile.default_ports)
    label, ports = PORT_SETS[choice]
    ui.console().print(f"[dim]Набор: {label} — {len(ports)} портов, профиль «{profile.name}».[/dim]")

    report = ctx["report"]
    report.note_target(target.label)
    c = ui.console()
    for ip in hosts:
        with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"),
                      BarColumn(), TextColumn("{task.completed}/{task.total}"),
                      transient=True, console=c) as bar:
            task = bar.add_task(f"Сканируем {ip}…", total=len(ports))

            def cb(done: int, total: int, _t=task, _b=bar) -> None:
                _b.update(_t, completed=done)

            results = scan_host(ip, ports, profile, cb)
        opened = show_results(ip, results)
        ctx.setdefault("last_scan", {})[ip] = results
        for r in opened:
            report.add(NAME, ip, "info", f"Открыт порт {r.port} ({r.service or 'неизвестный сервис'})",
                       detail=f"Баннер: {r.banner}" if r.banner else "Баннер не получен.",
                       recommendation="Проверьте, нужен ли этот сервис, анализ — в модуле 6.")
    ui.hint("Дальше: модуль 6 оценит опасность найденных сервисов, "
            "а модуль 5 глубоко проверит веб-порты.")
    ui.pause()
