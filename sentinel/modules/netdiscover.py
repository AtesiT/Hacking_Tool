"""Модуль 1. Поиск живых хостов в сети (ping-sweep + ARP-таблица)."""
from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass

from rich.progress import BarColumn, Progress, SpinnerColumn, TextColumn
from rich.table import Table

from ..core import ui
from ..core.profiles import ScanProfile
from ..core.utils import IS_LINUX, ping_cmd, resolve_hostname, run_cmd, suggest_local_subnet

NAME = "netdiscover"
TITLE = "🌐 Поиск хостов"

_LAT_RE = re.compile(r"time[=<]\s*([\d.]+)\s*ms")


@dataclass
class HostInfo:
    ip: str
    alive: bool
    hostname: str = ""
    latency_ms: float | None = None


def ping_host(ip: str, timeout: int = 1) -> HostInfo:
    """Один ping. Жив ли хост + задержка."""
    rc, out, _ = run_cmd(ping_cmd(ip, timeout), timeout=timeout + 5)
    alive = rc == 0
    latency = None
    if alive:
        m = _LAT_RE.search(out)
        if m:
            try:
                latency = float(m.group(1))
            except ValueError:
                latency = None
    return HostInfo(ip=ip, alive=alive, latency_ms=latency)


def discover(ips: list[str], profile: ScanProfile, progress_cb=None) -> list[HostInfo]:
    """Пропинговать список адресов в несколько потоков."""
    results: list[HostInfo] = []
    workers = max(1, min(profile.threads, 64))
    done = 0
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(ping_host, ip, profile.ping_timeout): ip for ip in ips}
        for fut in as_completed(futures):
            try:
                results.append(fut.result())
            except Exception:
                results.append(HostInfo(ip=futures[fut], alive=False))
            done += 1
            if progress_cb:
                progress_cb(done, len(ips))
    # Имена — только для живых, тоже в потоках
    alive = [h for h in results if h.alive]
    if alive:
        with ThreadPoolExecutor(max_workers=min(20, len(alive))) as pool:
            names = list(pool.map(resolve_hostname, [h.ip for h in alive]))
        for h, n in zip(alive, names):
            h.hostname = n
    results.sort(key=lambda h: tuple(int(p) for p in h.ip.split(".")))
    return results


def get_arp_table() -> list[dict[str, str]]:
    """Соседи из ARP/neighbour-таблицы ОС (частая находка: то, что не отвечает на ping)."""
    rows: list[dict[str, str]] = []
    if IS_LINUX:
        rc, out, _ = run_cmd(["ip", "neigh", "show"])
        if rc == 0:
            for line in out.splitlines():
                parts = line.split()
                if len(parts) >= 5 and parts[1] == "dev":
                    rows.append({"ip": parts[0], "mac": parts[4] if "lladdr" in parts else "?",
                                 "iface": parts[2]})
            if rows:
                return rows
    rc, out, _ = run_cmd(["arp", "-a"])
    if rc != 0:
        return rows
    for line in out.splitlines():
        m = re.search(r"\(([\d.]+)\)\s+at\s+([0-9a-fA-F:]+)", line)
        if m:
            rows.append({"ip": m.group(1), "mac": m.group(2), "iface": ""})
    return rows


def show_hosts(hosts: list[HostInfo]) -> None:
    c = ui.console()
    alive = [h for h in hosts if h.alive]
    table = Table(title=f"Живых хостов: {len(alive)} из {len(hosts)}")
    table.add_column("IP", style="bold")
    table.add_column("Имя")
    table.add_column("Пинг")
    for h in alive:
        ping = f"{h.latency_ms:.1f} мс" if h.latency_ms is not None else "—"
        table.add_row(h.ip, h.hostname or "[dim]—[/dim]", ping)
    c.print(table)


def run(ctx: dict) -> None:
    """Интерактивный запуск из меню."""
    ui.title(TITLE)
    ui.hint("Сначала ищем, кто вообще жив в сети. Тихо: обычный ping, "
            "которым пользуются и сисадмины. Если хост молчит — он может просто "
            "блокировать ping, тогда поможет ARP-таблица ниже.")
    target = ui.ask_target(default=suggest_local_subnet())
    if target is None:
        return
    profile: ScanProfile = ctx["profile"]
    c = ui.console()

    with Progress(SpinnerColumn(), TextColumn("[progress.description]{task.description}"),
                  BarColumn(), TextColumn("{task.completed}/{task.total}"),
                  transient=True, console=c) as bar:
        task = bar.add_task("Пингуем сеть…", total=len(target.ips))

        def cb(done: int, total: int) -> None:
            bar.update(task, completed=done)

        hosts = discover(target.ips, profile, cb)

    show_hosts(hosts)
    report = ctx["report"]
    report.note_target(target.label)
    alive = [h for h in hosts if h.alive]
    report.add(NAME, target.label, "info",
               f"Найдено живых хостов: {len(alive)}",
               detail=", ".join(h.ip for h in alive) or "пусто",
               recommendation="Открытые порты каждого хоста проверьте модулем 2.")
    ctx["last_hosts"] = alive

    arp = get_arp_table()
    if arp:
        t2 = Table(title="ARP-таблица (соседи, которых помнит ваш компьютер)")
        t2.add_column("IP")
        t2.add_column("MAC")
        t2.add_column("Интерфейс")
        for row in arp[:30]:
            t2.add_row(row["ip"], row["mac"], row["iface"] or "—")
        c.print(t2)
        ui.hint("Неизвестный MAC в домашней сети — повод заглянуть в админку роутера "
                "и сверить список подключённых устройств.")
    ui.pause()
