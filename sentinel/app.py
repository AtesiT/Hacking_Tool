"""Sentinel: главное меню + быстрый неинтерактивный режим."""
from __future__ import annotations

import argparse
import sys
from datetime import datetime
from pathlib import Path

from . import __version__
from .core import ui
from .core.profiles import PROFILES, get_profile
from .core.report import SEVERITY_RU, SEVERITY_STYLE, Report
from .core.targets import LEGAL_SHORT, parse_target
from .modules import netdiscover, passlab, portscan, vulncheck, webcheck, wifiscan

MENU = [
    ("1", "🌐 Поиск хостов в сети", "кто жив: ping + ARP (модуль netdiscover)"),
    ("2", "🔌 Сканирование портов", "мини-nmap: порты, сервисы, баннеры"),
    ("3", "📶 Wi-Fi аудит", "сети рядом, шифрование, гид по aircrack"),
    ("4", "🔑 Лаборатория паролей", "стойкость своего пароля + демо-брутфорс"),
    ("5", "🌍 Проверка веб-сайта", "заголовки, TLS-сертификат, скрытые пути"),
    ("6", "🛡️ Анализ уязвимостей", "разбор находок скана по базе правил"),
    ("7", "📊 Профиль сканирования", "Невидимка / Обычный / Штурм"),
    ("8", "📝 Отчёт", "просмотр и сохранение MD/JSON/HTML"),
    ("9", "❓ Справка", "что делает каждый пункт"),
    ("0", "Выход", ""),
]


def new_ctx(profile_key: str = "normal") -> dict:
    profile = get_profile(profile_key)
    return {"profile": profile, "report": Report(profile=profile.name),
            "last_hosts": [], "last_scan": {}, "last_wifi": []}


def show_menu(ctx: dict) -> None:
    c = ui.console()
    p = ctx["profile"]
    counts = ctx["report"].counts()
    total = sum(counts.values())
    c.print(f"\n[bold]Профиль:[/bold] {p.icon} {p.name} "
            f"[dim](потоков: {p.threads}, таймаут: {p.conn_timeout}с)[/dim]   "
            f"[bold]Находок в отчёте:[/bold] {total}")
    for key, name, desc in MENU:
        tail = f" [dim]— {desc}[/dim]" if desc else ""
        c.print(f"  [bold cyan]{key}[/bold cyan]  {name}{tail}")


def switch_profile(ctx: dict) -> None:
    ui.title("📊 Профиль сканирования")
    for key, p in PROFILES.items():
        mark = "👉" if key == ctx["profile"].key else "  "
        ui.console().print(f"{mark} [bold]{key}[/bold] — {p.icon} {p.name}: {p.desc}")
        ui.console().print(f"     [dim]{p.hint}[/dim]")
    choice = ui.ask_choice("Выберите профиль", choices=list(PROFILES.keys()),
                           default=ctx["profile"].key)
    ctx["profile"] = PROFILES[choice]
    ctx["report"].profile = PROFILES[choice].name
    ui.ok(f"Включён профиль «{PROFILES[choice].name}».")
    ui.pause()


def show_report(ctx: dict) -> None:
    from rich.table import Table
    ui.title("📝 Отчёт сессии")
    report: Report = ctx["report"]
    counts = report.counts()
    line = "  ".join(f"[{SEVERITY_STYLE[s]}]{SEVERITY_RU[s]}: {counts[s]}[/{SEVERITY_STYLE[s]}]"
                     for s in ("critical", "high", "medium", "low", "info"))
    ui.console().print(f"Находок: {line}")
    if report.targets:
        ui.console().print(f"[dim]Цели: {', '.join(report.targets)}[/dim]")
    findings = report.sorted_findings()
    if findings:
        table = Table(title=f"Последние {min(15, len(findings))} из {len(findings)}")
        table.add_column("Важность")
        table.add_column("Находка")
        table.add_column("Цель")
        for f in findings[:15]:
            style = SEVERITY_STYLE.get(f.severity, "")
            table.add_row(f"[{style}]{SEVERITY_RU[f.severity]}[/{style}]",
                          f"[bold]{f.title}[/bold]", f.target)
        ui.console().print(table)
    else:
        ui.console().print("[dim]Пока пусто — запустите сканирование.[/dim]")
    if findings and ui.ask_yesno("Сохранить отчёт в файлы (MD+JSON+HTML)?", default=True):
        stamp = datetime.now().strftime("%Y%m%d_%H%M")
        base = Path("reports") / f"sentinel_{stamp}"
        saved = report.save(base)
        for p in saved:
            ui.console().print(f"  💾 {p}")
        ui.ok("Готово! HTML можно открыть в браузере.")
    ui.pause()


HELP_TEXT = """
[bold]1. Поиск хостов[/bold] — пингуем сеть, смотрим кто жив. Начните с этого.
[bold]2. Сканирование портов[/bold] — стучимся в порты найденных хостов, читаем баннеры.
[bold]3. Wi-Fi аудит[/bold] — список сетей рядом и их шифрование + инструкция про monitor mode.
[bold]4. Лаборатория паролей[/bold] — проверка стойкости [italic]своего[/italic] пароля и честное локальное демо перебора.
[bold]5. Проверка сайта[/bold] — заголовки безопасности, срок сертификата, служебные пути.
[bold]6. Анализ уязвимостей[/bold] — объясняет опасность найденного в пункте 2.
[bold]Профили[/bold]: 🥷 Невидимка — медленно и тихо; 🔍 Обычный — для учёбы; 📢 Штурм — быстро и шумно, только свой стенд.

[bold yellow]⚖️ Закон и этика:[/bold yellow] {legal}
Чужие сети без разрешения не трогаем: за это есть статьи УК (272–274).
""".strip()


def show_help() -> None:
    ui.title("❓ Справка")
    ui.console().print(HELP_TEXT.format(legal=LEGAL_SHORT))
    ui.pause()


def interactive(ctx: dict) -> None:
    ui.show_banner(__version__)
    actions = {"1": netdiscover.run, "2": portscan.run, "3": wifiscan.run,
               "4": passlab.run, "5": webcheck.run, "6": vulncheck.run}
    while True:
        show_menu(ctx)
        choice = ui.ask_choice("Ваш выбор", choices=[k for k, _, _ in MENU], default="1")
        try:
            if choice == "0":
                if ctx["report"].findings and ui.ask_yesno(
                        "В отчёте есть находки. Сохранить перед выходом?", default=True):
                    stamp = datetime.now().strftime("%Y%m%d_%H%M")
                    for p in ctx["report"].save(Path("reports") / f"sentinel_{stamp}"):
                        ui.console().print(f"  💾 {p}")
                ui.console().print("\n[bold cyan]До встречи! Сканируйте только своё. 🛡️[/bold cyan]")
                return
            if choice == "7":
                switch_profile(ctx)
            elif choice == "8":
                show_report(ctx)
            elif choice == "9":
                show_help()
            else:
                actions[choice](ctx)
        except KeyboardInterrupt:
            ui.console().print("\n[dim]Прервано, возвращаемся в меню…[/dim]")
        except EOFError:
            ui.console().print("\n[dim]Ввод закрыт, выходим…[/dim]")
            return


def quick_mode(args) -> int:
    """Неинтерактивный прогон: сеть/хост -> хосты -> порты -> анализ -> отчёт."""
    try:
        target = parse_target(args.quick)
    except ValueError as e:
        print(f"Ошибка цели: {e}")
        return 2
    if target.public and not args.allow_public:
        print("Цель публичная. Добавьте --allow-public, если это ваша сеть и есть разрешение.")
        print(LEGAL_SHORT)
        return 2
    ctx = new_ctx(args.profile)
    profile = ctx["profile"]
    report: Report = ctx["report"]
    report.note_target(target.label)
    print(f"Sentinel v{__version__} · профиль «{profile.name}» · цель: {target.label}")

    if len(target.ips) > 1:
        print(f"Пингуем {len(target.ips)} адресов…")
        hosts = netdiscover.discover(target.ips, profile)
        alive = [h.ip for h in hosts if h.alive]
        print(f"Живых: {len(alive)}: {', '.join(alive) or '—'}")
        report.add("netdiscover", target.label, "info",
                   f"Найдено живых хостов: {len(alive)}",
                   detail=", ".join(alive) or "пусто")
        scan_hosts = alive[:10]
        if len(alive) > 10:
            print("(порты проверим у первых 10)")
    else:
        scan_hosts = target.ips

    label, ports = portscan.PORT_SETS.get(args.ports, portscan.PORT_SETS["top100"])
    print(f"Сканируем порты ({label}, {len(ports)} шт.)…")
    for ip in scan_hosts:
        results = portscan.scan_host(ip, ports, profile)
        opened = [r for r in results if r.is_open]
        print(f"  {ip}: открыто {len(opened)}")
        for r in opened:
            print(f"    {r.port}/{r.service} {r.banner[:100]}")
            report.add("portscan", ip, "info", f"Открыт порт {r.port} ({r.service})",
                       detail=f"Баннер: {r.banner}" if r.banner else "")
        ctx["last_scan"][ip] = results
        for f in vulncheck.assess(ip, results):
            report.add("vulncheck", f["target"], f["severity"], f["title"],
                       f["detail"], f["recommendation"])
    counts = report.counts()
    print("Итог:", ", ".join(f"{SEVERITY_RU[s]}: {counts[s]}" for s in counts))
    if args.out:
        saved = report.save(args.out)
        for p in saved:
            print(f"💾 {p}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="sentinel",
                                 description="Sentinel — учебный аудит безопасности своей сети")
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    ap.add_argument("--quick", metavar="ЦЕЛЬ",
                    help="Быстрый прогон без меню: 192.168.1.0/24 или 192.168.1.1")
    ap.add_argument("--profile", default="normal", choices=list(PROFILES),
                    help="Профиль: stealth | normal | loud (по умолчанию normal)")
    ap.add_argument("--ports", default="top100", choices=list(portscan.PORT_SETS),
                    help="Набор портов для --quick (по умолчанию top100)")
    ap.add_argument("--out", metavar="ПУТЬ",
                    help="Куда сохранить отчёт (без расширения): reports/quick")
    ap.add_argument("--allow-public", action="store_true",
                    help="Разрешить публичную цель (только своя сеть с разрешением!)")
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.quick:
        return quick_mode(args)
    try:
        interactive(new_ctx(args.profile))
    except KeyboardInterrupt:
        print("\nВыход.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
