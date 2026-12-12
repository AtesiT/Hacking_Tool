"""Модуль 6. Оценка опасности найденных сервисов по офлайн-правилам.

Это не magic-CVE-сканер, а честный учебный разбор: смотрим на открытые порты
и баннеры и объясняем, что обычно идёт не так. Безопасно: никаких эксплойтов.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from rich.table import Table

from ..core import ui
from .portscan import PortResult

NAME = "vulncheck"
TITLE = "🛡️ Анализ уязвимостей"


@dataclass
class Rule:
    ports: tuple[int, ...]
    severity: str
    title: str
    detail: str
    recommendation: str


RULES: list[Rule] = [
    Rule((23,), "high", "Telnet открыт",
         "Логин и пароль передаются открытым текстом — их видит любой в сети.",
         "Выключите Telnet, используйте SSH."),
    Rule((21,), "medium", "FTP открыт",
         "Классический FTP тоже гоняет пароли открыто; часто включён анонимный вход.",
         "Перейдите на SFTP, отключите anonymous."),
    Rule((135, 139, 445), "medium", "Windows-сеть доступна (RPC/NetBIOS/SMB)",
         "Через SMB светят шары и учётки; старые Windows уязвимы к сетевым червям.",
         "Закройте фаерволом для чужих, включите SMB-подпись, уберите гостевые шары."),
    Rule((3389,), "medium", "RDP доступен",
         "Удалённый рабочий стол — любимая цель подбора паролей.",
         "Только через VPN, NLA включён, сложные пароли, лимит попыток."),
    Rule((5900, 5800), "high", "VNC доступен",
         "У VNC слабое шифрование и короткие пароли.",
         "Только через SSH-туннель/VPN, длинный пароль."),
    Rule((6379,), "high", "Redis виден в сети",
         "По умолчанию Redis часто вообще без пароля.",
         "Включите requirepass, bind только на localhost, закройте фаерволом."),
    Rule((27017,), "high", "MongoDB видна в сети",
         "Открытые MongoDB регулярно уводят целиком (утёчки баз).",
         "Включите auth, bindIp на внутренние адреса, фаервол."),
    Rule((9200,), "high", "Elasticsearch API доступен",
         "Без xpack.security читать и удалять данные может кто угодно.",
         "Включите аутентификацию, закройте порт из внешнего мира."),
    Rule((11211,), "high", "Memcached доступен",
         "В Memcached нет авторизации по дизайну + его используют для DDoS-усиления.",
         "Слушать только localhost, закрыть UDP наружу."),
    Rule((3306, 5432, 1433, 1521), "medium", "СУБД видна в сети",
         "База данных напрямую в сети — лишняя поверхность атаки.",
         "Доступ только с серверов приложений, сильные пароли, фаервол."),
    Rule((2375,), "critical", "Docker API без шифрования!",
         "Порт 2375 без TLS = любой в сети запускает контейнеры на вашем хосте.",
         "Срочно закройте или переведите на TLS (порт 2376)."),
    Rule((111, 2049), "medium", "RPC/NFS доступны",
         "Проверьте экспорты NFS: no_root_squash и открытые шары — классика.",
         "Ограничьте хосты в /etc/exports, уберите лишнее."),
    Rule((25, 465, 587), "low", "Почтовый порт открыт",
         "Само по себе нормально для почтовика.",
         "Проверьте, что нет open relay (тест только на своём сервере!)."),
    Rule((53,), "low", "DNS по TCP доступен",
         "Обычно нормально (нужен для больших ответов и zone transfer).",
         "Запретите zone transfer чужим (allow-transfer)."),
]

WEB_PORTS = {80, 443, 3000, 5000, 8000, 8008, 8080, 8443, 8888, 9000}
_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _version_rules(port: int, banner: str) -> list[tuple[str, str, str, str]]:
    """Правила по версиям из баннеров. (severity, title, detail, rec)."""
    out = []
    b = banner or ""
    m = re.search(r"OpenSSH[_\s](\d+)\.(\d+)", b)
    if m:
        major, minor = int(m.group(1)), int(m.group(2))
        if (major, minor) < (7, 4):
            out.append(("medium", f"Старый OpenSSH {major}.{minor}",
                        f"Баннер: {b[:120]}",
                        "Обновите OpenSSH и отключите вход по паролю (только ключи)."))
        elif (major, minor) < (9, 0):
            out.append(("low", f"OpenSSH {major}.{minor} не самый свежий",
                        f"Баннер: {b[:120]}",
                        "Планово обновите, проверьте PermitRootLogin=no."))
    if port == 21 and "vsftpd 2.3.4" in b.lower():
        out.append(("critical", "vsftpd 2.3.4 — бэкдор!",
                        "В этой версии был встроенный бэкдор (порт 6200).",
                        "Срочно обновите/удалите vsftpd, проверьте хост на компрометацию."))
    m = re.search(r"[Aa]pache/(\d+)\.(\d+)", b)
    if m and (int(m.group(1)), int(m.group(2))) < (2, 4):
        out.append(("medium", f"Старый Apache {m.group(1)}.{m.group(2)}",
                    f"Баннер: {b[:120]}", "Обновите Apache до 2.4+, скройте версию."))
    m = re.search(r"nginx/(\d+)\.(\d+)", b)
    if m and (int(m.group(1)), int(m.group(2))) < (1, 14):
        out.append(("low", f"Староват nginx {m.group(1)}.{m.group(2)}",
                    f"Баннер: {b[:120]}", "Планово обновите nginx."))
    if port in (21,) and "filezilla" in b.lower():
        out.append(("low", "FileZilla Server по FTP",
                    "Убедитесь, что отключён анонимный доступ.",
                    "Проверьте настройки пользователей FileZilla."))
    return out


def assess(ip: str, results: list[PortResult]) -> list[dict]:
    """Оценить результаты сканирования хоста. Возвращает список находок-словарей."""
    findings: list[dict] = []
    opened = [r for r in results if r.is_open]

    def push(sev, title, detail="", rec=""):
        findings.append({"target": ip, "severity": sev, "title": title,
                         "detail": detail, "recommendation": rec})

    for r in opened:
        for rule in RULES:
            if r.port in rule.ports:
                push(rule.severity, f"{ip}:{r.port} — {rule.title}",
                     f"{rule.detail} Баннер: {r.banner[:150] if r.banner else '—'}",
                     rule.recommendation)
        for sev, title, detail, rec in _version_rules(r.port, r.banner):
            push(sev, f"{ip}:{r.port} — {title}", detail, rec)
        if r.port in WEB_PORTS and not any(f["title"].startswith(f"{ip}:{r.port}") for f in findings):
            push("info", f"{ip}:{r.port} — веб-сервис ({r.service})",
                 f"Баннер: {r.banner[:150] if r.banner else '—'}",
                 "Глубокая проверка — в модуле 5 (заголовки, TLS, пути).")
    findings.sort(key=lambda f: _SEV_RANK.get(f["severity"], 9))
    return findings


def run(ctx: dict) -> None:
    ui.title(TITLE)
    last_scan: dict[str, list[PortResult]] = ctx.get("last_scan") or {}
    if not last_scan:
        ui.warn("Пока нечего анализировать: сначала запустите модуль 2 (сканирование портов).")
        if ui.ask_yesno("Перейти к сканированию портов сейчас?", default=True):
            from . import portscan
            portscan.run(ctx)
            last_scan = ctx.get("last_scan") or {}
            if not last_scan:
                return
        else:
            return
    ui.hint("Сопоставляем открытые порты и версии с базой типовых проблем. "
            "Эксплойтов здесь нет — только объяснения и советы.")
    report = ctx["report"]
    all_findings: list[dict] = []
    for ip, results in last_scan.items():
        all_findings.extend(assess(ip, results))
    table = Table(title=f"Выводов: {len(all_findings)}")
    table.add_column("Важность", style="bold")
    table.add_column("Вывод")
    table.add_column("Что делать")
    from .report_styles import sev_text  # локальный импорт без цикла
    for f in all_findings:
        table.add_row(sev_text(f["severity"]), f"[bold]{f['title']}[/bold]\n[dim]{f['detail']}[/dim]",
                      f["recommendation"])
        report.add(NAME, f["target"], f["severity"], f["title"],
                   f["detail"], f["recommendation"])
    if all_findings:
        ui.console().print(table)
    else:
        ui.ok("Открытых портов нет — анализировать нечего. Так держать!")
    ui.pause()
