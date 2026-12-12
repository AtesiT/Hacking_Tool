"""Модуль 3. Wi-Fi аудит: обзор сетей, оценка шифрования, гид по monitor mode."""
from __future__ import annotations

import re
from dataclasses import dataclass

from rich.table import Table

from ..core import ui
from ..core.utils import IS_LINUX, IS_MAC, run_cmd, which

NAME = "wifiscan"
TITLE = "📶 Wi-Fi аудит"

_BSSID_RE = re.compile(r"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}")


@dataclass
class WifiNet:
    ssid: str
    bssid: str
    channel: str
    signal: str  # уже в процентах строкой
    security: str


def _pct(value: str) -> str:
    value = value.strip().replace("%", "")
    try:
        return f"{max(0, min(100, int(value)))}%"
    except ValueError:
        try:  # RSSI в dBm (-30..-90) -> проценты
            dbm = int(value)
            return f"{max(0, min(100, 2 * (dbm + 100)))}%"
        except ValueError:
            return "?"


def scan_nmcli() -> list[WifiNet] | None:
    if not which("nmcli"):
        return None
    rc, out, _ = run_cmd(["nmcli", "-t", "-f", "SSID,BSSID,CHAN,SIGNAL,SECURITY",
                          "dev", "wifi", "list", "--rescan", "yes"], timeout=30)
    if rc != 0:
        return None
    nets: list[WifiNet] = []
    for line in out.splitlines():
        if not line.strip():
            continue
        safe = line.replace("\\:", "\x00")  # SSID может содержать ':'
        parts = safe.split(":")
        if len(parts) < 5:
            continue
        ssid = ":".join(parts[:-4]).replace("\x00", ":")
        bssid, chan, sig, sec = parts[-4:]
        nets.append(WifiNet(ssid=ssid or "<скрытый>", bssid=bssid, channel=chan,
                            signal=_pct(sig), security=sec or "Open"))
    return nets


def scan_airport() -> list[WifiNet] | None:
    path = "/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport"
    rc, out, _ = run_cmd([path, "-s"], timeout=30)
    if rc != 0 or "SSID" not in out:
        return None
    nets: list[WifiNet] = []
    for line in out.splitlines()[1:]:
        m = _BSSID_RE.search(line)
        if not m:
            continue
        ssid = line[:m.start()].strip() or "<скрытый>"
        rest = line[m.end():].split()
        if len(rest) < 3:
            continue
        rssi, channel = rest[0], rest[1]
        security = " ".join(rest[4:]) if len(rest) > 4 else "Open"
        nets.append(WifiNet(ssid=ssid, bssid=m.group(0), channel=channel,
                            signal=_pct(rssi), security=security or "Open"))
    return nets


def scan_iw() -> list[WifiNet] | None:
    if not which("iw"):
        return None
    rc, out, _ = run_cmd(["iw", "dev"], timeout=10)
    iface = ""
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("Interface"):
            iface = line.split(None, 1)[1]
            break
    if not iface:
        return None
    rc, out, _ = run_cmd(["iw", "dev", iface, "scan"], timeout=40)
    if rc != 0:
        return None
    nets: list[WifiNet] = []
    cur: dict[str, str] = {}
    for line in out.splitlines():
        s = line.strip()
        if s.startswith("BSS "):
            if cur.get("ssid"):
                nets.append(WifiNet(ssid=cur.get("ssid", "<скрытый>"),
                                    bssid=cur.get("bssid", "?"),
                                    channel=cur.get("channel", "?"),
                                    signal=_pct(cur.get("signal", "?")),
                                    security=cur.get("security", "Open")))
            m = _BSSID_RE.search(s)
            cur = {"bssid": m.group(0) if m else "?", "security": "Open"}
        elif s.startswith("SSID:"):
            cur["ssid"] = s.split("SSID:", 1)[1].strip() or "<скрытый>"
        elif s.startswith("signal:"):
            cur["signal"] = s.split("signal:", 1)[1].split()[0]
        elif "DS Parameter set: channel" in s:
            cur["channel"] = s.rsplit("channel", 1)[1].strip()
        elif s in ("RSN:", "WPA:"):
            cur["security"] = ("WPA2" if s == "RSN:" else "WPA") \
                if cur.get("security") == "Open" else (cur["security"] + "+WPA2")
    if cur.get("ssid"):
        nets.append(WifiNet(ssid=cur.get("ssid", "<скрытый>"), bssid=cur.get("bssid", "?"),
                            channel=cur.get("channel", "?"), signal=_pct(cur.get("signal", "?")),
                            security=cur.get("security", "Open")))
    return nets


def scan() -> tuple[str, list[WifiNet], str]:
    """Вернуть (движок, сети, примечание)."""
    if IS_LINUX:
        nets = scan_nmcli()
        if nets is not None:
            return "nmcli", nets, ""
        nets = scan_iw()
        if nets is not None:
            return "iw", nets, "Показаны сети через iw (может требовать root)."
        return "none", [], "Не найдены nmcli/iw. Установите NetworkManager (nmcli) для сканирования."
    if IS_MAC:
        nets = scan_airport()
        if nets is not None:
            return "airport", nets, ""
        return "none", [], "Не удалось вызвать airport. На новых macOS нужен доступ к геолокации/Wi-Fi."
    return "none", [], "Сканирование Wi-Fi здесь поддержано только на Linux и macOS."


def rate_security(sec: str) -> tuple[str, str]:
    s = sec.upper()
    if "WPA3" in s:
        return "🟢", "WPA3 — отлично"
    if "WPA2" in s:
        return "🟡", "WPA2 — норма, держите длинный пароль"
    if "WPA" in s:
        return "🟠", "WPA — устарел, включите WPA2/WPA3 в роутере"
    if "WEP" in s:
        return "🔴", "WEP — взламывается за минуты, выключите!"
    return "🔴", "Открытая сеть — трафик виден всем рядом"


MONITOR_GUIDE_LINUX = (
    "Режим монитора (airmon-ng) нужен, чтобы [bold]видеть чужие handshake-пакеты[/bold] "
    "и тестировать [bold underline]только свой[/bold underline] Wi-Fi на стойкость пароля.\n\n"
    "1. Нужны: Linux + USB-адаптер с monitor mode (встроенные в ноутбуках чаще не умеют).\n"
    "2. [cyan]sudo apt install aircrack-ng[/cyan]\n"
    "3. [cyan]sudo airmon-ng check kill[/cyan] — остановить мешающие службы.\n"
    "4. [cyan]sudo airmon-ng start wlan0[/cyan] — включить monitor mode.\n"
    "5. [cyan]sudo airodump-ng wlan0mon[/cyan] — обзор сетей и клиентов.\n"
    "6. Handshake [bold]своей[/bold] сети → [cyan]aircrack-ng -w словарь.cap[/cyan] — проверка пароля.\n\n"
    "Атака deauth (отключение чужих клиентов) — это уже вмешательство в чужую сеть. "
    "Даже 'по приколу' — не надо."
)

MONITOR_GUIDE_MAC = (
    "На macOS полноценного monitor mode для aircrack нет: Apple закрыла доступ "
    "к низкоуровневому Wi-Fi. Варианты:\n\n"
    "1. Виртуалка/второй компьютер с Linux (Kali/Ubuntu) + USB Wi-Fi-адаптер.\n"
    "2. Для учёбы хватит и этого модуля + модуля 4 'Лаборатория паролей'."
)


def show_networks(nets: list[WifiNet]) -> None:
    table = Table(title=f"Найдено Wi-Fi сетей: {len(nets)}")
    table.add_column("Сеть (SSID)", style="bold")
    table.add_column("BSSID")
    table.add_column("Канал")
    table.add_column("Сигнал")
    table.add_column("Оценка")
    for n in sorted(nets, key=lambda x: x.signal, reverse=True):
        dot, verdict = rate_security(n.security)
        table.add_row(n.ssid, n.bssid, n.channel, n.signal, f"{dot} {verdict}\n[dim]{n.security}[/dim]")
    ui.console().print(table)


def run(ctx: dict) -> None:
    ui.title(TITLE)
    ui.hint("Просто смотрим эфир: какие сети рядом и чем они шифруются. "
            "Это пассивно и безопасно — как посмотреть на вывески магазинов с улицы.")
    engine, nets, note = scan()
    report = ctx["report"]
    if note and not nets:
        ui.warn(note)
        ui.pause()
        return
    if note:
        ui.console().print(f"[dim]{note}[/dim]")
    show_networks(nets)
    ctx["last_wifi"] = nets
    report.note_target("Wi-Fi эфир")
    for n in nets:
        dot, verdict = rate_security(n.security)
        sev = "high" if dot == "🔴" else ("medium" if dot == "🟠" else "info")
        if "Открытая" in verdict or "WEP" in verdict:
            report.add(NAME, n.ssid, sev, f"Слабая защита сети «{n.ssid}»: {verdict}",
                       detail=f"BSSID {n.bssid}, канал {n.channel}",
                       recommendation="Если это ваша сеть — включите WPA2/WPA3 с длинным паролем.")
    if IS_LINUX:
        ui.console().print(f"\n[bold]Режим монитора и aircrack (справка):[/bold]\n{MONITOR_GUIDE_LINUX}")
    elif IS_MAC:
        ui.console().print(f"\n[bold]Про monitor mode на macOS:[/bold]\n{MONITOR_GUIDE_MAC}")
    ui.hint("Стойкость пароля от Wi-Fi можно проверить в модуле 4 — "
            "без атак, по словарю слабых паролей.")
    ui.pause()
