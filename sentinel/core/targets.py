"""Разбор целей сканирования + защита от случайных ошибок.

Понимает: 192.168.1.1 | 192.168.1.0/24 | 192.168.1.1-20 | example.com
Всё, что не является частной/локальной сетью, помечается как публичное —
программа попросит отдельное подтверждение.
"""
from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass, field

MAX_HOSTS = 512  # не даём новичку случайно вбить /16 на 65 тысяч адресов

LEGAL_SHORT = (
    "Сканируйте только свои сети и устройства либо сети, "
    "на проверку которых у вас есть письменное разрешение владельца."
)

_RANGE_RE = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3})\s*-\s*(\d{1,3}(?:\.\d{1,3}){0,3})$")


@dataclass
class Target:
    raw: str
    ips: list[str] = field(default_factory=list)
    label: str = ""
    public: bool = False

    @property
    def single(self) -> str | None:
        return self.ips[0] if len(self.ips) == 1 else None


def _is_public_ip(ip: str) -> bool:
    addr = ipaddress.ip_address(ip)
    return not (addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast)


def parse_target(raw: str) -> Target:
    """Разобрать строку цели. Кидает ValueError с понятным текстом."""
    raw = (raw or "").strip()
    if not raw:
        raise ValueError("Пустая цель. Пример: 192.168.1.0/24 или 192.168.1.1")

    # CIDR: 192.168.1.0/24
    if "/" in raw:
        try:
            net = ipaddress.ip_network(raw, strict=False)
        except ValueError:
            raise ValueError(f"Не похожа на сеть: {raw}. Пример: 192.168.1.0/24")
        if net.version != 4:
            raise ValueError("Пока поддерживается только IPv4.")
        count = net.num_addresses
        addrs = [str(net.network_address)] if count == 1 else [str(h) for h in net.hosts()]
        if not addrs:  # /31
            addrs = [str(a) for a in net]
        if len(addrs) > MAX_HOSTS:
            raise ValueError(
                f"Слишком большая сеть: {len(addrs)} адресов (лимит {MAX_HOSTS}). "
                "Возьмите подсеть поменьше, например /24."
            )
        return Target(raw=raw, ips=addrs, label=f"сеть {net} ({len(addrs)} адресов)",
                      public=any(_is_public_ip(i) for i in addrs))

    # Диапазон: 192.168.1.1-20 или 192.168.1.1-192.168.1.20
    m = _RANGE_RE.match(raw)
    if m:
        start_s, end_s = m.group(1), m.group(2)
        try:
            start = int(ipaddress.ip_address(start_s))
            if "." in end_s:
                end = int(ipaddress.ip_address(end_s))
            else:
                prefix = start_s.rsplit(".", 1)[0]
                end = int(ipaddress.ip_address(f"{prefix}.{end_s}"))
        except ValueError:
            raise ValueError(f"Непонятный диапазон: {raw}. Пример: 192.168.1.1-50")
        if end < start or end - start + 1 > MAX_HOSTS:
            raise ValueError(f"Диапазон слишком большой (лимит {MAX_HOSTS} адресов).")
        addrs = [str(ipaddress.ip_address(i)) for i in range(start, end + 1)]
        return Target(raw=raw, ips=addrs, label=f"диапазон {addrs[0]}–{addrs[-1]}",
                      public=any(_is_public_ip(i) for i in addrs))

    # Одиночный IP
    try:
        ipaddress.ip_address(raw)
        return Target(raw=raw, ips=[raw], label=f"хост {raw}", public=_is_public_ip(raw))
    except ValueError:
        pass

    # Hostname
    try:
        ip = socket.gethostbyname(raw)
    except Exception:
        raise ValueError(f"Не могу распознать цель: {raw} (не IP, не сеть, имя не резолвится)")
    return Target(raw=raw, ips=[ip], label=f"{raw} ({ip})", public=_is_public_ip(ip))
