"""Профили сканирования: от тихого до агрессивного."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ScanProfile:
    key: str
    name: str
    icon: str
    desc: str
    threads: int          # параллельных потоков
    ping_timeout: int     # таймаут ping, сек
    conn_timeout: float   # таймаут TCP-подключения, сек
    delay_min: float      # пауза между пробами (от)
    delay_max: float      # пауза между пробами (до)
    default_ports: str    # top20 | top100 | top1024
    banner_grab: bool     # читать баннеры сервисов
    http_probe: bool      # слать HTTP-запрос для опознания веб-сервисов
    hint: str             # учебная подсказка


PROFILES: dict[str, ScanProfile] = {
    "stealth": ScanProfile(
        key="stealth",
        name="Невидимка",
        icon="🥷",
        desc="Медленно и тихо: мало потоков, паузы между пробами, мало портов.",
        threads=6,
        ping_timeout=2,
        conn_timeout=2.5,
        delay_min=0.4,
        delay_max=1.2,
        default_ports="top20",
        banner_grab=True,
        http_probe=False,
        hint="Учит главному: чем медленнее и разреженнее пробы, тем сложнее "
             "заметить сканер в логах. Зато сканирование /24 может занять десятки минут.",
    ),
    "normal": ScanProfile(
        key="normal",
        name="Обычный",
        icon="🔍",
        desc="Баланс скорости и заметности для домашней сети и учёбы.",
        threads=50,
        ping_timeout=1,
        conn_timeout=1.2,
        delay_min=0.0,
        delay_max=0.05,
        default_ports="top100",
        banner_grab=True,
        http_probe=True,
        hint="Рабочий режим по умолчанию: подсеть /24 обычно находится за полминуты.",
    ),
    "loud": ScanProfile(
        key="loud",
        name="Штурм",
        icon="📢",
        desc="Максимум скорости и шума: 200 потоков, порты 1–1024. Только свой стенд!",
        threads=200,
        ping_timeout=1,
        conn_timeout=0.8,
        delay_min=0.0,
        delay_max=0.0,
        default_ports="top1024",
        banner_grab=True,
        http_probe=True,
        hint="Шумный режим: IDS/файрвол заметят такое мгновенно. "
             "Используйте только на своём тестовом стенде.",
    ),
}

DEFAULT_PROFILE = "normal"


def get_profile(key: str) -> ScanProfile:
    return PROFILES.get(key, PROFILES[DEFAULT_PROFILE])


def profile_names() -> list[str]:
    return list(PROFILES)
