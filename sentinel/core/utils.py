"""Маленькие системные помощники: платформа, запуск команд, сеть."""
from __future__ import annotations

import platform
import random
import shutil
import socket
import subprocess

SYSTEM = platform.system()
IS_MAC = SYSTEM == "Darwin"
IS_LINUX = SYSTEM == "Linux"
IS_WINDOWS = SYSTEM == "Windows"


def which(cmd: str) -> str | None:
    """Путь к внешней программе или None, если не установлена."""
    return shutil.which(cmd)


def run_cmd(args: list[str], timeout: int = 15) -> tuple[int, str, str]:
    """Запустить команду, вернуть (код, stdout, stderr). Не бросает исключений."""
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except FileNotFoundError:
        return 127, "", f"команда не найдена: {args[0]}"
    except subprocess.TimeoutExpired:
        return 124, "", "превышено время ожидания"


def ping_cmd(ip: str, timeout: int = 1) -> list[str]:
    """Команда одиночного ping под текущую ОС."""
    timeout = max(1, int(timeout))
    if IS_MAC:
        return ["ping", "-c", "1", "-t", str(timeout), ip]
    if IS_LINUX:
        return ["ping", "-c", "1", "-W", str(timeout), ip]
    return ["ping", "-n", "1", "-w", str(timeout * 1000), ip]


def jitter(a: float, b: float) -> float:
    """Случайная задержка между a и b секунд (для режима-невидимки)."""
    if b <= 0:
        return 0.0
    return random.uniform(max(0.0, a), b)


def resolve_hostname(ip: str) -> str:
    """Обратное DNS-имя хоста. '' если не определилось."""
    try:
        name, _, _ = socket.gethostbyaddr(ip)
        return name
    except Exception:
        return ""


def detect_local_ip() -> str | None:
    """Локальный IP без отправки реального трафика (UDP-трюк, пакетов не уходит)."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
        finally:
            s.close()
    except Exception:
        return None


def suggest_local_subnet() -> str:
    """Подсказка подсети для сканирования, например 192.168.1.0/24."""
    ip = detect_local_ip()
    if ip and ip.count(".") == 3:
        base = ".".join(ip.split(".")[:3])
        return f"{base}.0/24"
    return "192.168.1.0/24"
