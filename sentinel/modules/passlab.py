"""Модуль 4. Лаборатория паролей: аудит своего пароля + локальное демо брутфорса.

Всё происходит локально: пароль никуда не отправляется и в отчёт не пишется.
Демо-брутфорс перебирает хеш случайного PIN-кода — никакой чужой сети не касается.
"""
from __future__ import annotations

import getpass
import hashlib
import math
import random
import time
from pathlib import Path

from ..core import ui

NAME = "passlab"
TITLE = "🔑 Лаборатория паролей"

DATA_DIR = Path(__file__).resolve().parent.parent.parent / "data" / "wordlists"
WEAK_FILE = DATA_DIR / "common_passwords.txt"


def load_weak_passwords() -> list[str]:
    try:
        return [l.strip() for l in WEAK_FILE.read_text(encoding="utf-8").splitlines()
                if l.strip() and not l.startswith("#")]
    except FileNotFoundError:
        return ["123456", "password", "qwerty", "12345678", "admin"]


def charset_size(pw: str) -> int:
    pool = 0
    if any(c.islower() for c in pw):
        pool += 26
    if any(c.isupper() for c in pw):
        pool += 26
    if any(c.isdigit() for c in pw):
        pool += 10
    if any(not c.isalnum() for c in pw):
        pool += 32
    if any("\u0400" <= c <= "\u04ff" for c in pw):
        pool += 20  # грубая поправка за кириллицу
    return max(pool, 2)


def entropy_bits(pw: str) -> float:
    if not pw:
        return 0.0
    return len(pw) * math.log2(charset_size(pw))


def human_time(seconds: float) -> str:
    if seconds < 1:
        return "меньше секунды"
    units = [("век", 3153600000), ("год", 31536000), ("день", 86400),
             ("час", 3600), ("мин", 60), ("сек", 1)]
    for name, size in units:
        if seconds >= size:
            val = seconds / size
            if name == "век" and val > 1000:
                return "тысячи веков (практически вечность)"
            return f"~{val:,.0f} {name}".replace(",", " ")
    return "меньше секунды"


def audit_password(pw: str, weak: list[str]) -> dict:
    rank = None
    lowered = pw.lower()
    for i, w in enumerate(weak, 1):
        if lowered == w.lower():
            rank = i
            break
    ent = entropy_bits(pw)
    guesses = (2 ** ent) / 2  # в среднем нужно перебрать половину
    crack_online = human_time(guesses / 10)        # медленный онлайн-подбор
    crack_offline = human_time(guesses / 1e9)      # быстрый офлайн по хешу
    score = 0
    tips: list[str] = []
    if len(pw) >= 12:
        score += 1
    else:
        tips.append("Длина меньше 12 символов — удлините (для Wi-Fi берите 20+).")
    if len(pw) >= 20:
        score += 1
    if charset_size(pw) >= 36:
        score += 1
    else:
        tips.append("маленький алфавит — смешайте регистр, цифры и символы.")
    if rank is None:
        score += 1
    else:
        tips.append(f"Пароль есть в словаре слабых (№{rank}) — смените обязательно!")
    if ent >= 60:
        score += 1
    else:
        tips.append(f"Энтропия {ent:.0f} бит — цельтесь в 60+ бит.")
    verdict = {0: "🔴 Очень слабый", 1: "🔴 Слабый", 2: "🟠 Ниже среднего",
               3: "🟡 Средний", 4: "🟢 Хороший", 5: "🟢 Отличный"}[score]
    return {"score": score, "verdict": verdict, "entropy": ent, "rank": rank,
            "crack_online": crack_online, "crack_offline": crack_offline, "tips": tips}


def demo_bruteforce_pin(length: int) -> dict:
    """Локальное демо: перебор SHA-256 хеша случайного PIN. Возвращает статистику."""
    if length < 1 or length > 6:
        raise ValueError("Длина PIN для демо: 1–6 цифр.")
    target = "".join(random.choice("0123456789") for _ in range(length))
    digest = hashlib.sha256(target.encode()).hexdigest()
    total = 10 ** length
    t0 = time.time()
    found = None
    for i in range(total):
        guess = str(i).zfill(length)
        if hashlib.sha256(guess.encode()).hexdigest() == digest:
            found = guess
            elapsed = time.time() - t0
            break
    else:  # pragma: no cover
        elapsed = time.time() - t0
    speed = (int(found) + 1) / elapsed if elapsed > 0 else 0
    return {"target": target, "found": found, "attempts": int(found) + 1,
            "total": total, "elapsed": elapsed, "speed": speed}


def _audit_flow(ctx: dict) -> None:
    ui.console().print("[dim]Пароль вводите вслепую, он никуда не отправляется "
                       "и в отчёт НЕ записывается.[/dim]")
    try:
        pw = getpass.getpass("Ваш пароль (для проверки стойкости): ")
    except (KeyboardInterrupt, EOFError):
        ui.console().print("\n[dim]Отменено.[/dim]")
        return
    if not pw:
        ui.warn("Пустой пароль — нечего проверять.")
        return
    weak = load_weak_passwords()
    res = audit_password(pw, weak)
    ui.console().print(ui.kv_table("Вердикт", [
        ("Оценка", f"{res['verdict']} ({res['score']}/5)"),
        ("Длина", str(len(pw))),
        ("Энтропия", f"{res['entropy']:.0f} бит"),
        ("В словаре слабых", f"да, №{res['rank']}" if res["rank"] else "нет ✔"),
        ("Взлом онлайн (10/с)", res["crack_online"]),
        ("Взлом по хешу (1 млрд/с)", res["crack_offline"]),
    ]))
    for t in res["tips"]:
        ui.console().print(f"  • {t}")
    ctx["report"].add(NAME, "локальный пароль", "info",
                      f"Аудит стойкости пароля: {res['score']}/5",
                      detail=f"Энтропия {res['entropy']:.0f} бит" +
                             ("; есть в словаре слабых!" if res["rank"] else "."),
                      recommendation="Сам пароль в отчёт не записан — так и задумано.")
    ui.hint("Правило для Wi-Fi: 20+ случайных символов. Такой пароль не берут "
            "ни словари, ни перебор.")


def _demo_flow() -> None:
    ui.console().print(
        "[dim]Сейчас программа загадает случайный PIN из цифр, захеширует его (SHA-256) "
        "и будет подбирать — как взломщик подбирает украденный хеш. Всё локально.[/dim]")
    raw = ui.ask_text("Длина PIN", default="4")
    try:
        length = int(raw)
    except ValueError:
        ui.error("Нужно число 1–6.")
        return
    if length > 6 or length < 1:
        ui.error("Для демо берём 1–6 цифр (иначе ждать будете до пенсии — и это тоже урок).")
        return
    if length == 6 and not ui.ask_yesno("6 цифр = до миллиона попыток, займёт секунды. Продолжить?"):
        return
    with ui.console().status("Перебираем хеши…"):
        stat = demo_bruteforce_pin(length)
    ui.console().print(ui.kv_table("Демо-брутфорс завершён", [
        ("PIN был", stat["target"]),
        ("Подобрали", stat["found"] or "?"),
        ("Попыток", f"{stat['attempts']:,} из {stat['total']:,}"),
        ("Время", f"{stat['elapsed']:.2f} сек"),
        ("Скорость", f"{stat['speed']:,.0f} хешей/сек"),
    ]))
    ui.hint(f"Каждая лишняя цифра умножает время на 10. Поэтому 4 цифры — секунды, "
            f"а 12 случайных символов — уже вечность. Так работает математика перебора.")


def run(ctx: dict) -> None:
    ui.title(TITLE)
    while True:
        ui.console().print(
            "\n[bold]1[/bold] — Проверить стойкость своего пароля (приватно)\n"
            "[bold]2[/bold] — Демо-брутфорс: как перебирают PIN по хешу\n"
            "[bold]3[/bold] — Показать топ слабых паролей\n"
            "[bold]0[/bold] — Назад в меню")
        choice = ui.ask_choice("Ваш выбор", choices=["1", "2", "3", "0"], default="1")
        if choice == "0":
            return
        if choice == "1":
            _audit_flow(ctx)
        elif choice == "2":
            _demo_flow()
        elif choice == "3":
            weak = load_weak_passwords()
            ui.console().print("\n[bold]Топ слабых паролей (никогда такие не используйте):[/bold]")
            ui.console().print(", ".join(weak[:30]))
            ui.console().print(f"[dim]…всего в словаре: {len(weak)}[/dim]")
        ui.pause()
