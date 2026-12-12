"""Обёртки над rich: баннеры, подсказки, вопросы пользователю."""
from __future__ import annotations

from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm, Prompt
from rich.table import Table
from rich.text import Text

from .targets import LEGAL_SHORT, Target, parse_target

_console: Console | None = None


def console() -> Console:
    global _console
    if _console is None:
        _console = Console()
    return _console


LOGO = r"""
 ____             _   _            _
/ ___|  ___ _ __ | |_(_)_ __   ___| |
\___ \ / _ \ '_ \| __| | '_ \ / _ \ |
 ___) |  __/ | | | |_| | | | |  __/ |
|____/ \___|_| |_|\__|_|_| |_|\___|_|
""".rstrip()


def show_banner(version: str) -> None:
    c = console()
    c.print(Text(LOGO, style="bold cyan"))
    c.print(
        Panel(
            f"[bold]Sentinel v{version}[/bold] — учебный мультитул для аудита "
            "безопасности [bold]своей[/bold] сети.\n"
            f"[yellow]⚖️  {LEGAL_SHORT}[/yellow]",
            title="Добро пожаловать",
            border_style="cyan",
        )
    )


def hint(text: str) -> None:
    console().print(Panel(f"💡 {text}", title="Подсказка", border_style="blue"))


def warn(text: str) -> None:
    console().print(Panel(f"⚠️  {text}", title="Внимание", border_style="yellow"))


def error(text: str) -> None:
    console().print(Panel(f"⛔ {text}", title="Ошибка", border_style="red"))


def ok(text: str) -> None:
    console().print(f"[bold green]✔ {text}[/bold green]")


def title(text: str) -> None:
    console().print(f"\n[bold cyan]═══ {text} ═══[/bold cyan]\n")


def pause() -> None:
    try:
        Prompt.ask("[dim]Enter — продолжить[/dim]", default="")
    except (KeyboardInterrupt, EOFError):
        raise KeyboardInterrupt


def ask_text(msg: str, default: str | None = None) -> str:
    try:
        return Prompt.ask(msg, default=default or "").strip()
    except EOFError:
        return default or ""


def ask_choice(msg: str, choices: list[str], default: str) -> str:
    try:
        return Prompt.ask(msg, choices=choices, default=default)
    except EOFError:
        return default


def ask_yesno(msg: str, default: bool = False) -> bool:
    try:
        return Confirm.ask(msg, default=default)
    except EOFError:
        return default


def ask_target(default: str | None = None) -> Target | None:
    """Спросить цель, проверить, подтвердить публичную. None = '/q' (назад)."""
    c = console()
    while True:
        raw = ask_text(
            "Цель [dim](IP, сеть /24, диапазон 1-50 или имя; /q — назад)[/dim]",
            default=default,
        )
        if raw.strip() == "/q":
            return None
        try:
            t = parse_target(raw)
        except ValueError as e:
            error(str(e))
            continue
        if t.public:
            warn(
                f"Цель {t.label} выглядит [bold]публичной[/bold] (не домашняя сеть).\n"
                f"{LEGAL_SHORT}"
            )
            if not ask_yesno("Это ваша сеть/стенд и у вас есть разрешение на проверку?", default=False):
                c.print("[dim]Отменено. Введите локальную цель.[/dim]")
                continue
        return t


def kv_table(title_text: str, rows: list[tuple[str, str]]) -> Table:
    table = Table(title=title_text, show_header=False, box=None)
    table.add_column("Параметр", style="bold")
    table.add_column("Значение")
    for k, v in rows:
        table.add_row(k, v)
    return table
