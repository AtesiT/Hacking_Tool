"""Отчёт: копим находки за сессию, выгружаем в MD/JSON/HTML."""
from __future__ import annotations

import html
import json
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path

SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]
SEVERITY_RU = {
    "critical": "КРИТИЧНО",
    "high": "Высокая",
    "medium": "Средняя",
    "low": "Низкая",
    "info": "Инфо",
}
SEVERITY_STYLE = {
    "critical": "bold red",
    "high": "red",
    "medium": "yellow",
    "low": "green",
    "info": "cyan",
}


@dataclass
class Finding:
    module: str
    target: str
    severity: str  # critical|high|medium|low|info
    title: str
    detail: str = ""
    recommendation: str = ""


@dataclass
class Report:
    started: str = field(default_factory=lambda: datetime.now().strftime("%Y-%m-%d %H:%M"))
    profile: str = "normal"
    targets: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)

    def add(self, module: str, target: str, severity: str,
            title: str, detail: str = "", recommendation: str = "") -> None:
        if severity not in SEVERITY_RU:
            severity = "info"
        self.findings.append(Finding(module, target, severity, title, detail, recommendation))

    def note_target(self, label: str) -> None:
        if label not in self.targets:
            self.targets.append(label)

    def counts(self) -> dict[str, int]:
        out = {s: 0 for s in SEVERITY_ORDER}
        for f in self.findings:
            out[f.severity] = out.get(f.severity, 0) + 1
        return out

    def sorted_findings(self) -> list[Finding]:
        rank = {s: i for i, s in enumerate(SEVERITY_ORDER)}
        return sorted(self.findings, key=lambda f: rank.get(f.severity, 99))

    def to_dict(self) -> dict:
        return {
            "tool": "Sentinel",
            "started": self.started,
            "profile": self.profile,
            "targets": self.targets,
            "counts": self.counts(),
            "findings": [asdict(f) for f in self.sorted_findings()],
        }

    def to_markdown(self) -> str:
        lines = [
            "# 🛡️ Sentinel — отчёт аудита",
            "",
            f"- Дата: {self.started}",
            f"- Профиль: {self.profile}",
            f"- Цели: {', '.join(self.targets) if self.targets else '—'}",
            "",
            "## Сводка",
            "",
        ]
        counts = self.counts()
        for sev in SEVERITY_ORDER:
            lines.append(f"- {SEVERITY_RU[sev]}: {counts[sev]}")
        lines += ["", "## Находки", ""]
        if not self.findings:
            lines.append("_Находок нет — либо всё чисто, либо сканирование не запускалось._")
        for i, f in enumerate(self.sorted_findings(), 1):
            lines.append(f"### {i}. [{SEVERITY_RU[f.severity]}] {f.title}")
            lines.append(f"- Модуль: {f.module} · Цель: `{f.target}`")
            if f.detail:
                lines.append(f"- Детали: {f.detail}")
            if f.recommendation:
                lines.append(f"- Что делать: {f.recommendation}")
            lines.append("")
        return "\n".join(lines)

    def to_html(self) -> str:
        def esc(s: str) -> str:
            return html.escape(s)

        counts = self.counts()
        cards = "".join(
            f"<div class='card {f.severity}'><b>[{SEVERITY_RU[f.severity]}] {esc(f.title)}</b>"
            f"<div class='meta'>{esc(f.module)} · {esc(f.target)}</div>"
            + (f"<div>{esc(f.detail)}</div>" if f.detail else "")
            + (f"<div class='rec'>Что делать: {esc(f.recommendation)}</div>" if f.recommendation else "")
            + "</div>"
            for f in self.sorted_findings()
        )
        summary = "".join(
            f"<span class='pill {s}'>{SEVERITY_RU[s]}: {counts[s]}</span>" for s in SEVERITY_ORDER
        )
        return f"""<!DOCTYPE html><html lang="ru"><head><meta charset="utf-8">
<title>Sentinel — отчёт</title>
<style>body{{font-family:sans-serif;max-width:900px;margin:2em auto;padding:0 1em;background:#0f172a;color:#e2e8f0}}
h1{{color:#22d3ee}}.meta{{opacity:.7;font-size:.9em;margin:.2em 0}}.card{{background:#1e293b;border-left:6px solid #888;border-radius:8px;padding:.8em 1em;margin:.7em 0}}
.critical{{border-color:#ef4444}}.high{{border-color:#f97316}}.medium{{border-color:#eab308}}.low{{border-color:#22c55e}}.info{{border-color:#38bdf8}}
.rec{{margin-top:.4em;color:#fcd34d}}.pill{{display:inline-block;background:#1e293b;border-radius:20px;padding:.3em .8em;margin:.2em}}</style>
</head><body><h1>🛡️ Sentinel — отчёт аудита</h1>
<div class="meta">Дата: {esc(self.started)} · Профиль: {esc(self.profile)} · Цели: {esc(', '.join(self.targets) or '—')}</div>
<div>{summary}</div>{cards or '<p>Находок нет.</p>'}</body></html>"""

    def save(self, base_path: str | Path, formats: tuple[str, ...] = ("md", "json", "html")) -> list[Path]:
        base = Path(base_path)
        base.parent.mkdir(parents=True, exist_ok=True)
        saved: list[Path] = []
        if "md" in formats:
            p = base.with_suffix(".md")
            p.write_text(self.to_markdown(), encoding="utf-8")
            saved.append(p)
        if "json" in formats:
            p = base.with_suffix(".json")
            p.write_text(json.dumps(self.to_dict(), ensure_ascii=False, indent=2), encoding="utf-8")
            saved.append(p)
        if "html" in formats:
            p = base.with_suffix(".html")
            p.write_text(self.to_html(), encoding="utf-8")
            saved.append(p)
        return saved
