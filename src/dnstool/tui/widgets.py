"""Shared TUI helpers: domain prompt modal and rich-render capture."""

from __future__ import annotations

import io
from collections.abc import Callable
from typing import Any

from rich.console import Console
from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal
from textual.screen import ModalScreen, Screen
from textual.widgets import Button, DataTable, Input, Label

from dnstool.models import DomainDiff

# Monokai-tinted severity colors (match dnstool/tui/theme.py)
SEVERITY_COLORS = {
    "critical": "#f92672",
    "warning": "#e6db74",
    "pass": "#a6e22e",
    "info": "#66d9ef",
}


def severity_cell(severity: str) -> Text:
    return Text(severity.upper(), style=f"bold {SEVERITY_COLORS.get(severity, '#f8f8f2')}")


def truncate(text: str, max_width: int) -> str:
    """Truncate ``text`` to ``max_width`` characters, appending an ellipsis."""
    if len(text) <= max_width:
        return text
    if max_width <= 1:
        return "…"
    return text[: max_width - 1].rstrip() + "…"


def capture(render: Callable[..., None], *args: Any, width: int = 120, **kwargs: Any) -> Text:
    """Run a CLI renderer (``render(console, ...)``) and return its output as Text."""
    buf = io.StringIO()
    console = Console(
        file=buf,
        width=max(40, width),
        force_terminal=True,
        color_system="truecolor",
        highlight=False,
    )
    render(console, *args, **kwargs)
    return Text.from_ansi(buf.getvalue())


class DomainPrompt(ModalScreen[str | None]):
    """Ask for a domain (or any DNS name); dismisses with the value or None."""

    BINDINGS = [("escape", "cancel", "Cancel")]

    def __init__(self, title: str, placeholder: str = "e.g. example.com") -> None:
        super().__init__()
        self.title_text = title
        self.placeholder = placeholder

    def compose(self) -> ComposeResult:
        with Container(classes="domain-input-container"):
            yield Label(self.title_text, id="domain-input-title")
            yield Input(placeholder=self.placeholder, id="domain-input")
            with Horizontal(classes="domain-input-buttons"):
                yield Button("Go", id="submit-btn", variant="primary", disabled=True)
                yield Button("Cancel", id="cancel-btn", variant="default")

    def on_input_changed(self, event: Input.Changed) -> None:
        self.query_one("#submit-btn", Button).disabled = not event.value.strip()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        self._submit()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "submit-btn":
            self._submit()
        else:
            self.action_cancel()

    def _submit(self) -> None:
        value = self.query_one("#domain-input", Input).value.strip()
        if value:
            self.dismiss(value)

    def action_cancel(self) -> None:
        self.dismiss(None)


class ToolScreen(Screen[None]):
    """Base for screens pushed over the dashboard; Escape returns."""

    BINDINGS = [Binding("escape", "close", "Back")]

    def action_close(self) -> None:
        self.app.pop_screen()


def add_diff_rows(table: DataTable, diff: DomainDiff) -> None:
    """Append added/removed/changed rows (Change, Type, Name, TTL, Value)."""
    for rec in sorted(diff.added, key=lambda r: (r.type.value, r.name)):
        value = truncate(rec.value, 100)
        table.add_row(
            Text("+ added", style="bold #a6e22e"), rec.type.value, rec.name, str(rec.ttl), value
        )
    for rec in sorted(diff.removed, key=lambda r: (r.type.value, r.name)):
        value = truncate(rec.value, 100)
        table.add_row(
            Text("- removed", style="bold #f92672"), rec.type.value, rec.name, str(rec.ttl), value
        )
    for change in diff.changed:
        rtype, name, value = (change["record_key"].split(":", 2) + ["", ""])[:3]
        fields = "; ".join(f"{k}: {v['old']} -> {v['new']}" for k, v in change["changes"].items())
        table.add_row(
            Text("~ changed", style="bold #e6db74"),
            rtype,
            name,
            "",
            truncate(f"{value} ({fields})", 100),
        )
