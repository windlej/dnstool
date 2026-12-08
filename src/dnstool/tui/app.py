"""dnstool Textual application.

The dashboard is the base screen; every other screen is pushed on top of it
and closed with Escape, so the screen stack never grows without bound.
Global keys open each tool from anywhere (when no text input has focus).
"""

from __future__ import annotations

from functools import partial

from textual.app import App
from textual.binding import Binding
from textual.command import Hit, Hits, Provider

from dnstool.config import Config, load_config
from dnstool.tui.screens.dashboard import Dashboard
from dnstool.tui.theme import DNSTOOL_THEME
from dnstool.tui.widgets import DomainPrompt

#: (key, action, label, prompt title) for tools that start from a name.
TOOLS: list[tuple[str, str, str, str]] = [
    ("c", "check", "Check", "Audit domain"),
    ("l", "lookup", "Lookup", "Look up / trace a name"),
    ("n", "delegation", "Delegation", "Delegation & nameservers for"),
    ("p", "propagation", "Propagation", "Propagation of a name"),
    ("b", "backup", "Backup", "Back up domain"),
    ("d", "diff", "Diff", "Diff snapshots of"),
]


class DnstoolCommandProvider(Provider):
    """Command palette (Ctrl+P) entries for every tool."""

    async def search(self, query: str) -> Hits:
        matcher = self.matcher(query)
        app = self.app
        assert isinstance(app, DnstoolApp)
        entries = [(label, f"Open {title.lower()}", action) for _, action, label, title in TOOLS]
        entries += [
            ("Track", "Manage tracked domains", "track"),
            ("Dashboard", "Go back to the dashboard", "home"),
        ]
        for label, help_text, action in entries:
            score = matcher.match(label)
            if score > 0:
                yield Hit(
                    score=score,
                    match_display=matcher.highlight(label),
                    command=partial(app.run_tool, action),
                    text=label,
                    help=help_text,
                )


class DnstoolApp(App[None]):
    """dnstool TUI application."""

    TITLE = "dnstool"
    CSS_PATH = "styles.tcss"
    COMMANDS = App.COMMANDS | {DnstoolCommandProvider}
    BINDINGS = [
        *[Binding(key, f"tool('{action}')", label) for key, action, label, _ in TOOLS],
        Binding("t", "tool('track')", "Track"),
        Binding("h", "home", "Home", show=False),
        Binding("q", "quit", "Quit"),
    ]

    def __init__(self, config: Config | None = None) -> None:
        super().__init__()
        self.config = config or load_config()
        self.register_theme(DNSTOOL_THEME)
        self.theme = DNSTOOL_THEME.name

    def on_mount(self) -> None:
        self.push_screen(Dashboard(config=self.config))

    # -- navigation ---------------------------------------------------------

    def action_home(self) -> None:
        while len(self.screen_stack) > 2:
            self.pop_screen()

    def action_tool(self, action: str) -> None:
        self.run_tool(action)

    def run_tool(self, action: str, name: str | None = None) -> None:
        """Open a tool, prompting for a name first when one is needed."""
        if action == "home":
            self.action_home()
            return
        if action == "track":
            from dnstool.tui.screens.track import TrackScreen

            self.push_screen(TrackScreen(config=self.config))
            return
        if action == "lookup" and name is None:
            from dnstool.tui.screens.lookup import LookupScreen

            self.push_screen(LookupScreen(config=self.config))
            return
        if name is None:
            title = next(t for _, a, _, t in TOOLS if a == action)
            self.push_screen(DomainPrompt(title), partial(self._open_with, action))
            return
        self._open_with(action, name)

    def _open_with(self, action: str, name: str | None) -> None:
        if not name:
            return
        cfg = self.config
        if action == "check":
            from dnstool.tui.screens.check import CheckScreen

            self.push_screen(CheckScreen(domain=name, config=cfg))
        elif action == "lookup":
            from dnstool.tui.screens.lookup import LookupScreen

            self.push_screen(LookupScreen(config=cfg, name=name))
        elif action == "delegation":
            from dnstool.tui.screens.delegation import DelegationScreen

            self.push_screen(DelegationScreen(domain=name, config=cfg))
        elif action == "propagation":
            from dnstool.tui.screens.propagation import PropagationScreen

            self.push_screen(PropagationScreen(name=name, config=cfg))
        elif action == "backup":
            from dnstool.tui.screens.backup import BackupScreen

            self.push_screen(BackupScreen(domain=name, config=cfg))
        elif action == "diff":
            from dnstool.tui.screens.diff import DiffScreen

            self.push_screen(DiffScreen(domain=name, config=cfg))

    # Backwards-compatible entry points.
    def action_check_domain(self, domain: str | None = None) -> None:
        self.run_tool("check", domain)

    def action_diff_domain(self, domain: str | None = None) -> None:
        self.run_tool("diff", domain)

    def action_go_dashboard(self) -> None:
        self.action_home()
