#!/usr/bin/env python3
"""SQLMap Automation TUI - A terminal interface for running sqlmap scans."""

import asyncio
import shlex
import subprocess
import threading
from pathlib import Path

from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, ScrollableContainer, Vertical
from textual.widgets import (
    Button,
    Checkbox,
    Footer,
    Header,
    Input,
    Label,
    Log,
    Select,
    Static,
    TabbedContent,
    TabPane,
)


RISK_LEVELS = [("1 - Low (default)", "1"), ("2 - Medium", "2"), ("3 - High", "3")]
LEVEL_OPTIONS = [
    ("1 - Minimal (default)", "1"),
    ("2", "2"),
    ("3", "3"),
    ("4", "4"),
    ("5 - Maximum", "5"),
]
TECHNIQUE_OPTIONS = [
    ("All (default)", "BEUSTQ"),
    ("B - Boolean-based blind", "B"),
    ("E - Error-based", "E"),
    ("U - Union query", "U"),
    ("S - Stacked queries", "S"),
    ("T - Time-based blind", "T"),
    ("Q - Inline queries", "Q"),
]
DBMS_OPTIONS = [
    ("Auto-detect", ""),
    ("MySQL", "MySQL"),
    ("PostgreSQL", "PostgreSQL"),
    ("Microsoft SQL Server", "Microsoft SQL Server"),
    ("Oracle", "Oracle"),
    ("SQLite", "SQLite"),
    ("Microsoft Access", "Microsoft Access"),
    ("Firebird", "Firebird"),
    ("Sybase", "Sybase"),
    ("SAP MaxDB", "SAP MaxDB"),
    ("HSQLDB", "HSQLDB"),
    ("Informix", "Informix"),
]


class SqlmapTUI(App):
    """SQLMap Automation Terminal User Interface."""

    CSS = """
    Screen {
        background: $surface;
    }

    #main-container {
        layout: horizontal;
        height: 1fr;
    }

    #left-panel {
        width: 45;
        min-width: 40;
        border: solid $primary;
        padding: 1;
        background: $panel;
        overflow-y: auto;
    }

    #right-panel {
        width: 1fr;
        border: solid $primary;
        padding: 0 1;
        background: $panel;
    }

    #left-panel Label {
        color: $text-muted;
        text-style: bold;
        margin-top: 1;
    }

    #left-panel Input {
        margin-bottom: 1;
    }

    #left-panel Select {
        margin-bottom: 1;
    }

    #left-panel Checkbox {
        margin: 0;
    }

    #section-title {
        background: $primary;
        color: $text;
        padding: 0 1;
        text-align: center;
        text-style: bold;
        margin-bottom: 1;
    }

    #output-title {
        background: $primary;
        color: $text;
        padding: 0 1;
        text-align: center;
        text-style: bold;
        margin-bottom: 1;
    }

    #output-log {
        height: 1fr;
        border: none;
    }

    #button-row {
        layout: horizontal;
        height: 3;
        margin-top: 1;
    }

    #btn-start {
        background: $success;
        color: $text;
        margin-right: 1;
    }

    #btn-stop {
        background: $error;
        color: $text;
        margin-right: 1;
    }

    #btn-clear {
        background: $warning;
        color: $text;
    }

    #cmd-preview {
        background: $boost;
        color: $text-muted;
        padding: 0 1;
        height: 2;
        overflow: hidden;
    }

    .section-sep {
        height: 1;
        background: $primary-darken-2;
        margin: 1 0;
    }

    #status-bar {
        height: 1;
        background: $boost;
        color: $text-muted;
        padding: 0 1;
    }
    """

    BINDINGS = [
        Binding("ctrl+s", "start_scan", "Start", show=True),
        Binding("ctrl+x", "stop_scan", "Stop", show=True),
        Binding("ctrl+l", "clear_output", "Clear", show=True),
        Binding("ctrl+q", "quit", "Quit", show=True),
    ]

    def __init__(self):
        super().__init__()
        self._process: subprocess.Popen | None = None
        self._scan_thread: threading.Thread | None = None
        self._running = False

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        with Container(id="main-container"):
            with ScrollableContainer(id="left-panel"):
                yield Static("⚙  Configuration", id="section-title")

                yield Label("Target URL")
                yield Input(placeholder="https://example.com/page.php?id=1", id="url")

                yield Label("Request Data (POST)")
                yield Input(placeholder='{"key": "value"} or key=value', id="data")

                yield Label("Cookie")
                yield Input(placeholder="PHPSESSID=abc123; security=low", id="cookie")

                yield Label("DBMS")
                yield Select(DBMS_OPTIONS, id="dbms", value="")

                yield Label("Risk Level")
                yield Select(RISK_LEVELS, id="risk", value="1")

                yield Label("Test Level")
                yield Select(LEVEL_OPTIONS, id="level", value="1")

                yield Label("Technique")
                yield Select(TECHNIQUE_OPTIONS, id="technique", value="BEUSTQ")

                yield Label("Threads")
                yield Input(placeholder="1", id="threads", value="1")

                yield Static("", classes="section-sep")
                yield Label("Enumeration")
                yield Checkbox("--dbs  (list databases)", id="opt-dbs")
                yield Checkbox("--tables  (list tables)", id="opt-tables")
                yield Checkbox("--columns  (list columns)", id="opt-columns")
                yield Checkbox("--dump  (dump table data)", id="opt-dump")
                yield Checkbox("--dump-all  (dump all data)", id="opt-dump-all")
                yield Checkbox("--users  (list DB users)", id="opt-users")
                yield Checkbox("--passwords  (dump hashes)", id="opt-passwords")
                yield Checkbox("--privileges  (user privs)", id="opt-privileges")
                yield Checkbox("--current-db", id="opt-current-db")
                yield Checkbox("--current-user", id="opt-current-user")

                yield Static("", classes="section-sep")
                yield Label("Options")
                yield Checkbox("--batch  (non-interactive)", id="opt-batch", value=True)
                yield Checkbox("--random-agent", id="opt-random-agent")
                yield Checkbox("--tor  (use Tor network)", id="opt-tor")
                yield Checkbox("--forms  (parse forms)", id="opt-forms")
                yield Checkbox("--crawl=2  (crawl site)", id="opt-crawl")
                yield Checkbox("--os-shell  (OS shell)", id="opt-os-shell")
                yield Checkbox("--sql-shell  (SQL shell)", id="opt-sql-shell")
                yield Checkbox("-v 3  (verbose output)", id="opt-verbose")

                yield Label("Extra flags / options")
                yield Input(placeholder="--tamper=space2comment ...", id="extra")

                with Horizontal(id="button-row"):
                    yield Button("▶ Start [Ctrl+S]", id="btn-start", variant="success")
                    yield Button("■ Stop [Ctrl+X]", id="btn-stop", variant="error")
                    yield Button("✕ Clear [Ctrl+L]", id="btn-clear", variant="warning")

            with Vertical(id="right-panel"):
                yield Static("📋  Output", id="output-title")
                yield Static("", id="cmd-preview")
                yield Log(id="output-log", highlight=True)

        yield Static("Ready — fill in Target URL and press Start", id="status-bar")
        yield Footer()

    def on_mount(self) -> None:
        self.query_one("#url").focus()

    def _build_command(self) -> list[str]:
        cmd = ["sqlmap"]

        url = self.query_one("#url", Input).value.strip()
        if url:
            cmd += ["-u", url]

        data = self.query_one("#data", Input).value.strip()
        if data:
            cmd += ["--data", data]

        cookie = self.query_one("#cookie", Input).value.strip()
        if cookie:
            cmd += ["--cookie", cookie]

        dbms = self.query_one("#dbms", Select).value
        if dbms:
            cmd += ["--dbms", dbms]

        risk = self.query_one("#risk", Select).value
        if risk and risk != "1":
            cmd += ["--risk", risk]

        level = self.query_one("#level", Select).value
        if level and level != "1":
            cmd += ["--level", level]

        technique = self.query_one("#technique", Select).value
        if technique and technique != "BEUSTQ":
            cmd += ["--technique", technique]

        threads = self.query_one("#threads", Input).value.strip()
        if threads and threads != "1":
            cmd += ["--threads", threads]

        # Enumeration flags
        bool_flags = {
            "opt-dbs": "--dbs",
            "opt-tables": "--tables",
            "opt-columns": "--columns",
            "opt-dump": "--dump",
            "opt-dump-all": "--dump-all",
            "opt-users": "--users",
            "opt-passwords": "--passwords",
            "opt-privileges": "--privileges",
            "opt-current-db": "--current-db",
            "opt-current-user": "--current-user",
            "opt-batch": "--batch",
            "opt-random-agent": "--random-agent",
            "opt-tor": "--tor",
            "opt-forms": "--forms",
            "opt-os-shell": "--os-shell",
            "opt-sql-shell": "--sql-shell",
        }
        for widget_id, flag in bool_flags.items():
            if self.query_one(f"#{widget_id}", Checkbox).value:
                cmd.append(flag)

        if self.query_one("#opt-crawl", Checkbox).value:
            cmd.append("--crawl=2")

        if self.query_one("#opt-verbose", Checkbox).value:
            cmd += ["-v", "3"]

        extra = self.query_one("#extra", Input).value.strip()
        if extra:
            try:
                cmd += shlex.split(extra)
            except ValueError:
                cmd.append(extra)

        return cmd

    def _update_cmd_preview(self) -> None:
        cmd = self._build_command()
        preview = " ".join(shlex.quote(c) for c in cmd)
        self.query_one("#cmd-preview", Static).update(f"$ {preview}")

    def on_input_changed(self, event: Input.Changed) -> None:
        self._update_cmd_preview()

    def on_select_changed(self, event: Select.Changed) -> None:
        self._update_cmd_preview()

    def on_checkbox_changed(self, event: Checkbox.Changed) -> None:
        self._update_cmd_preview()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn-start":
            self.action_start_scan()
        elif event.button.id == "btn-stop":
            self.action_stop_scan()
        elif event.button.id == "btn-clear":
            self.action_clear_output()

    def action_start_scan(self) -> None:
        if self._running:
            self._set_status("Scan already running — stop it first")
            return

        url = self.query_one("#url", Input).value.strip()
        if not url:
            self._set_status("⚠  Please enter a Target URL")
            return

        cmd = self._build_command()
        log = self.query_one("#output-log", Log)
        log.write_line(f"\n[bold]Starting scan:[/bold] {' '.join(shlex.quote(c) for c in cmd)}\n")

        self._running = True
        self._set_status("⏳  Scan running…")
        self._scan_thread = threading.Thread(
            target=self._run_scan, args=(cmd,), daemon=True
        )
        self._scan_thread.start()

    def _run_scan(self, cmd: list[str]) -> None:
        import shutil

        log = self.query_one("#output-log", Log)

        if not shutil.which("sqlmap"):
            self.call_from_thread(
                log.write_line,
                "[bold red]ERROR:[/bold red] sqlmap not found on PATH.\n"
                "Install it with:  pip install sqlmap  or  apt install sqlmap",
            )
            self._running = False
            self.call_from_thread(self._set_status, "✗  sqlmap not found")
            return

        try:
            self._process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
            )
            for line in self._process.stdout:
                if not self._running:
                    break
                self.call_from_thread(log.write_line, line.rstrip())

            self._process.wait()
            rc = self._process.returncode
            if self._running:
                self.call_from_thread(
                    log.write_line,
                    f"\n[bold]Scan finished[/bold] (exit code {rc})\n",
                )
                self.call_from_thread(
                    self._set_status,
                    f"✓  Scan complete — exit code {rc}",
                )
        except Exception as exc:
            self.call_from_thread(log.write_line, f"[red]Error:[/red] {exc}")
            self.call_from_thread(self._set_status, f"✗  Error: {exc}")
        finally:
            self._running = False
            self._process = None

    def action_stop_scan(self) -> None:
        if not self._running:
            self._set_status("No scan running")
            return
        self._running = False
        if self._process:
            self._process.terminate()
        log = self.query_one("#output-log", Log)
        log.write_line("\n[bold red]Scan stopped by user.[/bold red]\n")
        self._set_status("■  Scan stopped")

    def action_clear_output(self) -> None:
        self.query_one("#output-log", Log).clear()
        self._set_status("Output cleared")

    def _set_status(self, message: str) -> None:
        self.query_one("#status-bar", Static).update(message)


if __name__ == "__main__":
    app = SqlmapTUI()
    app.run()
