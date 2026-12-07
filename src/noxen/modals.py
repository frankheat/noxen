import sqlite3
from collections.abc import Callable
from datetime import datetime
from pathlib import Path

from rich.cells import cell_len
from rich.text import Text

from textual.app import ComposeResult
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import (
    Button,
    DataTable,
    DirectoryTree,
    Input,
    Label,
    Rule,
    Select,
    Static,
    Switch,
    TextArea,
)

from noxen.filters import FILTER_CHOICES, FilterManager
from noxen.history_columns import (
    RESIZABLE_HISTORY_COLUMN_KEYS,
    normalize_column_widths,
    parse_history_column_width,
)
from noxen.rendering import format_capture_time
from noxen.textual_compat import is_select_empty
from noxen.toggle_row_table import ToggleRowTable
from noxen.operation_button import OperationButton
from noxen.ui_theme import enabled_cell, themed_markup
from noxen.wrapping_row import WrappingRow


class ModalButton(OperationButton):
    """Open a modal without moving keyboard focus on mouse clicks."""

    FOCUS_ON_CLICK = False


class ConfirmationDialog(ModalScreen):
    """Keep confirmation buttons visible while longer messages scroll."""

    BINDINGS = [("escape", "dismiss", "Cancel")]
    DEFAULT_CSS = """
    ConfirmationDialog { align: center middle; }
    ConfirmationDialog .confirmation_dialog {
        width: 85%; max-width: 72; height: auto; max-height: 100%; padding: 1 2;
        background: $surface; border: solid $foreground-muted;
    }
    ConfirmationDialog .confirmation_body { height: auto; overflow-x: hidden; }
    ConfirmationDialog .confirmation_title { width: 1fr; text-style: bold; }
    ConfirmationDialog .confirmation_message {
        width: 1fr; height: auto; margin: 1 0; text-wrap: wrap; text-overflow: fold;
    }
    ConfirmationDialog .confirmation_actions { align: right middle; }
    ConfirmationDialog .confirmation_actions Button { width: auto; margin-left: 1; }
    """

    def __init__(self, message, confirm, cancel="Cancel", *, prefix, title=None):
        super().__init__()
        self.message = message
        self.confirm = confirm
        self.cancel = cancel
        self.prefix = prefix
        self.title_text = title

    def compose(self):
        with Vertical(id=f"{self.prefix}_dialog", classes="confirmation_dialog"):
            with VerticalScroll(classes="confirmation_body"):
                if self.title_text:
                    yield Label(self.title_text, id=f"{self.prefix}_title", classes="confirmation_title")
                yield Label(self.message, id=f"{self.prefix}_message", classes="confirmation_message", markup=False)
            with WrappingRow(classes="confirmation_actions"):
                yield Button(self.cancel, id=f"{self.prefix}_cancel")
                yield Button(self.confirm, id=f"{self.prefix}_confirm")

    def on_mount(self):
        self.query_one(f"#{self.prefix}_cancel", Button).focus()
        self.call_after_refresh(self._fit_message)

    def on_resize(self):
        self.call_after_refresh(self._fit_message)

    def _fit_message(self):
        dialog = self.query_one(".confirmation_dialog")
        actions = self.query_one(".confirmation_actions")
        body = self.query_one(".confirmation_body")
        # Let the message set the natural dialog height until the footer needs the space.
        body.styles.max_height = max(1, self.size.height - dialog.styles.gutter.height - actions.size.height)

    def on_button_pressed(self, event):
        event.stop()
        self.dismiss(event.button.id == f"{self.prefix}_confirm")


class ExtraKeyModal(ModalScreen):
    """Read a captured key without changing the editor draft."""

    BINDINGS = [("escape", "dismiss", "Close")]
    CSS = """
    ExtraKeyModal { align: center middle; }
    #extra_key_dialog {
        width: 90%; max-width: 110; height: 75%;
        background: $surface; border: solid $foreground-muted; padding: 1 2;
    }
    #extra_key_title { text-style: bold; margin-bottom: 1; }
    #extra_key_text { height: 1fr; }
    #extra_key_buttons { height: 3; align: right middle; margin-top: 1; }
    #extra_key_buttons Button { margin-left: 1; }
    """

    def __init__(self, key: str, *, title: str = "Extra key (read-only)"):
        super().__init__()
        self._key = key
        self._title = title

    def compose(self) -> ComposeResult:
        with Vertical(id="extra_key_dialog"):
            yield Label(self._title, id="extra_key_title")
            yield TextArea(self._key, read_only=True, id="extra_key_text")
            with Horizontal(id="extra_key_buttons"):
                yield Button("Close", id="extra_key_close")

    def on_button_pressed(self, event: Button.Pressed):
        event.stop()
        if event.button.id == "extra_key_close":
            self.dismiss()


class CrashesModal(ModalScreen):
    BINDINGS = [("escape", "dismiss", "Close")]
    CSS = """
    CrashesModal { align: center middle; }
    #crash_dialog {
        width: 90%; max-width: 120; height: 85%;
        background: $surface; border: solid $foreground-muted; padding: 1 2;
    }
    #crash_title { text-style: bold; margin-bottom: 1; }
    #crash_table { height: 2fr; background: $surface; border: none; }
    #crash_report { height: 3fr; margin-bottom: 1; background: $surface; border: none; }
    #crash_actions { height: 3; align: right middle; }
    #crash_actions Button { margin-left: 1; }
    """

    def __init__(self, db):
        super().__init__()
        self._db = db

    def compose(self) -> ComposeResult:
        with Vertical(id="crash_dialog"):
            yield Label("Crashes", id="crash_title", markup=False)
            yield DataTable(id="crash_table", cursor_type="row", show_row_labels=False)
            yield Rule(classes="section_separator")
            with VerticalScroll(id="crash_report"):
                yield Static(id="crash_report_text", markup=False)
            with Horizontal(id="crash_actions"):
                yield ModalButton("Close", id="crash_close")

    def on_mount(self):
        table = self.query_one("#crash_table", DataTable)
        table.add_columns("#", "Time", "Process", "PID", "Session", "Summary")
        records = self._db.list_crashes()
        for crash in records:
            table.add_row(
                str(crash["id"]), format_capture_time(datetime.fromisoformat(crash["timestamp"]), precise=True),
                Text(crash["process"]),
                str(crash["pid"]), str(crash["captureSessionNumber"] or ""),
                Text(crash["summary"]), key=str(crash["id"]),
            )
        if records:
            self._show_crash(records[0]["id"])
            table.focus()
        else:
            self.query_one("#crash_report_text", Static).update("No crashes recorded in this project.")

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted):
        if event.row_key.value is not None:
            self._show_crash(int(event.row_key.value))

    def _show_crash(self, crash_id):
        crash = self._db.get_crash(crash_id)
        if crash is None:
            return
        fields = (
            ("Crash", f"#{crash_id}"), ("Time", crash["timestamp"]),
            ("Device", crash["device"]), ("Target", crash["target"]),
            ("Role", crash.get("role", "observer")),
            ("Process", f"{crash['process']} (PID {crash['pid']})"),
            ("Session", crash["captureSessionNumber"]), ("Reason", crash["reason"]),
            ("Summary", crash["summary"]),
        )
        lines = [f"{label:<8} : {value}" for label, value in fields if value is not None]
        lines.extend(("", crash["report"] or "No report supplied by Frida."))
        if crash["report_truncated"]:
            lines.append("\nReport truncated.")
        self.query_one("#crash_report_text", Static).update(Text("\n".join(lines), overflow="fold"))
        self.query_one("#crash_report", VerticalScroll).scroll_home(animate=False)

    def on_button_pressed(self, event: Button.Pressed):
        event.stop()
        if event.button.id == "crash_close":
            self.dismiss()


class _VisibleTree(DirectoryTree):
    def filter_paths(self, paths):
        return [p for p in paths if not p.name.startswith(".")]


class FileBrowserModal(ModalScreen):
    CSS = """
    FileBrowserModal { align: center middle; }
    #fbm_dialog {
        width: 70;
        max-width: 95%;
        height: 30;
        max-height: 95%;
        background: $surface;
        border: solid $foreground-muted;
        padding: 1 2;
    }
    #fbm_title {
        text-style: bold;
        color: $success;
        margin-bottom: 1;
    }
    #fbm_tree {
        height: 1fr;
        border: solid $foreground-muted;
        margin-bottom: 1;
    }
    #fbm_selected {
        height: 1;
        color: $foreground-muted;
        margin-bottom: 1;
    }
    #fbm_buttons {
        height: 3;
        align: right middle;
    }
    #fbm_buttons Button { margin-left: 1; }
    """

    def __init__(self, title: str):
        super().__init__()
        self._title = title
        self._selected_path: str | None = None

    def compose(self) -> ComposeResult:
        start = Path(Path.cwd().anchor)
        with Vertical(id="fbm_dialog"):
            yield Label(self._title, id="fbm_title")
            yield _VisibleTree(str(start), id="fbm_tree")
            yield Label("No file selected", id="fbm_selected")
            with Horizontal(id="fbm_buttons"):
                yield Button("Cancel", id="fbm_cancel")
                yield Button("Select", id="fbm_ok", classes="confirm", disabled=True)

    def on_directory_tree_file_selected(self, event: DirectoryTree.FileSelected) -> None:
        self._selected_path = str(event.path)
        try:
            self.query_one("#fbm_selected", Label).update(f"[dim]{event.path.name}[/dim]")
            self.query_one("#fbm_ok", Button).disabled = False
        except Exception:
            pass

    def on_button_pressed(self, event: Button.Pressed) -> None:
        event.stop()
        if event.button.id == "fbm_ok" and self._selected_path:
            self.dismiss(self._selected_path)
        else:
            self.dismiss(None)


class ColumnSelectModal(ModalScreen):
    CSS = """
    ColumnSelectModal { align: center middle; }
    #csm_dialog {
        width: 48;
        height: auto;
        max-height: 90%;
        background: $surface;
        border: solid $foreground-muted;
        padding: 0 2 1 2;
    }
    #csm_topbar { dock: top; height: 1; align: right middle; }
    #csm_btn_close {
        height: 1;
        border: none;
        padding: 0;
        width: auto;
        min-width: 1;
        color: $foreground-muted;
        background: transparent;
    }
    #csm_btn_close:hover, #csm_btn_close:focus {
        color: $error;
        background: $boost;
        background-tint: $surface 0%;
    }
    #csm_title { width: 100%; content-align: center middle; text-style: bold; margin-bottom: 1; }
    #csm_table {
        height: auto;
        border: solid $foreground-muted;
        padding: 0 1;
        margin-top: 1;
    }
    .csm_header_row, .csm_column_row { height: 1; align: left middle; }
    .csm_header { text-style: bold; color: $foreground-muted; }
    .csm_column_label { width: 16; content-align: left middle; }
    .csm_show_label { width: 8; content-align: left middle; }
    .csm_width_label { width: 11; content-align: left middle; }
    .csm_show_button {
        width: 3;
        min-width: 3;
        height: 1;
        border: none;
        padding: 0;
        margin-right: 5;
        color: $foreground;
        background: transparent;
    }
    .csm_show_button:hover, .csm_show_button:focus, .csm_show_button.-active {
        color: $accent;
        background: transparent;
        background-tint: transparent;
        tint: transparent;
        border: none;
        text-style: bold;
    }
    .csm_width_cell { width: 11; height: 1; align: left middle; }
    .csm_width_input {
        width: 9;
        height: 1;
        border: none;
        padding: 0;
        color: $foreground;
    }
    .csm_width_input:focus {
        border: none;
        color: $foreground;
        background-tint: $surface 0%;
    }
    .csm_width_input:disabled {
        opacity: 100%;
        border: none;
        color: $foreground-muted;
    }
    #csm_width_actions { margin-top: 1; align: right middle; }
    #csm_width_actions #csm_btn_apply_widths { margin-left: 2; }
    #csm_status { height: 1; margin-top: 1; }
    """

    def __init__(
        self,
        visible_cols: set,
        on_changed: Callable[[set[str]], None],
        columns: list[tuple[str, str]],
        column_widths: dict[str, int] | None = None,
        on_widths_changed: Callable[[dict[str, int]], None] | None = None,
        *,
        resizable_keys=RESIZABLE_HISTORY_COLUMN_KEYS,
        select_width_on_focus: bool = True,
    ):
        super().__init__()
        self._visible = set(visible_cols)
        self._on_changed = on_changed
        self._columns = columns
        self._on_widths_changed = on_widths_changed
        self._select_width_on_focus = select_width_on_focus
        self._resizable_width_keys = [
            key for key, _label in columns if key in resizable_keys
        ]
        self._widths = normalize_column_widths(column_widths, self._resizable_width_keys)

    def compose(self) -> ComposeResult:
        with VerticalScroll(id="csm_dialog"):
            with Horizontal(id="csm_topbar"):
                yield Button("✕", id="csm_btn_close")
            yield Label("Columns", id="csm_title")
            with Vertical(id="csm_table"):
                with Horizontal(classes="csm_header_row"):
                    yield Label("Column", classes="csm_column_label csm_header")
                    yield Label("Show", classes="csm_show_label csm_header")
                    yield Label("Width", classes="csm_width_label csm_header")
                for key, label in self._columns:
                    yield self._column_row(key, label)
            with WrappingRow(id="csm_width_actions"):
                yield Button("Reset widths", id="csm_btn_reset_widths", classes="danger")
                yield Button("Apply widths", id="csm_btn_apply_widths", classes="confirm")
            yield Label("", id="csm_status", markup=True)

    def on_mount(self):
        self._refresh_rows()

    def _column_row(self, key: str, label: str) -> Horizontal:
        return Horizontal(
            Label(label or key, classes="csm_column_label"),
            Button(self._show_label(key), id=f"csm_show_{key}", classes="csm_show_button"),
            self._width_cell(key),
            id=f"csm_row_{key}",
            classes="csm_column_row",
        )

    def _width_cell(self, key: str):
        width_input = Input(
            str(self._widths.get(key, "")),
            id=f"csm_width_{key}",
            placeholder="auto" if key in self._resizable_width_keys else "-",
            disabled=key not in self._resizable_width_keys,
            select_on_focus=self._select_width_on_focus,
            classes="csm_width_input",
        )
        return Horizontal(width_input, classes="csm_width_cell")

    def _show_label(self, key: str) -> str:
        return "✓" if key in self._visible else "○"

    def _refresh_rows(self):
        for key, _label in self._columns:
            self.query_one(f"#csm_show_{key}", Button).label = self._show_label(key)

    def _toggle_column(self, col_key: str):
        if col_key in self._visible:
            if len(self._visible) > 1:
                self._visible.discard(col_key)
        else:
            self._visible.add(col_key)
        self._refresh_rows()
        self._on_changed(set(self._visible))

    def _collect_widths(self) -> tuple[dict[str, int], str]:
        widths = {}
        for key in self._resizable_width_keys:
            raw = self.query_one(f"#csm_width_{key}", Input).value.strip()
            value, error = parse_history_column_width(raw)
            if error:
                return {}, f"[red]{error}[/red]"
            if value is None:
                continue
            widths[key] = value
        return widths, ""

    def _apply_widths(self):
        widths, error = self._collect_widths()
        if error:
            self.query_one("#csm_status", Label).update(
                Text.from_markup(themed_markup(error, self.app.current_theme.dark), emoji=False)
            )
            return
        self._widths = widths
        if self._on_widths_changed is not None:
            self._on_widths_changed(dict(self._widths))
        self.query_one("#csm_status", Label).update("[bold]Column widths applied[/bold]")

    def _reset_widths(self):
        self._widths = {}
        for key in self._resizable_width_keys:
            self.query_one(f"#csm_width_{key}", Input).value = ""
        if self._on_widths_changed is not None:
            self._on_widths_changed({})
        self.query_one("#csm_status", Label).update("[bold]Column widths reset[/bold]")

    def on_button_pressed(self, event: Button.Pressed):
        event.stop()
        button_id = event.button.id or ""
        if button_id == "csm_btn_close":
            self.dismiss()
        elif button_id.startswith("csm_show_"):
            self._toggle_column(button_id.removeprefix("csm_show_"))
        elif button_id == "csm_btn_apply_widths":
            self._apply_widths()
        elif button_id == "csm_btn_reset_widths":
            self._reset_widths()

    def on_input_submitted(self, event: Input.Submitted):
        input_id = event.input.id or ""
        if input_id.startswith("csm_width_"):
            event.stop()
            self._apply_widths()


class StackModal(ModalScreen):
    CSS = """
    StackModal { align: center middle; }
    #sm_dialog {
        width: 40;
        max-width: 95%;
        height: auto;
        max-height: 95%;
        background: $surface;
        border: solid $foreground-muted;
        padding: 0 2 1 2;
    }
    #sm_topbar { dock: top; height: 1; align: right middle; }
    #sm_close {
        height: 1;
        border: none;
        padding: 0;
        width: auto;
        min-width: 1;
        color: $foreground-muted;
        background: transparent;
        text-style: bold;
    }
    #sm_close:hover, #sm_close:focus {
        color: $error;
        background: $boost;
        background-tint: $surface 0%;
    }
    #sm_title { width: 100%; content-align: center middle; text-style: bold; margin-bottom: 1; }
    #sm_toggle_row { height: auto; align: left middle; margin-top: 1; }
    #sm_toggle_row Label { width: auto; margin-right: 1; }
    #sm_toggle { width: auto; border: none; }
    #sm_depth_row { height: auto; align: left middle; margin-top: 1; }
    #sm_depth_row Label { width: auto; margin-right: 1; }
    #sm_depth_input { width: 1fr; height: 1; }
    #sm_error { height: 1; margin-top: 1; }
    #sm_footer { height: 3; align: right middle; margin-top: 1; }
    """

    def __init__(self, show_stack: bool, depth: int, on_confirm: callable):
        super().__init__()
        self._show_stack = show_stack
        self._depth = depth
        self._on_confirm = on_confirm

    def compose(self) -> ComposeResult:
        with VerticalScroll(id="sm_dialog"):
            with Horizontal(id="sm_topbar"):
                yield Button("✕", id="sm_close")
            yield Label("Stack Trace", id="sm_title")
            with Horizontal(id="sm_toggle_row"):
                yield Label("Show stack:")
                yield Switch(value=self._show_stack, id="sm_toggle")
            with Horizontal(id="sm_depth_row"):
                yield Label("Depth:")
                yield Input(value=str(self._depth), id="sm_depth_input")
            yield Label("", id="sm_error")
            with Horizontal(id="sm_footer"):
                yield Button("Save", id="sm_save", classes="confirm")

    def on_button_pressed(self, event: Button.Pressed):
        event.stop()
        if event.button.id in ("sm_close", "sm_save"):
            self._apply()
            self.dismiss()

    def on_key(self, event):
        if event.key == "escape":
            self._apply()
            self.dismiss()

    def _apply(self):
        show = self.query_one("#sm_toggle", Switch).value
        try:
            depth = int(self.query_one("#sm_depth_input", Input).value.strip())
            if depth < 1:
                raise ValueError
        except (ValueError, Exception):
            depth = self._depth
        self._on_confirm(show, depth)


class FilterModal(ModalScreen):
    CSS = """
    FilterModal { align: center middle; }
    #hfm_dialog {
        width: 90%;
        max-width: 95;
        min-width: 40;
        height: auto;
        max-height: 90%;
        background: $surface;
        border: solid $foreground-muted;
        padding: 0 2 1 2;
    }
    #hfm_topbar {
        dock: top;
        height: 1;
        align: right middle;
    }
    #hfm_btn_close {
        height: 1;
        border: none;
        padding: 0;
        width: auto;
        min-width: 1;
        color: $foreground-muted;
        background: transparent;
    }
    #hfm_btn_close:hover, #hfm_btn_close:focus {
        color: $error;
        background: $boost;
        background-tint: $surface 0%;
    }
    #hfm_title {
        width: 100%;
        content-align: center middle;
        text-style: bold;
        margin-bottom: 1;
    }
    .hfm_section { color: $foreground; margin-top: 1; text-style: bold; }
    FilterModal Rule { color: $foreground-muted; margin: 1 0; }
    #hfm_filters_table {
        height: auto;
        max-height: 10;
        border: solid $foreground-muted;
        margin-top: 1;
    }
    #hfm_remove_row { height: auto; margin-top: 1; }
    #hfm_type_row   { height: auto; margin-top: 1; align: left middle; }
    #hfm_pairs_container { height: auto; margin-top: 1; }
    .hfm_pair_row { margin-bottom: 1; align: left middle; }
    .hfm_field_label { width: auto; margin-right: 1; content-align: left middle; }
    .hfm_pair_row Input, .hfm_pair_value { width: 1fr; min-width: 24; }
    .hfm_pair_rm {
        width: 3;
        height: 1;
        border: none;
        min-width: 3;
        color: $foreground-muted;
        background: transparent;
    }
    .hfm_pair_rm:disabled { border: none; }
    .hfm_pair_rm:hover, .hfm_pair_rm:focus {
        border: none;
        color: $error;
        background: $boost;
        background-tint: $surface 0%;
    }
    #hfm_add_ctrl { height: auto; margin-top: 1; align: left middle; }
    #hfm_add_ctrl_spacer { width: 1fr; }
    #hfm_status { height: auto; margin-top: 1; }
    #hfm_filters_table:focus { border: solid $foreground-muted; background-tint: $surface 0%; }
    """

    TYPE_OPTIONS = [("ignore", "ignore"), ("focus", "focus")]
    CONDITION_OPTIONS = [(key.upper() if key == "uri" else key.title(), key)
                         for key in sorted(FilterManager.VALID_KEYS)]
    # The open menu uses four border cells, two option padding cells and a scrollbar.
    SELECT_CHROME_WIDTH = 7

    def __init__(self, filter_manager: FilterManager, on_filters_changed: callable, title: str = "Filters",
                 copy_to=None):
        super().__init__()
        self._fm = filter_manager
        self._on_filters_changed = on_filters_changed
        self._title = title
        self._copy_to = copy_to
        self._editing_id = None
        self._selected_filter_id: int | None = None
        self._pair_counter = 0
        self._active_pairs: list[int] = []

    @classmethod
    def _fit_select_width(cls, select: Select) -> None:
        width = max(cell_len(label) for label, _ in (*cls.TYPE_OPTIONS, *cls.CONDITION_OPTIONS))
        width += cls.SELECT_CHROME_WIDTH
        select.styles.width = width
        select.styles.min_width = width

    def compose(self) -> ComposeResult:
        type_select = Select(
            self.TYPE_OPTIONS,
            id="hfm_sel_type",
            value="ignore",
            allow_blank=False,
            classes="compact_select",
        )
        self._fit_select_width(type_select)
        with VerticalScroll(id="hfm_dialog"):
            with Horizontal(id="hfm_topbar"):
                yield Button("✕", id="hfm_btn_close")
            yield Label(self._title, id="hfm_title")
            yield ToggleRowTable(id="hfm_filters_table", cursor_type="row")
            with WrappingRow(id="hfm_remove_row"):
                yield Button("Edit", id="hfm_btn_edit", disabled=True)
                yield Button("Remove selected", id="hfm_btn_remove", classes="danger", disabled=True)
                if self._copy_to:
                    yield Button(f"Copy to {self._copy_to[0]}", id="hfm_btn_copy", disabled=True)
            yield Rule()
            yield Label("Add filter", id="hfm_form_title", classes="hfm_section")
            with Horizontal(id="hfm_type_row"):
                yield Label("Type      :", classes="hfm_field_label")
                yield type_select
            yield Vertical(id="hfm_pairs_container")
            with WrappingRow(id="hfm_add_ctrl"):
                yield Button("+ Add condition", id="hfm_btn_add_pair")
                yield Label("", id="hfm_add_ctrl_spacer")
                cancel = Button("Cancel", id="hfm_btn_cancel")
                cancel.display = False
                yield cancel
                yield Button("Add Filter", id="hfm_btn_add_filter", classes="confirm")
            yield Label("", id="hfm_status", markup=True)

    def on_mount(self):
        table = self.query_one("#hfm_filters_table", DataTable)
        table.add_column("Active", key="on")
        table.add_column("ID", key="fid")
        table.add_column("Type", key="type")
        table.add_column("Rule", key="rule")
        self._rebuild_table()
        self._add_pair()

    def _rebuild_table(self):
        table = self.query_one("#hfm_filters_table", DataTable)
        selected_key = str(self._selected_filter_id)
        table.clear()
        for f in self._fm.export():
            enabled = f.get("enabled", True)
            on_cell = enabled_cell(enabled, self.app.current_theme.dark)
            rule_str = " ".join(f"{k}={v}" for k, v in f["rule"].items())
            table.add_row(on_cell, str(f["id"]), f["type"], rule_str, key=str(f["id"]))
        if selected_key in table.rows:
            table.move_cursor(row=table.get_row_index(selected_key), animate=False)
        else:
            self._selected_filter_id = None
        self._selection_changed()

    def _selection_changed(self):
        for button_id in ("hfm_btn_remove", "hfm_btn_edit", "hfm_btn_copy"):
            for button in self.query(f"#{button_id}"):
                button.disabled = self._selected_filter_id is None or (
                    button_id == "hfm_btn_edit" and self._editing_id is not None
                )

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted):
        table = event.data_table
        if table.id != "hfm_filters_table" or not 0 <= table.cursor_row < table.row_count:
            return
        if event.row_key == table.ordered_rows[table.cursor_row].key and event.row_key.value is not None:
            self._selected_filter_id = int(event.row_key.value)
            self._selection_changed()

    def on_toggle_row_table_toggle_requested(self, event: ToggleRowTable.ToggleRequested):
        event.stop()
        if event.row_key in event.table.rows:
            draft = FilterManager.from_saved(self._fm.export())
            self._commit(draft, draft.toggle(event.row_key))

    def _remove_selected(self):
        selected_id = self._selected_filter_id
        if selected_id is None:
            return
        draft = FilterManager.from_saved(self._fm.export())
        if self._commit(draft, draft.remove(selected_id)) and self._editing_id == selected_id:
            self._finish_edit()

    def _commit(self, draft, message):
        if message.startswith(("[red]", "[yellow]")):
            self._set_status(message)
            return False
        try:
            self._on_filters_changed(draft.export())
        except (OSError, sqlite3.Error) as error:
            self._set_status(Text(f"Could not save filters: {error}", style="red"))
            return False
        self._rebuild_table()
        self._set_status(message)
        return True

    def _add_pair(self, key="action", value=""):
        self._pair_counter += 1
        pid = self._pair_counter
        self._active_pairs.append(pid)
        key_select = Select(
            self.CONDITION_OPTIONS,
            id=f"hfm_pk_{pid}",
            value=key,
            allow_blank=False,
            classes="compact_select",
        )
        self._fit_select_width(key_select)
        field = Input(id=f"hfm_pv_{pid}", placeholder="value  (* wildcards)", value=value, select_on_focus=False)
        choices = FILTER_CHOICES.get(key)
        available = [(item.title(), item) for item in choices or FILTER_CHOICES["event"]]
        choice = Select(available, id=f"hfm_choice_{pid}", classes="compact_select hfm_pair_value",
                        **({"value": value} if choices and value else {}))
        field.display = choices is None
        choice.display = choices is not None
        row = WrappingRow(
            Label("Condition :", classes="hfm_field_label"),
            key_select,
            field,
            choice,
            Button("✕", id=f"hfm_prm_{pid}", classes="hfm_pair_rm"),
            id=f"hfm_pair_{pid}",
            classes="hfm_pair_row",
        )
        self.query_one("#hfm_pairs_container").mount(row)
        self._update_remove_buttons()

    def _remove_pair(self, pid: int):
        if len(self._active_pairs) <= 1:
            return
        self._active_pairs.remove(pid)
        try:
            self.query_one(f"#hfm_pair_{pid}").remove()
        except Exception:
            pass
        self._update_remove_buttons()

    def _update_remove_buttons(self):
        only_one = len(self._active_pairs) <= 1
        for pid in self._active_pairs:
            try:
                self.query_one(f"#hfm_prm_{pid}", Button).disabled = only_one
            except Exception:
                pass

    def _collect_pairs(self) -> list[str]:
        parts = []
        for pid in self._active_pairs:
            try:
                key = self.query_one(f"#hfm_pk_{pid}", Select).value
                if key in FILTER_CHOICES:
                    val = self.query_one(f"#hfm_choice_{pid}", Select).value
                    if is_select_empty(val):
                        continue
                else:
                    val = self.query_one(f"#hfm_pv_{pid}", Input).value.strip()
                if val and not is_select_empty(key):
                    parts.append(f"{key}={val}")
            except Exception:
                pass
        return parts

    def _add_filter(self):
        f_type = self.query_one("#hfm_sel_type", Select).value
        if is_select_empty(f_type):
            return
        parts = self._collect_pairs()
        if not parts or len(parts) != len(self._active_pairs):
            self._set_status("[red]Complete every condition before saving.[/red]")
            return
        if len({part.split("=", 1)[0] for part in parts}) != len(parts):
            self._set_status("[red]Use each condition only once per rule.[/red]")
            return
        draft = FilterManager.from_saved(self._fm.export())
        msg = (draft.add(str(f_type), parts) if self._editing_id is None
               else draft.edit(self._editing_id, str(f_type), parts))
        if self._commit(draft, msg):
            self._finish_edit()

    def _replace_pairs(self, rule):
        for pid in self._active_pairs:
            self.query_one(f"#hfm_pair_{pid}").remove()
        self._active_pairs.clear()
        for key, value in rule.items():
            self._add_pair(key, value)

    def _edit_selected(self):
        if self._editing_id is not None:
            return
        item = next((f for f in self._fm.export() if f["id"] == self._selected_filter_id), None)
        if item is None:
            return
        self._editing_id = item["id"]
        self._selection_changed()
        self.query_one("#hfm_sel_type", Select).value = item["type"]
        self.query_one("#hfm_form_title", Label).update(f"Edit filter #{self._editing_id}")
        self.query_one("#hfm_btn_add_filter", Button).label = "Save filter"
        self.query_one("#hfm_btn_cancel", Button).display = True
        self._replace_pairs(item["rule"])

    def _finish_edit(self):
        self._editing_id = None
        self._selection_changed()
        self.query_one("#hfm_form_title", Label).update("Add filter")
        self.query_one("#hfm_btn_add_filter", Button).label = "Add Filter"
        self.query_one("#hfm_btn_cancel", Button).display = False
        self._replace_pairs({"action": ""})

    def on_select_changed(self, event: Select.Changed):
        selector = event.select.id or ""
        if not selector.startswith("hfm_pk_"):
            return
        pid = int(selector.rsplit("_", 1)[1])
        if pid not in self._active_pairs:
            return
        choices = FILTER_CHOICES.get(event.value)
        choice = self.query_one(f"#hfm_choice_{pid}", Select)
        previous = choice.value
        if choices:
            choice.set_options([(item.title(), item) for item in choices])
            if previous in choices:
                choice.value = previous
        choice.display = bool(choices)
        self.query_one(f"#hfm_pv_{pid}", Input).display = not choices

    def _set_status(self, msg):
        self.query_one("#hfm_status", Label).update(
            msg if isinstance(msg, Text) else Text.from_markup(themed_markup(msg, self.app.current_theme.dark), emoji=False)
        )

    def on_button_pressed(self, event: Button.Pressed):
        event.stop()
        button_id = event.button.id or ""
        if button_id == "hfm_btn_close":
            self.dismiss()
        elif button_id == "hfm_btn_remove":
            self._remove_selected()
        elif button_id == "hfm_btn_edit":
            self._edit_selected()
        elif button_id == "hfm_btn_cancel":
            self._finish_edit()
        elif button_id == "hfm_btn_copy":
            item = next((f for f in self._fm.export() if f["id"] == self._selected_filter_id), None)
            if item is not None:
                self._set_status(self._copy_to[1](item))
        elif button_id == "hfm_btn_add_pair":
            self._add_pair()
        elif button_id == "hfm_btn_add_filter":
            self._add_filter()
        elif button_id.startswith("hfm_prm_"):
            self._remove_pair(int(button_id.split("_")[-1]))

    def on_input_submitted(self, event: Input.Submitted):
        if event.input.id and event.input.id.startswith("hfm_pv_"):
            self._add_filter()
