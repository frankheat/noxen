"""Sender requests and execution records. UI and MCP share SenderService."""

import re
import sqlite3
from uuid import uuid4

from rich.text import Text
from textual import work
from textual.containers import Horizontal, HorizontalScroll, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Input, Label, OptionList, RichLog, Rule, Select
from textual.widgets.option_list import Option

from noxen.loading_status import LoadingStatus
from noxen.operation_button import OperationButton
from noxen.modals import ModalButton
from noxen.monitor_ui import RecordingDialog
from noxen.sender import SenderError, render_sender_detail, validate_request
from noxen.sender_service import endpoint_for_app, sender_io
from noxen.textual_compat import SELECT_EMPTY, is_select_empty, refresh_select_options
from noxen import sender_json
from noxen.sender_json_editor import JsonRequestEditor
from noxen.wrapping_row import WrappingRow


AUTOSAVE_DELAY = 0.8
# A new request has no operation yet. The editor shows where to write one.
NEW_REQUEST_TEXT = sender_json.format_request({"operation": ""})


def request_text(request):
    """The editor text of a saved request."""
    return NEW_REQUEST_TEXT if request == {} else sender_json.format_request(request)


class SenderRenameModal(ModalScreen):
    """Rename a request. The name is what its tab shows."""

    BINDINGS = [("escape", "dismiss", "Cancel")]
    DEFAULT_CSS = """
    SenderRenameModal { align: center middle; }
    SenderRenameModal > Vertical { width: 60; max-width: 90%; height: auto; padding: 1 2; background: $surface; border: solid $foreground-muted; }
    SenderRenameModal Label { margin-bottom: 1; text-style: bold; }
    """

    def __init__(self, name):
        super().__init__()
        self.current = name

    def compose(self):
        with Vertical():
            yield Label("Rename request")
            yield Input(self.current, id="sender_rename", select_on_focus=True, classes="field")

    def on_mount(self):
        self.query_one(Input).focus()

    def on_input_submitted(self, event):
        event.stop()
        self.dismiss(event.value)


class SenderTabMenu(ModalScreen):
    """A short menu opened at a screen position."""

    BINDINGS = [("escape", "dismiss", "Close")]
    DEFAULT_CSS = """
    SenderTabMenu { align: left top; background: transparent; }
    SenderTabMenu OptionList { width: auto; height: auto; border: round $foreground-muted; background: $surface; }
    """

    def __init__(self, x, y, options):
        super().__init__()
        self.position, self.options = (x, y), options

    def compose(self):
        yield OptionList(*(Option(label, id=key) for label, key in self.options))

    def on_mount(self):
        menu = self.query_one(OptionList)
        x, y = self.position
        width = max(len(label) for label, _ in self.options) + 6
        menu.styles.width = width
        menu.styles.offset = (max(0, min(x, self.size.width - width)),
                              max(0, min(y, self.size.height - len(self.options) - 2)))
        menu.focus()

    def on_option_list_option_selected(self, event):
        event.stop()
        self.dismiss(event.option.id)

    def on_click(self, event):
        if event.widget is self:
            self.dismiss(None)


class RequestTab(ModalButton):
    """One saved request, labelled with its name."""

    def __init__(self, row):
        name = row["name"]
        super().__init__(Text(name if len(name) <= 24 else name[:23] + "…"), classes="request_tab",
                         tooltip=None if len(name) <= 24 else name)
        self.request_id = row["id"]

    def on_click(self, event):
        if event.button == 3:
            event.stop()
            self.screen.query_one(SenderPane).open_tab_menu(self.request_id, event.screen_x, event.screen_y)


class SenderDraftsModal(ModalScreen):
    BINDINGS = [("escape", "dismiss", "Close")]
    DEFAULT_CSS = """
    SenderDraftsModal { align: center middle; }
    #sender_drafts_dialog { width: 90%; height: 80%; max-width: 100; padding: 1;
        background: $surface; border: solid $foreground-muted; }
    #sender_drafts_list { height: auto; max-height: 8; }
    #sender_drafts_buttons Button { margin-right: 1; }
    """

    def __init__(self, drafts):
        super().__init__()
        self.drafts = drafts

    def compose(self):
        with Vertical(id="sender_drafts_dialog"):
            yield Label("Recovered Sender drafts")
            yield OptionList(*(Option(Text(f"{name} · revision {revision}"))
                               for _, revision, name, _ in self.drafts), id="sender_drafts_list")
            yield JsonRequestEditor(id="sender_draft_preview", root="draft", show_status=False)
            with WrappingRow(id="sender_drafts_buttons"):
                yield Button("Open copy", id="sender_draft_copy")
                yield Button("Discard", id="sender_draft_discard")
                yield Button("Close", id="sender_draft_close")

    def on_mount(self):
        options = self.query_one(OptionList)
        self.query_one(JsonRequestEditor).area.read_only = True
        options.highlighted = 0
        options.focus()
        self.show_preview(0)

    def show_preview(self, index):
        self.query_one(JsonRequestEditor).area.load(self.drafts[index][3])

    def on_option_list_option_highlighted(self, event):
        self.show_preview(event.option_index)

    def on_button_pressed(self, event):
        event.stop()
        index = self.query_one(OptionList).highlighted
        if event.button.id == "sender_draft_close" or index is None:
            self.dismiss(None)
        else:
            self.dismiss((event.button.id, self.drafts[index]))


class SenderResultLog(RichLog):
    def on_resize(self):
        if self.is_attached and self.app.is_running:
            self.call_after_refresh(self.screen.query_one(SenderPane).render_run_result)


class SenderPane(VerticalScroll, can_focus=False):
    MIN_SPLIT_WIDTH = 76
    PREFERRED_SPLIT_WIDTH = 100
    MIN_REQUEST_WIDTH = 24
    MIN_RESULT_WIDTH = 49  # Includes the margins of the two panels.

    DEFAULT_CSS = """
    SenderPane { height: 1fr; overflow-x: hidden; }
    SenderPane .sender_controls { height: 3; margin: 0 1; }
    SenderPane .sender_targets { width: 1fr; height: 3; }
    SenderPane .sender_connection_actions { width: auto; height: 3; }
    SenderPane.narrow-controls .sender_controls { layout: vertical; height: 6; }
    SenderPane.narrow-controls .sender_targets { width: 100%; }
    SenderPane .sender_targets SelectCurrent { padding: 0 1; }
    SenderPane .sender_targets SelectCurrent > Static#label { text-wrap: nowrap; text-overflow: ellipsis; }
    SenderPane Button { margin-right: 1; }
    SenderPane #sender_device { width: 1fr; min-width: 12; margin-right: 1; }
    SenderPane #sender_app { width: 2fr; min-width: 16; margin-right: 1; }
    SenderPane #sender_state { height: auto; margin: 0 1 1 1; }
    SenderPane.short #sender_state { margin-bottom: 0; }
    SenderPane #sender_tabs { height: auto; max-height: 4; margin: 0 1; scrollbar-size-horizontal: 1; }
    SenderPane #sender_new { height: 3; min-width: 5; border: none; }
    SenderPane #sender_tabs .request_tab.-selected { border: round $accent; color: $accent; }
    SenderPane .side_header Button.-selected { border: round $accent; color: $accent; }
    SenderPane #sender_split { height: 1fr; min-height: 9; }
    SenderPane #sender_request_status { width: 1fr; height: auto; min-height: 1; margin: 0 1; color: $foreground-muted; }
    SenderPane #sender_request_status.error { color: $error; }
    SenderPane .sender_side { width: 1fr; height: 1fr; margin: 0 1; }
    SenderPane #sender_result_side { min-width: 45; border-left: solid $foreground-muted; padding-left: 1; }
    SenderPane.stacked #sender_result_side { min-width: 0; border-left: none; padding-left: 0; }
    SenderPane .side_header { height: 3; }
    SenderPane .side_header > Label { width: 1fr; height: 3; margin-left: 1; content-align: left middle; text-style: bold; }
    SenderPane #sender_result_title { text-wrap: nowrap; text-overflow: ellipsis; }
    SenderPane.short #sender_result_side .side_header Button { margin-right: 0; }
    SenderPane RichLog { height: 1fr; border: none; background: $background; }
    /* Results wrap after layout. The previous layout can briefly be wider than the pane. */
    SenderPane #sender_run_detail { overflow-x: hidden; }
    SenderPane .section_separator { height: 1; margin: 0; }
    SenderPane.stacked #sender_split { layout: vertical; min-height: 20; }
    """

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self._requests = []
        self._selected_id = None
        self._signature = None
        self._load_generation = 0
        self._tab_signature = None
        self._devices = None
        self.applications = {}
        self._application_generation = 0
        self._checking_activity_send = False
        self._run_ids = []      # Runs of the selected request, newest first.
        self._run_id = None     # None follows the latest run.
        self._editor_key = None       # Request id and revision used for saving.
        self._editor_source = None    # Saved request and name when this editor was loaded.
        self._editor_run_id = None    # Historical run used to populate the editor.
        self._editor_baseline = ""    # Its text as saved, to tell edits apart.
        self._drafts = {}             # Unsaved text of requests that are not on screen.
        self._saved_draft = None      # (full text, validation error), for the current editor revision.
        self._editor_write_error = None
        self._autosave = None         # Pending timer of the automatic save.
        self._retry_save = False      # The last save failed for a reason other than the text.
        self._result_shown = None     # What the result panel currently describes.
        self._result_record = None
        self._result_target = None
        self._result_view = "summary"
        self._suggest_on_load = None  # A new request: list the operations once its text is shown.
        self._rows_loaded = False     # The tabs reflect the saved requests at least once.
        self._request_width = None

    @property
    def service(self):
        return self.app.sender_service

    def compose(self):
        with Horizontal(classes="sender_controls"):
            with Horizontal(classes="sender_targets"):
                yield Select([], id="sender_device", prompt="Device")
                yield Select([], id="sender_app", prompt="Sender app")
            with Horizontal(classes="sender_connection_actions"):
                yield ModalButton("Refresh", id="sender_refresh")
                yield ModalButton("Connect", id="sender_connect")
                yield ModalButton("Disconnect", id="sender_disconnect")
        yield Label("Disconnected", id="sender_state", markup=False)
        with HorizontalScroll(id="sender_tabs"):
            yield ModalButton("+", id="sender_new")
        yield Rule(classes="section_separator")
        with Horizontal(id="sender_split"):
            with Vertical(classes="sender_side", id="sender_request_side"):
                with Horizontal(classes="side_header"):
                    yield ModalButton("Send", id="sender_send")
                    yield ModalButton("Cancel", id="sender_cancel_run", tooltip="Ask a running query or file read to stop")
                    drafts = ModalButton("Drafts", id="sender_drafts", tooltip="View drafts recovered after a request changed")
                    drafts.display = False
                    yield drafts
                yield JsonRequestEditor(id="sender_request_detail", show_status=False)
            with Vertical(classes="sender_side", id="sender_result_side"):
                with Horizontal(classes="side_header"):
                    yield ModalButton("‹", id="sender_run_older")
                    yield ModalButton("›", id="sender_run_newer")
                    yield Label("Result", id="sender_result_title", markup=False)
                    yield ModalButton("Raw", id="sender_result_raw", disabled=True, tooltip="Show the saved result")
                    yield ModalButton("Details", id="sender_result_details", disabled=True, tooltip="Show timing and sender")
                yield SenderResultLog(id="sender_run_detail", markup=False, highlight=False, auto_scroll=False, wrap=True,
                                      min_width=1)
        yield LoadingStatus("", id="sender_request_status", markup=False)
        yield Rule(classes="section_separator")

    def on_resize(self):
        width, height = self.size
        # Side-by-side leaves more vertical space on short terminals.
        short = height < 25
        stacked = width < self.MIN_SPLIT_WIDTH or (width < self.PREFERRED_SPLIT_WIDTH and not short)
        changed = stacked != self.has_class("stacked")
        self.set_class(stacked, "stacked")
        self.set_class(short, "short")
        self.set_class(width < 72, "narrow-controls")
        side = self.query_one("#sender_request_side")
        if stacked or self._request_width is None:
            side.styles.width = None
        else:
            side.styles.width = max(self.MIN_REQUEST_WIDTH, min(width - self.MIN_RESULT_WIDTH, self._request_width))
        if changed and self.is_attached and self.app.is_running:
            self.refresh_bindings()

    def on_mount(self):
        self.editor.area.read_only = True
        self.watch(self.query_one("#sender_app", Select), "expanded", self._on_application_menu, init=False)
        self.set_interval(0.3, self.refresh_sender)
        self.refresh_sender()

    def _ui_ready(self) -> bool:
        # Textual removes children before the pane itself becomes unmounted.
        return (
            self.is_attached and self.app.is_running and self.display
            and bool(self.query("#sender_request_status"))
        )

    def selected(self):
        return next((row for row in self._requests if row["id"] == self._selected_id), None)

    @property
    def editor(self):
        return self.query_one(JsonRequestEditor)

    @property
    def editor_target(self):
        return self._selected_id, self._run_id

    def editor_matches_selection(self):
        row = self.selected()
        return (row is not None and self._editor_key == (row["id"], row["revision"])
                and self._editor_run_id == self._run_id and not self.editor.area.read_only)

    def lock_editor_for_load(self):
        area = self.editor.area
        area.close_completions()
        area.read_only = True
        if self._autosave is not None:
            self._autosave.stop()
            self._autosave = None
        status = self.query_one("#sender_request_status", LoadingStatus)
        status.remove_class("error")
        status.show_progress("Loading request…")
        for button in ("#sender_send", "#sender_cancel_run", "#sender_run_older", "#sender_run_newer",
                       "#sender_result_raw", "#sender_result_details"):
            self.query_one(button, OperationButton).set_state(pending=True)
        # Keep the displayed request/result pair until its replacement is ready.
        # Keep result controls visually stable too. Their handler rejects actions
        # until the editor matches the new selection. Resize must not render old data.
        self._result_record = None

    def change_editor_target(self, request_id, run_id):
        """Save the outgoing document before making a different document selectable."""
        target = request_id, run_id
        if target == self.editor_target:
            return True
        if self.flush_editor():
            return False
        self.stash_draft()
        self.lock_editor_for_load()
        self._selected_id, self._run_id = target
        self._signature = None
        self.refresh_sender()
        return True

    def editor_dirty(self):
        area = self.editor.area
        return not area.read_only and area.full_text() != self._editor_baseline

    def show_request_status(self, message, *, error=False):
        status = self.query_one("#sender_request_status", Label)
        status.set_class(error, "error")
        status.update(Text(message))

    def show_editor_state(self):
        row, area = self.selected(), self.editor.area
        if row is None or area.read_only:
            return
        if area.full_text() == self._editor_baseline:
            self.show_request_status("")
            return
        try:
            request = sender_json.parse(area.text, area.folds)
            if request:
                validate_request(request)
        except ValueError as error:
            self.show_request_status(str(error), error=True)
        else:
            self.show_request_status("")

    def editor_needs_save(self):
        return self.editor_dirty() or (not self.editor.area.read_only and self._saved_draft is not None)

    def update_send_button(self, status=None):
        status = self.service.status() if status is None else status
        row = self.selected()
        self.query_one("#sender_send", OperationButton).set_state(
            pending=self._checking_activity_send or (row is not None and not self.editor_matches_selection()), disabled=(
            status["state"] != "ready" or status["active_run"] is not None
            or row is None or not row["request"]
        ))

    def on_text_area_changed(self, event):
        """Edits are saved on their own, a moment after typing stops."""
        event.stop()
        if not self._ui_ready():
            return
        self.show_editor_state()
        if self._autosave is not None:
            self._autosave.stop()
        self._autosave = self.set_timer(AUTOSAVE_DELAY, self.autosave) if self.editor_needs_save() else None

    def autosave(self):
        self._autosave = None
        if self._ui_ready() and self.editor_needs_save():
            self.save_editor(quiet=True)

    def flush_editor(self):
        """Save typing that the automatic save has not reached yet, e.g. when noxen is closing."""
        self._editor_write_error = None
        if self._editor_key is not None and self.editor_needs_save():
            self.save_editor(quiet=True)
        return self._editor_write_error

    def _editor_write_failed(self, error):
        self._editor_write_error = str(error)
        self._retry_save = isinstance(error, (OSError, sqlite3.Error))
        self.show_request_status(f"Could not save draft: {error}", error=True)

    def reconcile_editor(self, current):
        """Keep editing a renamed request, or archive local text before replacing its base."""
        key, source = self._editor_key, self._editor_source
        if key is None or (current is not None and current["revision"] == key[1]):
            return True
        try:
            if (current is not None and source is not None
                    and sender_json.same_payload(current["request"], source["request"])):
                updated_key = (current["id"], current["revision"])
                if self._editor_run_id is None or self._saved_draft is not None:
                    self._saved_draft = self.service.db.sender_draft(*updated_key)
                self._editor_key, self._editor_source = updated_key, current
                return True
            text = self.editor.area.full_text()
            if not sender_json.same_document(text, self._editor_baseline):
                self.service.db.recover_sender_draft(*key, source["name"] if source else "Request", text)
                self.notify("Request changed elsewhere. Your previous text is in Drafts.", severity="warning")
        except (ValueError, OSError, sqlite3.Error) as error:
            self._editor_write_failed(error)
            return False
        self._drafts.pop(key[0], None)
        self.lock_editor_for_load()
        self._editor_key = self._editor_source = self._saved_draft = None
        self._editor_run_id = None
        return True

    def save_editor(self, quiet=False, *, for_send=False):
        """Save the JSON on screen. Returns the saved request, or None if it is not valid.

        `quiet` is the automatic save: text that is not valid yet is normal
        while typing, so it is only noted, without moving the cursor.
        """
        row, area, key = self.selected(), self.editor.area, self._editor_key
        self._editor_write_error = None
        if key is not None:
            try:
                current = self.service.db.sender_request(key[0])
            except (OSError, sqlite3.Error) as error:
                self._editor_write_failed(error)
                return None
            if current is None or current["revision"] != key[1]:
                if not self.reconcile_editor(current):
                    return None
                key = self._editor_key
                if key is None:
                    self._signature = None
                    self.refresh_sender()
                    return None
                self._requests = [dict(item, **current) if item["id"] == key[0] else item for item in self._requests]
                row = self.selected()
        if not self.editor_matches_selection():
            return None  # The editor has not caught up with the selected tab yet: nothing here belongs to it.
        text = area.full_text()
        db = self.service.db
        if sender_json.same_document(text, self._editor_baseline) and (
                not for_send or self._editor_run_id is None or sender_json.same_document(text, request_text(row["request"]))):
            if self._saved_draft is not None:
                try:
                    db.clear_sender_draft(*key)
                except (OSError, sqlite3.Error) as error:
                    self._editor_write_failed(error)
                    return None
                self._saved_draft = None
                self.update_send_button()
            self._editor_baseline = text
            self.show_editor_state()
            return row
        if self._saved_draft is not None and self._saved_draft[0] == text:
            return None
        try:
            # Based on the revision the text was loaded from, so a change made elsewhere is a conflict.
            saved = self.service.save_request(row["name"], sender_json.parse(area.text, area.folds),
                                              row["id"], key[1], consume_draft=True)
        except ValueError as error:
            try:
                db.save_sender_draft(*key, text, str(error))
            except (ValueError, OSError, sqlite3.Error) as write_error:
                self._editor_write_failed(write_error)
            else:
                self._saved_draft = (text, str(error))
                self._drafts.pop(row["id"], None)
                self.show_editor_state()
            self.update_send_button()
            if not quiet:
                if (line := re.match(r"Line (\d+), column (\d+)", str(error))) and not area.has_folded_text():
                    area.move_cursor((int(line.group(1)) - 1, int(line.group(2)) - 1))
                area.focus()
            return None
        except (OSError, sqlite3.Error) as error:
            self._editor_write_failed(error)
            return None
        self._saved_draft = None  # Cleared in the same transaction as the valid revision.
        self._drafts.pop(row["id"], None)
        self._editor_baseline = text
        self._editor_key = (saved["id"], saved["revision"])
        self._editor_source = saved
        self._requests = [dict(r, revision=saved["revision"], request=saved["request"]) if r["id"] == saved["id"] else r
                          for r in self._requests]
        self.show_editor_state()
        self.update_send_button()
        return self.selected()

    def show_request_json(self, row, run):
        """Put the right text in the editor without discarding what the user is typing."""
        area = self.editor.area
        if row is None:
            self._editor_run_id = None
            self._editor_key, self._editor_baseline = None, ""
            self._editor_source = None
            self._saved_draft = None
            area.read_only = True
            area.load("")
            self.show_request_status("No requests yet. Press + to create one.")
        elif run is not None and self._run_id is not None:
            key = (row["id"], row["revision"])
            if run["id"] != self._editor_run_id or key != self._editor_key:
                self._editor_run_id = run["id"]
                self._editor_key = key
                self._editor_source = row
                self._editor_baseline = sender_json.format_request(run["request"])
                self._saved_draft = None
                area.load(self._editor_baseline)
        else:
            key = (row["id"], row["revision"])
            if self._editor_run_id is not None:
                self._editor_run_id = None
                self._editor_key = None
            if key != self._editor_key:
                saved_text = request_text(row["request"])
                self._saved_draft = self.service.db.sender_draft(*key)
                draft_text = self._saved_draft[0] if self._saved_draft is not None else saved_text
                cached = self._drafts.pop(row["id"], None)
                text, folds, revision, baseline = cached if cached and cached[2] == row["revision"] else (
                    draft_text, {}, row["revision"], saved_text)
                self._editor_key, self._editor_baseline = (row["id"], revision), baseline
                self._editor_source = row
                area.load(text, folds)
                if self._suggest_on_load == row["id"] and text == NEW_REQUEST_TEXT:
                    area.move_cursor(area.location(NEW_REQUEST_TEXT.index('""') + 1))
                    area.focus()
                    self.call_after_refresh(area.show_completions, True)
            if self._suggest_on_load == row["id"]:
                self._suggest_on_load = None
        if row is not None:
            area.read_only = False
        self.show_editor_state()
        self.update_send_button()

    def stash_draft(self):
        """Keep what the automatic save cannot: text that is not valid yet, and which blocks are folded."""
        key, area = self._editor_key, self.editor.area
        if key is not None and self._editor_run_id is None and (self.editor_dirty() or area.has_folded_text()):
            self._drafts[key[0]] = (area.text, dict(area.folds), key[1], self._editor_baseline)

    def select_request(self, request_id):
        if request_id != self._selected_id:
            if not self.change_editor_target(request_id, None):
                return False
        for tab in self.query(RequestTab):
            tab.set_class(tab.request_id == request_id, "-selected")
        self.refresh_sender()
        return True

    def focus_default(self):
        tab = next((t for t in self.query(RequestTab) if t.request_id == self._selected_id), None)
        (tab or self.query_one("#sender_new", Button)).focus()

    def refresh_sender(self):
        if not self._ui_ready():
            return  # A timer may fire while the pane is being unmounted.
        devices = [(d.name, d.id) for d in self.app._home_devices]
        if devices != self._devices and not self.app._device_scan_pending:
            select = self.query_one("#sender_device", Select)
            refresh_select_options(select, devices,
                                   fallback=devices[0][1] if len(devices) == 1 else SELECT_EMPTY)
            self._devices = devices
        status = self.service.status()
        label = status["state"].capitalize()
        if status["state"] == "ready" and (identity := status["identity"]):
            label += f" · {identity['package']} · PID {identity['pid']}"
        if status["active_run"]:
            label += f" · Run #{status['active_run']} pending"
        if status["error"]:
            label += f" · {status['error']}"
        self.query_one("#sender_state", Label).update(Text(label))
        self.query_one("#sender_disconnect", Button).disabled = status["state"] == "disconnected"
        self.update_send_button(status)
        self.query_one("#sender_cancel_run", OperationButton).set_state(
            pending=not self.editor_matches_selection(),
            disabled=self.service.cancellable_run(self._selected_id) is None,
        )
        if self._retry_save and self._autosave is None:
            self._retry_save = False
            self._autosave = self.set_timer(AUTOSAVE_DELAY, self.autosave)
        if self._rows_loaded and not self._requests and self.is_on_screen:
            self.ensure_request()  # Shown with nothing to edit, e.g. a new project or after MCP removed the last one.
        signature = (self.service.version, self._selected_id, self._run_id)
        if signature == self._signature:
            return
        self._signature = signature
        self._load_generation += 1
        self.load_rows(signature, self._load_generation)

    @work(exclusive=True, group="sender_rows")
    async def load_rows(self, signature, generation):
        version, selected_id, desired_run = signature

        def is_current():
            return generation == self._load_generation and self._signature == signature and self._ui_ready()

        try:
            requests = sorted(await sender_io(self.service.db.sender_requests), key=lambda row: row["number"])
            if not any(row["id"] == selected_id for row in requests):
                selected_id = requests[0]["id"] if requests else None
            run_ids = [] if selected_id is None else await sender_io(self.service.db.sender_run_ids, selected_id)
            run_id = desired_run if desired_run in run_ids else run_ids[0] if run_ids else None
            run = None if run_id is None else await sender_io(self.service.get_run, run_id)
        except Exception as error:
            if is_current():
                if self.editor.area.read_only:
                    self.show_request_status(f"Could not load request: {error}. Retrying…", error=True)
                    def retry():
                        if is_current():
                            self._signature = None
                            self.refresh_sender()
                    self.set_timer(1, retry)
                else:
                    self.notify(f"Could not read Sender records: {error}", severity="error")
            return
        if not is_current():
            return  # Superseded, or the pane was closed while the records were read.
        if self.service.version != version:
            self.refresh_sender()
            return
        key = self._editor_key
        if key is not None and not self.reconcile_editor(next((row for row in requests if row["id"] == key[0]), None)):
            self._signature = None
            return
        self.query_one("#sender_drafts", Button).display = self.service.db.has_sender_recovered_drafts()
        self._requests, self._run_ids, self._rows_loaded = requests, run_ids, True
        self._selected_id = selected_id
        self._run_id = desired_run if desired_run in run_ids else None
        position = run_ids.index(run_id) if run_ids else 0
        await self.show_tabs()
        if not is_current():
            return
        if self.service.version != version:
            self.refresh_sender()
            return
        row = self.selected()
        if row is None or (run is not None and run.get("request_id") != row["id"]):
            run = None
        # Start the editor from the request that was sent in the selected run.
        self.show_request_json(row, run)
        self.query_one("#sender_run_older", OperationButton).set_state(disabled=position >= len(run_ids) - 1)
        self.query_one("#sender_run_newer", OperationButton).set_state(disabled=position == 0)
        self.query_one("#sender_cancel_run", OperationButton).set_state(disabled=self.service.cancellable_run(self._selected_id) is None)
        same_request = run is not None and (
            sender_json.same_document(self._editor_baseline, sender_json.format_request(run["request"]))
            if self._run_id is not None else sender_json.same_payload(run["request"], row["request"])
        )
        self._result_record = (row, run, len(run_ids) - position, len(run_ids), same_request)
        self.render_run_result()
        # A stale signature means the selection moved while this ran; read again.
        if (self.service.version, self._selected_id, self._run_id) != signature:
            self.refresh_sender()

    def render_run_result(self):
        if self._result_record is None or not self._ui_ready():
            return
        row, run, position, count, same_request = self._result_record
        result_log = self.query_one("#sender_run_detail", RichLog)
        if not result_log.content_size.width:
            return
        width = max(1, result_log.content_size.width - 1)
        target = (row and row["id"], run and run["id"])
        raw_available = run is not None and "result" in run
        if target != self._result_target or (self._result_view == "raw" and not raw_available):
            self._result_target = target
            self._result_view = "summary"
        for view, disabled in (("raw", not raw_available), ("details", run is None)):
            button = self.query_one(f"#sender_result_{view}", OperationButton)
            button.set_state(disabled=disabled)
            button.set_class(self._result_view == view, "-selected")
        title_label = self.query_one("#sender_result_title", Label)
        title_width = title_label.content_size.width
        shown = (target, run and (run["state"], run.get("receivedAt"), run.get("cancellationRequested")),
                 same_request, self._result_view, width, title_width, position, count)
        if shown == self._result_shown:
            return  # An automatic save alone leaves the scroll position intact.
        self._result_shown = shown
        if run is None:
            title = "Result"
        else:
            full_title = f"Result · run {position} of {count}"
            title = full_title if len(full_title) <= title_width else f"{position}/{count}"
        title_label.update(Text(title))
        result_log.clear()
        if row is not None and run is None:
            result_log.write(Text("Not sent yet.", style="dim"), width=width)
        elif row is not None:
            result_log.write(render_sender_detail(
                run, view=self._result_view, request_changed=not same_request),
                width=width)

    async def show_tabs(self):
        tabs = self.query_one("#sender_tabs", HorizontalScroll)
        signature = tuple((row["id"], row["name"]) for row in self._requests)
        if signature != self._tab_signature:
            # Recorded only once the tabs are back: a rebuild cut short by a newer load
            # (this worker is exclusive) is redone by it, instead of leaving no tabs.
            self._tab_signature = None
            with self.app.batch_update():
                await tabs.remove_children(RequestTab)
                if not self._ui_ready():
                    return
                if self._requests:
                    await tabs.mount(*(RequestTab(row) for row in self._requests), before="#sender_new")
            if not self._ui_ready():
                return
            self._tab_signature = signature
        for tab in tabs.query(RequestTab):
            tab.set_class(tab.request_id == self._selected_id, "-selected")
            if tab.request_id == self._selected_id:
                # After layout: a tab mounted in this pass has no position yet.
                self.call_after_refresh(tab.scroll_visible, animate=False)

    def on_select_changed(self, event):
        event.stop()
        if event.select.id == "sender_device":
            self.applications = {}
            refresh_select_options(self.query_one("#sender_app", Select), [])
            self._refresh_applications(event.value)

    def _on_application_menu(self, expanded):
        if expanded and self._ui_ready():
            self._refresh_applications(self.query_one("#sender_device", Select).value)

    def _refresh_applications(self, device_id):
        self._application_generation += 1
        if not is_select_empty(device_id):
            self.load_applications(device_id, self._application_generation)

    @property
    def can_adjust_detail(self):
        return not self.has_class("stacked") and self.size.width >= self.MIN_SPLIT_WIDTH

    def adjust_detail(self, delta):
        """Alt+Left / Alt+Right move the divider between request and result."""
        if not self.can_adjust_detail:
            return
        left = self.query_one("#sender_request_side")
        total = self.query_one("#sender_split").size.width
        self._request_width = max(self.MIN_REQUEST_WIDTH, min(total - self.MIN_RESULT_WIDTH, left.size.width + delta * 4))
        left.styles.width = self._request_width

    @work(group="sender_apps")
    async def load_applications(self, device_id, generation):
        devices = self.app._home_devices
        resolver = getattr(devices, "get_device", None)
        if resolver is None:
            return
        try:
            def scan():
                return resolver(device_id, timeout=5).enumerate_applications()
            applications = await sender_io(scan)
            if generation != self._application_generation or not self._ui_ready():
                return
            self.applications = {f"{a.identifier}:{a.pid}": a for a in applications if a.pid}
            refresh_select_options(self.query_one("#sender_app", Select), [
                (f"{a.name} · {a.identifier} · {a.pid}", key)
                for key, a in sorted(self.applications.items(), key=lambda item: item[1].name.casefold())])
        except Exception as error:
            if generation == self._application_generation and self._ui_ready():
                self.notify(str(error), severity="error")

    @work(group="sender_controls")
    async def connect_sender(self, device, package, pid, token):
        try:
            endpoint = endpoint_for_app(self.app, device, pid)
            await self.service.connect(endpoint, package, token)
        except Exception as error:
            self.notify(str(error), severity="error")
        self.refresh_sender()

    def next_name(self):
        """New requests are named with the next free number; the name is the tab label."""
        names = [row["name"] for row in self.service.db.sender_requests()]  # Not the last refresh: it may be stale.
        return str(max([int(name) for name in names if name.isdecimal() and len(name) <= 9], default=0) + 1)

    def open_recovered_drafts(self):
        db = self.service.db
        drafts = db.sender_recovered_drafts()
        if not drafts:
            self.query_one("#sender_drafts", Button).display = False
            return

        def chosen(choice):
            if choice is None:
                return
            action, (request_id, revision, name, text) = choice
            if action == "sender_draft_discard":
                def discard(confirmed):
                    if not confirmed:
                        return
                    try:
                        db.discard_sender_recovered_draft(request_id, revision, text)
                        self.query_one("#sender_drafts", Button).display = db.has_sender_recovered_drafts()
                    except (ValueError, OSError, sqlite3.Error) as error:
                        self.notify(str(error), severity="error")
                self.app.push_screen(RecordingDialog("Discard this recovered draft?", "Discard"), discard)
                return
            try:
                name = name[:190] + " recovered"
                try:
                    request = sender_json.parse(text)
                    if request:
                        validate_request(request)
                except ValueError as error:
                    saved = self.service.save_request(name, {}, draft=(text, str(error)))
                else:
                    saved = self.service.save_request(name, request)
                self.select_request(saved["id"])
                self.notify("Opened a copy of the recovered draft")
            except (ValueError, OSError, sqlite3.Error) as error:
                self.notify(str(error), severity="error")

        self.app.push_screen(SenderDraftsModal(drafts), chosen)

    def duplicate_request(self):
        try:
            row = self.selected()
            if row is None:
                return
            area = self.editor.area
            if not self.editor_matches_selection():
                raise ValueError("Wait for the selected request to finish loading")
            if self.editor_needs_save():
                row = self.save_editor(quiet=True)
                if row is None:
                    if self._editor_write_error is None:
                        self.notify("Fix the request before duplicating it", severity="warning")
                    return
            request = sender_json.parse(area.text, area.folds) if self._editor_run_id is not None else row["request"]
            name = self.next_name() if row["name"].isdecimal() else (row["name"] + " copy")[:200]
            self.select_request(self.service.save_request(name, request)["id"])
        except (ValueError, OSError, sqlite3.Error) as error:
            self.notify(str(error), severity="error")

    def receive_request(self, request):
        """Add a request prepared in another tab and select it, named with the next number like +.

        One that is not valid as captured is saved as a draft over an empty
        request, so it can be repaired here instead of being altered.
        """
        name = self.next_name()
        try:
            saved = self.service.save_request(name, request)
        except SenderError as error:
            text = sender_json.format_request(request)
            try:
                saved = self.service.save_request(name, {}, draft=(text, str(error)))
            except (ValueError, OSError, sqlite3.Error) as write_error:
                self.notify(f"Could not save draft {name}: {write_error}", severity="error")
                return
            else:
                self.notify(f"Sender request {name}: {error}", severity="warning")
        else:
            self.notify(f"Sent to Sender as request {name}")
        self.select_request(saved["id"])

    def browse_runs(self, step):
        if self._run_ids and self.editor_matches_selection():
            current = self._run_ids.index(self._run_id) if self._run_id in self._run_ids else 0
            target = max(0, min(len(self._run_ids) - 1, current + step))
            self.change_editor_target(self._selected_id, None if target == 0 else self._run_ids[target])

    def dispatch_request(self, row, token, origin):
        run = self.service.execute(row["id"], row["revision"], token, uuid4().hex)
        if self.editor_target == origin:
            self.change_editor_target(row["id"], None)
        self.notify(f"Sender run #{run['id']} started")

    @work(group="sender_controls")
    async def send_activity(self, row, token, origin):
        try:
            context = await self.service.activity_context(token)
            if context["state"] == "background":
                confirmed = await self.app.push_screen_wait(RecordingDialog(
                    f"{context['package']} is running in the background. "
                    "Android may block the Activity launch.\n\n"
                    "To retry from the foreground, cancel and open the sender app on Android.",
                    "Send anyway",
                ))
                if not confirmed:
                    return
            self.dispatch_request(row, token, origin)
        except Exception as error:
            self.notify(str(error), severity="error")
        finally:
            self._checking_activity_send = False
            if self.is_mounted:
                self.refresh_sender()

    def open_tab_menu(self, request_id, x, y):
        if not self.select_request(request_id):
            return
        def chosen(action):
            row = self.service.db.sender_request(request_id) if action else None
            if row is None:
                return
            try:
                if action == "rename":
                    def renamed(name):
                        if name is None or name == row["name"]:
                            return
                        try:
                            current = self.service.db.sender_request(request_id)
                            saved = self.service.save_request(name, current["request"], request_id, current["revision"])
                            # Only the name changed: text being typed is still based on the same request.
                            if self._editor_key == (request_id, current["revision"]):
                                self.reconcile_editor(saved)
                            self._requests = [
                                dict(item, revision=saved["revision"], name=saved["name"])
                                if item["id"] == request_id else item for item in self._requests
                            ]
                            draft = self._drafts.get(request_id)
                            if draft is not None and draft[2] == current["revision"]:
                                self._drafts[request_id] = (draft[0], draft[1], saved["revision"], draft[3])
                            self.refresh_sender()
                        except Exception as error:
                            self.notify(str(error), severity="error")
                    self.app.push_screen(SenderRenameModal(row["name"]), renamed)
                elif action == "close":
                    self.remove_requests([row])
                elif action in closing:
                    request_ids = set(closing[action])
                    self.remove_requests([row for row in self.service.db.sender_requests() if row["id"] in request_ids])
                self.refresh_sender()
            except Exception as error:
                self.notify(str(error), severity="error")
        order = [row["id"] for row in self._requests]
        position = order.index(request_id) if request_id in order else 0
        closing = {"close_other": order[:position] + order[position + 1:],
                   "close_left": order[:position], "close_right": order[position + 1:]}
        options = [("Rename", "rename"), ("Close", "close")]
        options += [(label, key) for label, key in (("Close other tabs", "close_other"),
                    ("Close tabs to the left", "close_left"), ("Close tabs to the right", "close_right"))
                    if closing[key]]
        self.app.push_screen(SenderTabMenu(x, y, options), chosen)

    def remove_requests(self, rows):
        """Close requests and discard their editor state once deletion succeeds."""
        self.service.remove_requests([(row["id"], row["revision"]) for row in rows], recover_drafts=False)
        for row in rows:
            self._drafts.pop(row["id"], None)
            if self._editor_key is not None and self._editor_key[0] == row["id"]:
                self.lock_editor_for_load()
                self._editor_key, self._editor_baseline = None, self.editor.area.full_text()
        if not self.service.db.sender_requests():
            self._suggest_on_load = self.ensure_request()["id"]
            self.select_request(self._suggest_on_load)

    def ensure_request(self):
        """There is always a request on screen: an empty one is created when none is left."""
        current = self.service.db.sender_requests()  # Read again: one may have been saved meanwhile.
        if not current:
            self.service.save_request(self.next_name(), {})
            current = self.service.db.sender_requests()
        return min(current, key=lambda row: row["number"])

    async def on_button_pressed(self, event):
        event.stop()
        button = event.button.id
        try:
            if isinstance(event.button, RequestTab):
                self.select_request(event.button.request_id)
            elif button == "sender_connect":
                device = self.query_one("#sender_device", Select).value
                if is_select_empty(device):
                    raise ValueError("Select a device")
                application = self.applications.get(self.query_one("#sender_app", Select).value)
                if application is None:
                    raise ValueError("Choose a running app; open it on the device and Refresh if needed")
                self.connect_sender(device, application.identifier, application.pid, self.service.token)
            elif button == "sender_refresh":
                self._refresh_applications(self.query_one("#sender_device", Select).value)
            elif button == "sender_disconnect":
                await self.service.disconnect(self.service.token)
            elif button == "sender_new":
                if self.flush_editor():
                    return
                saved = self.service.save_request(self.next_name(), {})
                self._suggest_on_load = saved["id"]
                self.select_request(saved["id"])
            elif button == "sender_drafts":
                self.open_recovered_drafts()
            elif button == "sender_cancel_run":
                if self.editor_matches_selection() and (run_id := self.service.cancellable_run(self._selected_id)) is not None:
                    await self.service.cancel(run_id, self.service.token)
            elif button in ("sender_run_older", "sender_run_newer"):
                self.browse_runs(1 if button == "sender_run_older" else -1)
            elif button in ("sender_result_raw", "sender_result_details"):
                if not self.editor_matches_selection():
                    return
                view = button.removeprefix("sender_result_")
                self._result_view = "summary" if self._result_view == view else view
                self.render_run_result()
            elif button == "sender_send":
                if self._checking_activity_send or not self.editor_matches_selection():
                    return
                row = self.save_editor(for_send=True)  # Send what is on screen.
                if row is None:
                    return
                if row["request"] == {}:
                    raise ValueError("Choose an operation first")
                if row["request"]["operation"] == "startActivity":
                    self._checking_activity_send = True
                    self.send_activity(row, self.service.token, self.editor_target)
                else:
                    self.dispatch_request(row, self.service.token, self.editor_target)
            self.refresh_sender()
        except Exception as error:
            self.notify(str(error), severity="error")
