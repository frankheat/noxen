"""Edit keyboard preferences as a single, validated transaction."""

from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, DataTable, Input, Label

from noxen.modals import ModalButton
from noxen.shortcuts import BY_ID, DEFAULTS, SHORTCUTS, normalize_key, save_shortcuts, terminal_key, validate


class ShortcutKeyModal(ModalScreen):
    BINDINGS = [("escape", "dismiss", "Cancel")]
    CSS = """
    ShortcutKeyModal { align: center middle; }
    #shortcut_key_dialog { width: 76; max-width: 95%; height: auto; max-height: 95%;
        background: $surface; border: solid $foreground-muted; padding: 1 2; }
    #shortcut_key_title { text-style: bold; margin-bottom: 1; }
    #shortcut_key { width: 1fr; }
    #shortcut_received { width: 1fr; height: auto; min-height: 2; margin-top: 1; }
    .shortcut_buttons { height: auto; align: right middle; margin-top: 1; }
    .shortcut_buttons Button { margin-left: 1; }
    """

    def __init__(self, action_id, key):
        super().__init__()
        self.action_id, self.key = action_id, key
        self.recording = False
        self._record_timer = None

    def compose(self):
        with VerticalScroll(id="shortcut_key_dialog"):
            yield Label(BY_ID[self.action_id].name, id="shortcut_key_title")
            yield Label("Record a combination, or enter its key name.")
            yield Input(self.key, id="shortcut_key", classes="field", select_on_focus=False)
            yield Label("", id="shortcut_received", markup=False)
            with Horizontal(classes="shortcut_buttons"):
                yield Button("Record", id="shortcut_record")
                yield Button("Cancel", id="shortcut_key_cancel")
                yield Button("Use", id="shortcut_key_use", classes="confirm")

    def stop_recording(self):
        self.recording = False
        if self._record_timer is not None:
            self._record_timer.stop()
            self._record_timer = None
        self.query_one("#shortcut_record", Button).label = "Record"
        self.query_one("#shortcut_key_use", Button).disabled = False

    def capture_key(self, key):
        self.stop_recording()
        try:
            key = terminal_key(key)
        except ValueError as error:
            self.query_one("#shortcut_received", Label).update(str(error))
        else:
            self.query_one("#shortcut_key", Input).value = key
            self.query_one("#shortcut_received", Label).update(f"Received: {key}")

    def recording_timeout(self):
        self.stop_recording()
        self.query_one("#shortcut_received", Label).update("No key received. Try another combination.")

    def on_unmount(self):
        if self._record_timer is not None:
            self._record_timer.stop()

    def on_button_pressed(self, event):
        event.stop()
        if event.button.id == "shortcut_record":
            if self.recording:
                self.stop_recording()
                return
            self.recording = True
            self.query_one("#shortcut_record", Button).label = "Stop recording"
            self.query_one("#shortcut_key_use", Button).disabled = True
            self.query_one("#shortcut_received", Label).update("Press a combination. It will not execute an action.")
            self._record_timer = self.set_timer(10, self.recording_timeout)
        elif event.button.id == "shortcut_key_cancel":
            self.dismiss(None)
        elif event.button.id == "shortcut_key_use":
            try:
                key = normalize_key(self.query_one("#shortcut_key", Input).value)
            except ValueError as error:
                self.query_one("#shortcut_received", Label).update(str(error))
            else:
                self.dismiss(key)


class ShortcutsModal(ModalScreen):
    BINDINGS = [("escape", "dismiss", "Cancel")]
    CSS = """
    ShortcutsModal { align: center middle; }
    #shortcuts_dialog { width: 95%; max-width: 125; height: 90%;
        background: $surface; border: solid $foreground-muted; padding: 1 2; }
    #shortcuts_title { text-style: bold; margin-bottom: 1; }
    #shortcut_content { height: 1fr; }
    #shortcut_search { margin-bottom: 1; }
    #shortcut_table { height: 1fr; min-height: 4; }
    #shortcut_description { width: 1fr; height: auto; min-height: 2; margin-top: 1; }
    #shortcut_error { width: 1fr; height: auto; color: $error; }
    .shortcut_buttons { height: auto; align: right middle; margin-top: 1; }
    .shortcut_buttons Button { margin-left: 1; }
    #shortcut_row_actions { align-horizontal: left; }
    #shortcut_row_actions Button { margin-left: 0; margin-right: 1; }
    #shortcut_restore_all { dock: left; margin-left: 0; }
    ShortcutsModal.compact #shortcuts_dialog { padding: 0 1; }
    ShortcutsModal.compact #shortcuts_title { margin-bottom: 0; }
    ShortcutsModal.compact #shortcut_search { margin-bottom: 0; }
    ShortcutsModal.compact #shortcut_description { min-height: 1; margin-top: 0; }
    ShortcutsModal.compact .shortcut_buttons { margin-top: 0; }
    """

    def __init__(self, overrides):
        super().__init__()
        self.pending = DEFAULTS | overrides
        self.selected = SHORTCUTS[0].id

    def compose(self):
        with Vertical(id="shortcuts_dialog"):
            with VerticalScroll(id="shortcut_content"):
                yield Label("Keyboard shortcuts", id="shortcuts_title")
                yield Input(placeholder="Search actions", id="shortcut_search", classes="field")
                yield DataTable(id="shortcut_table", cursor_type="row")
                yield Label("", id="shortcut_description", markup=False)
                yield Label("", id="shortcut_error", markup=False)
            with Horizontal(id="shortcut_row_actions", classes="shortcut_buttons"):
                yield ModalButton("Change", id="shortcut_change")
                yield Button("Restore default", id="shortcut_restore")
            with Horizontal(classes="shortcut_buttons"):
                yield Button("Restore all", id="shortcut_restore_all")
                yield Button("Cancel", id="shortcuts_cancel")
                yield Button("Apply", id="shortcuts_apply", classes="confirm")

    def on_mount(self):
        self.set_class(self.size.height < 30, "compact")
        self.query_one("#shortcut_table", DataTable).add_columns("Action", "Shortcut", "Context")
        self.refresh_rows()

    def on_resize(self, event):
        self.set_class(event.size.height < 30, "compact")

    def refresh_rows(self):
        table = self.query_one("#shortcut_table", DataTable)
        search = self.query_one("#shortcut_search", Input).value.casefold()
        table.clear()
        visible = []
        for item in SHORTCUTS:
            context = "All screens" if "*" in item.contexts else ", ".join(sorted(item.contexts)).title()
            if search not in f"{item.name} {context} {self.pending[item.id]}".casefold():
                continue
            visible.append(item.id)
            table.add_row(item.name, self.pending[item.id], context, key=item.id)
        if self.selected in visible:
            table.move_cursor(row=visible.index(self.selected))
        elif visible:
            self.selected = visible[0]
            table.move_cursor(row=0)
        for id in ("shortcut_change", "shortcut_restore"):
            self.query_one(f"#{id}", Button).disabled = not visible
        self.query_one("#shortcut_description", Label).update(BY_ID[self.selected].description if visible else "No matching actions.")
        self.validate_pending()

    def validate_pending(self):
        try:
            validate(self.pending)
        except ValueError as error:
            self.query_one("#shortcut_error", Label).update(str(error))
            self.query_one("#shortcuts_apply", Button).disabled = True
        else:
            self.query_one("#shortcut_error", Label).update("")
            self.query_one("#shortcuts_apply", Button).disabled = False

    def on_input_changed(self, event):
        if event.input.id == "shortcut_search":
            event.stop()
            self.refresh_rows()

    def on_data_table_row_highlighted(self, event):
        event.stop()
        # A rebuild may leave queued highlights for rows that are no longer visible.
        table = self.query_one("#shortcut_table", DataTable)
        if table.row_count:
            self.selected = table.coordinate_to_cell_key(table.cursor_coordinate).row_key.value
            self.query_one("#shortcut_description", Label).update(BY_ID[self.selected].description)

    def change_selected(self):
        action_id = self.selected

        def changed(key):
            if key is not None:
                self.pending[action_id] = key
                self.refresh_rows()

        self.app.push_screen(ShortcutKeyModal(action_id, self.pending[action_id]), changed)

    def on_button_pressed(self, event):
        event.stop()
        id = event.button.id
        if id == "shortcut_change":
            self.change_selected()
        elif id == "shortcut_restore":
            self.pending[self.selected] = DEFAULTS[self.selected]
            self.refresh_rows()
        elif id == "shortcut_restore_all":
            self.pending = dict(DEFAULTS)
            self.refresh_rows()
        elif id == "shortcuts_cancel":
            self.dismiss(None)
        elif id == "shortcuts_apply":
            try:
                overrides = validate(self.pending)
                save_shortcuts(overrides)
            except (OSError, ValueError) as error:
                self.query_one("#shortcut_error", Label).update(f"Could not save keyboard shortcuts. {error}")
                return
            self.app.apply_shortcuts(overrides)
            self.dismiss(None)
            self.app.notify("Keyboard shortcuts saved", timeout=2)
