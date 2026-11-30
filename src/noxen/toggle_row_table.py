"""A row table with a clickable toggle in its first column."""

from textual import events
from textual.binding import Binding
from textual.message import Message
from textual.widgets import DataTable


class ToggleRowTable(DataTable):
    BINDINGS = [Binding("space", "toggle_row", "Toggle", show=False)]

    class ToggleRequested(Message):
        def __init__(self, table: "ToggleRowTable", row_key: str):
            super().__init__()
            self.table = table
            self.row_key = row_key

    def on_click(self, event: events.Click) -> None:
        meta = event.style.meta
        row = meta.get("row", -1)
        if (event.button == 1 and meta.get("column") == 0
                and not meta.get("out_of_bounds") and 0 <= row < self.row_count):
            event.prevent_default()
            event.stop()
            self.move_cursor(row=row)
            self._request_toggle(row)

    def action_toggle_row(self) -> None:
        if 0 <= self.cursor_row < self.row_count:
            self._request_toggle(self.cursor_row)

    def _request_toggle(self, row: int) -> None:
        row_key = self.ordered_rows[row].key.value
        if row_key is not None:
            self.post_message(self.ToggleRequested(self, row_key))
