"""Buttons distinguish temporary work from unavailable actions."""

from textual.widgets import Button


class OperationButton(Button):
    """Block activation during work without changing the last available appearance.

    Call set_state(pending=True) while loading, then publish the final disabled
    state when the new snapshot is ready. Domain handlers must still validate
    their context, including actions invoked through shortcuts or MCP.
    """

    pending = False

    def set_state(self, *, pending=False, disabled=None):
        self.pending = pending
        if not pending and disabled is not None:
            self.disabled = disabled

    def press(self):
        if self.pending:
            return self
        return super().press()

    def on_button_pressed(self, event: Button.Pressed):
        if event.button is self and self.pending:
            event.stop()
