import unittest

from textual.app import App
from textual.widgets import Button

from noxen.operation_button import OperationButton


class ButtonApp(App):
    def __init__(self):
        super().__init__()
        self.activations = 0

    def compose(self):
        yield OperationButton("Run", id="run")
        yield OperationButton("Action", id="action", action="app.test_run")
        yield OperationButton("Unavailable", id="unavailable", disabled=True)

    def on_button_pressed(self, event: Button.Pressed):
        self.activations += 1

    def action_test_run(self):
        self.activations += 1


class OperationButtonTests(unittest.IsolatedAsyncioTestCase):
    async def test_pending_blocks_mouse_keyboard_and_programmatic_activation_without_restyling(self):
        app = ButtonApp()
        async with app.run_test() as pilot:
            for id in ("run", "action"):
                button = app.query_one(f"#{id}", OperationButton)
                button.set_state(pending=True, disabled=True)
                self.assertFalse(button.disabled)
                button.press()
                await pilot.click(button)
                button.focus()
                await pilot.press("enter")
                await pilot.pause()
                self.assertEqual(app.activations, 0)
                self.assertFalse(button.has_class("-active"))
                button.set_state(disabled=False)
                button.press()
                await pilot.pause()
                self.assertEqual(app.activations, 1)
                app.activations = 0

    async def test_queued_press_is_discarded_when_operation_starts_before_delivery(self):
        app = ButtonApp()
        async with app.run_test() as pilot:
            button = app.query_one("#run", OperationButton)
            button.post_message(Button.Pressed(button))
            button.set_state(pending=True)
            await pilot.pause()
            self.assertEqual(app.activations, 0)

    async def test_final_availability_is_applied_and_no_pending_state_survives_completion(self):
        app = ButtonApp()
        async with app.run_test():
            button = app.query_one("#unavailable", OperationButton)
            button.set_state(pending=True, disabled=False)
            self.assertTrue(button.disabled)
            button.set_state(disabled=False)
            self.assertFalse(button.pending)
            self.assertFalse(button.disabled)
            button.set_state(pending=True)
            button.set_state(disabled=True)
            self.assertFalse(button.pending)
            self.assertTrue(button.disabled)
