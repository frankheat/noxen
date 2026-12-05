import unittest
from unittest.mock import patch

from textual.app import App
from textual.widgets import Select
from noxen.textual_compat import refresh_select_options, is_select_empty


class SelectApp(App):
    def compose(self):
        yield Select([('One', 'one'), ('Two', 'two')], value='one')

    def on_select_changed(self, event):
        self.changes.append(event.value)

    def __init__(self):
        self.changes = []
        super().__init__()


class SelectRefreshTests(unittest.IsolatedAsyncioTestCase):
    async def test_identical_snapshot_does_not_rebuild_or_notify(self):
        app = SelectApp()
        async with app.run_test() as pilot:
            select = app.query_one(Select)
            await pilot.pause()
            app.changes.clear()
            with patch.object(select, 'set_options', wraps=select.set_options) as rebuild:
                refresh_select_options(select, [('One', 'one'), ('Two', 'two')])
                await pilot.pause()
                rebuild.assert_not_called()
            self.assertEqual(select.value, 'one')
            self.assertEqual(app.changes, [])

    async def test_updated_snapshot_keeps_selection_or_notifies_only_final_value(self):
        app = SelectApp()
        async with app.run_test() as pilot:
            select = app.query_one(Select)
            await pilot.pause()
            app.changes.clear()
            refresh_select_options(select, [('Renamed', 'one'), ('Three', 'three')])
            await pilot.pause()
            self.assertEqual(select.value, 'one')
            self.assertEqual(app.changes, [])
            refresh_select_options(select, [('Three', 'three')], fallback='three')
            await pilot.pause()
            self.assertEqual(app.changes, ['three'])
            app.changes.clear()
            refresh_select_options(select, [])
            await pilot.pause()
            self.assertTrue(is_select_empty(select.value))
            self.assertEqual(len(app.changes), 1)
