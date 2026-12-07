import asyncio
import copy
from types import SimpleNamespace
from unittest.mock import patch

from textual.widgets import Input, RichLog, Rule

from noxen.app import NoxenApp
from noxen.frida_session import ModificationResume
from noxen.history_table import HistoryTable
from tests.ui_test_case import IsolatedAppTestCase


def payload(i):
    return {'className': 'Example', 'methodName': 'getIntent', 'stackTrace': [],
            'infoIntent': {'action': f'EVENT_{i}', 'data': None, 'mimeType': None,
                           'extras': {}, 'flags': 0, 'categories': []}}


class HistoryViewTests(IsolatedAppTestCase):
    def make_app(self, count=20):
        app = NoxenApp(SimpleNamespace(project=None,
            new_project=str(self.settings_path.parent / 'view.noxen'), skip_device_scan=True))
        self.addCleanup(app.db.close)
        for i in range(count):
            app._on_history_intent(payload(i), i)
        return app

    async def open_history(self, app, pilot):
        app.query_one('#main_tabs').active = 'tab_history'
        await pilot.pause()
        return app.query_one(HistoryTable)

    def assert_detail(self, app, table):
        self.assertEqual(app._history_selected_entry['id'], table.selected_id)
        self.assertIn(app._history_selected_entry['intent']['action'],
                      '\n'.join(line.text for line in app.query_one('#history_detail', RichLog).lines))

    async def test_json_details_reflow_without_horizontal_scroll_or_losing_content(self):
        app = self.make_app(count=0)
        captured = payload(0)
        value = "content://demo/" + "路" * 180 + "/end"
        captured["infoIntent"]["data"] = value
        entry_id = app._on_history_intent(captured, 0)
        async with app.run_test(size=(120, 45)) as pilot:
            await self.open_history(app, pilot)
            app.action_toggle_detail_view()
            app._on_intercept_display("", entry_id, "held")
            for tab, selector in (("tab_history", "#history_detail"), ("tab_intercept", "#intercept_output")):
                app.query_one("#main_tabs").active = tab
                await pilot.resize_terminal(120, 45)
                await pilot.pause()
                detail = app.query_one(selector, RichLog)
                wide_lines = len(detail.lines)
                await pilot.resize_terminal(60, 45)
                await pilot.pause()
                self.assertGreater(len(detail.lines), wide_lines)
                self.assertFalse(detail.show_horizontal_scrollbar)
                lines = [line.text for line in detail.lines]
                self.assertTrue(any(line.startswith("    路") for line in lines), lines)
                self.assertIn(value, "".join(line.lstrip() for line in lines))

            app.action_toggle_detail_view()
            await pilot.pause()
            self.assertFalse(detail.wrap)
            self.assertIn(value, "".join(line.text for line in detail.lines))

    async def test_sort_header_clicks_and_hidden_id_keep_the_same_selected_event(self):
        app = self.make_app()
        async with app.run_test(size=(120, 45)) as pilot:
            table = await self.open_history(app, pilot)
            table.move_cursor(row=6)
            await pilot.pause()
            selected = table.selected_id
            await pilot.click('#history_table', offset=(2, 0))
            self.assertEqual(app._sort_column, 'id')
            self.assertFalse(app._sort_reverse)
            self.assertEqual(table.entry_at(0)['id'], 1)
            self.assertEqual(table.selected_id, selected)
            self.assert_detail(app, table)
            app._on_columns_changed({'action'})
            await pilot.pause()
            self.assertEqual(table.selected_id, selected)
            self.assert_detail(app, table)
            await pilot.click('#history_table', offset=(3, 0))
            self.assertEqual(app._sort_column, 'action')
            self.assertIn('↑', table.columns['action'].label)
            self.assert_detail(app, table)

    async def test_queued_highlights_cannot_replace_new_selection_or_cleared_results(self):
        app = self.make_app()
        async with app.run_test(size=(120, 45)) as pilot:
            table = await self.open_history(app, pilot)
            stale = HistoryTable.RowHighlighted(table, table.selected_id)
            table.move_cursor(row=7)
            app.on_history_table_row_highlighted(stale)
            await pilot.pause()
            self.assert_detail(app, table)
            app.query_one('#history_search', Input).value = 'not present'
            await pilot.pause()
            app.on_history_table_row_highlighted(stale)
            self.assertEqual(table.row_count, 0)
            self.assertIsNone(app._history_selected_entry)
            self.assertEqual(len(app.query_one('#history_detail', RichLog).lines), 0)
            app.query_one('#history_search', Input).value = ''
            await pilot.pause()
            self.assert_detail(app, table)

    async def test_filter_and_search_combination_and_escape_focus(self):
        app = self.make_app()
        async with app.run_test(size=(120, 45)) as pilot:
            table = await self.open_history(app, pilot)
            app._history_filter_manager.add('focus', ['action=EVENT_1*'])
            app._on_history_filters_changed()
            field = app.query_one('#history_search', Input)
            field.value = 'EVENT_19'
            await pilot.pause()
            self.assertEqual(table.row_count, 1)
            self.assertEqual(table.entry_at(0)['intent']['action'], 'EVENT_19')
            self.assert_detail(app, table)
            field.focus()
            await pilot.press('escape')
            self.assertEqual(field.value, '')
            self.assertIs(app.focused, table)
            self.assertEqual(table.row_count, 11)
            self.assert_detail(app, table)

    async def test_result_replacement_updates_detail_before_the_next_frame(self):
        app = self.make_app()
        async with app.run_test(size=(120, 45)) as pilot:
            table = await self.open_history(app, pilot)
            app._history_search_text = 'EVENT_7'
            app._refresh_rows_only()
            self.assertEqual(table.row_count, 1)
            self.assert_detail(app, table)
            app._history_search_text = 'no results'
            app._refresh_rows_only()
            self.assertIsNone(app._history_selected_entry)
            self.assertIsNone(table.selected_id)
            self.assertEqual(len(app.query_one('#history_detail', RichLog).lines), 0)

    async def test_live_history_refresh_preserves_detail_scroll_until_selection_changes(self):
        app = self.make_app(0)
        long_capture = payload(1)
        long_capture['infoIntent']['extras'] = {
            f'item_{i}': {'type': 'java.lang.String', 'value': 'x' * 180} for i in range(35)
        }
        first_id = app._on_history_intent(long_capture, 1)
        async with app.run_test(size=(120, 40)) as pilot:
            table = await self.open_history(app, pilot)
            detail = app.query_one('#history_detail', RichLog)
            detail.scroll_to(x=detail.max_scroll_x, y=detail.max_scroll_y, animate=False, immediate=True)
            await pilot.pause()
            position = detail.scroll_offset
            self.assertGreater(position.x, 0)
            self.assertGreater(position.y, 0)

            with patch.object(app, '_entry_renderable', wraps=app._entry_renderable) as render:
                second_id = app._on_history_intent(payload(2), 2)
                app._do_history_refresh()
                await pilot.pause()
                self.assertEqual(table.row_count, 2)
                self.assertEqual(table.selected_id, first_id)
                self.assertEqual(detail.scroll_offset, position)
                render.assert_not_called()

            app._update_outcome(first_id, 'dropped')
            app._do_history_refresh()
            await pilot.pause()
            self.assertIn('DROPPED', '\n'.join(line.text for line in detail.lines))
            self.assertEqual(detail.scroll_offset, position)

            table.move_cursor(row=0)
            await pilot.pause()
            self.assertEqual(table.selected_id, second_id)
            self.assertEqual(tuple(detail.scroll_offset), (0, 0))
            self.assert_detail(app, table)

    async def test_offscreen_modification_updates_search_width_and_detail(self):
        app = self.make_app(60)
        async with app.run_test(size=(120, 45)) as pilot:
            table = await self.open_history(app, pilot)
            original = app._all_intents[0]
            modified = copy.deepcopy(original['intent'])
            modified['action'] = 'MODIFIED_OFFSCREEN_' + 'x' * 100
            await asyncio.to_thread(app._finalize_forward, original['id'], original,
                                    [('action', '', modified['action'], '')],
                                    ModificationResume(True, {'ok': True, 'infoIntent': modified}))
            await pilot.pause(.2)
            self.assertEqual(table.columns['action'].content_width, len(modified['action']))
            app.query_one('#history_search', Input).value = 'MODIFIED_OFFSCREEN'
            await pilot.pause()
            self.assertEqual(table.row_count, 1)
            self.assertEqual(table.selected_id, original['id'])
            self.assert_detail(app, table)
            self.assertIn('MODIFIED', '\n'.join(line.text for line in app.query_one('#history_detail', RichLog).lines))
            app.query_one('#history_search', Input).value = 'EVENT_0'
            await pilot.pause()
            self.assertEqual(table.row_count, 1)
            self.assertEqual(table.selected_id, original['id'])
            stored = app.db._load_all()[0]
            self.assertEqual(stored['intent']['action'], modified['action'])
            self.assertEqual(stored['outcome'], 'modified_forwarded')

    async def test_clear_then_capture_rejects_old_selection_and_preserves_saved_preferences(self):
        app = self.make_app()
        async with app.run_test(size=(120, 45)) as pilot:
            table = await self.open_history(app, pilot)
            stale = HistoryTable.RowHighlighted(table, table.selected_id)
            app._on_columns_changed({'id', 'action'})
            app._on_history_column_widths_changed({'action': 17})
            await pilot.pause()
            app.action_clear_history()
            app._on_history_intent(payload(99), 99)
            app._do_history_refresh()
            app.on_history_table_row_highlighted(stale)
            await pilot.pause()
            self.assertEqual(table.row_count, 1)
            self.assertEqual(table.columns['action'].width, 17)
            self.assert_detail(app, table)
            self.assertEqual(app._history_selected_entry['intent']['action'], 'EVENT_99')
            self.assertEqual(set(app.db.load_history_columns()), {'id', 'action'})
            self.assertEqual(app.db.load_history_column_widths(), {'action': 17})
            self.assertEqual(len(app.db._load_all()), 1)

    async def test_resize_panel_and_theme_preserve_selection_and_clicks(self):
        app = self.make_app(60)
        async with app.run_test(size=(120, 45)) as pilot:
            table = await self.open_history(app, pilot)
            detail = app.query_one('#history_detail', RichLog)
            divider = app.query_one('#history_split').query_one(Rule)
            table.move_cursor(row=30)
            await pilot.pause()
            selected = table.selected_id
            for theme in ('noxen-light', 'noxen-dark'):
                app.theme = theme
                app._refresh_theme_content()
                app._adjust_history_split(2)
                await pilot.resize_terminal(100, 35)
                await pilot.pause()
                self.assertEqual(table.selected_id, selected)
                self.assert_detail(app, table)
                self.assertEqual(divider.region.y, table.region.bottom)
                self.assertEqual(detail.content_region.y, divider.region.bottom + 1)
                self.assertTrue(detail.lines[0].text.startswith(f'#{selected} '))
                await pilot.click('#history_table', offset=(3, 3))
                self.assert_detail(app, table)
                selected = table.selected_id

            # A wide-window adjustment must leave room for details when narrowed or shortened.
            await pilot.resize_terminal(120, 45)
            app._adjust_history_split(12)
            await pilot.pause()
            preferred = table.region.height
            await pilot.resize_terminal(60, 24)
            await pilot.pause()
            self.assertGreaterEqual(table.scrollable_content_region.height, 3)
            self.assertGreaterEqual(detail.scrollable_content_region.height, 3)
            self.assertIn(detail.region, app.screen.find_widget(detail).clip)
            self.assertEqual(table.selected_id, selected)
            await pilot.resize_terminal(120, 45)
            await pilot.pause()
            self.assertEqual(table.region.height, preferred)
