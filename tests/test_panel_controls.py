import asyncio
import os
import tempfile
import unittest
from types import SimpleNamespace

from textual.widgets import Input, Select

from noxen.app import NoxenApp
from noxen.modals import FilterModal
from tests.ui_test_case import IsolatedAppTestCase


def project_args_without_device_scan(path: str) -> SimpleNamespace:
    return SimpleNamespace(
        project=None,
        new_project=path,
        skip_device_scan=True,
    )


class PanelControlTests(IsolatedAppTestCase):
    async def asyncSetUp(self):
        asyncio.get_running_loop().slow_callback_duration = 1.0

    async def test_filter_toggle_is_bound_to_the_clicked_cell_or_space(self):
        app = NoxenApp(project_args_without_device_scan(str(self.settings_path.parent / "toggle.noxen")))
        async with app.run_test(size=(108, 38)) as pilot:
            for tab, manager, load in (
                ("intercept", app.filter_manager, app.db.load_intercept_filters),
                ("history", app._history_filter_manager, app.db.load_history_filters),
            ):
                with self.subTest(tab=tab):
                    manager.add("focus", ["action=FIRST"])
                    manager.add("focus", ["action=SECOND"])
                    app.query_one("#main_tabs").active = f"tab_{tab}"
                    await pilot.pause()
                    await pilot.click(f"#btn_{tab}_filters")
                    table = app.screen.query_one("#hfm_filters_table")
                    table.focus()
                    await pilot.hover(table, offset=(1, 2))
                    await pilot.press("down", "enter")
                    self.assertEqual(table.cursor_row, 1)
                    self.assertTrue(all(row["enabled"] for row in manager.export()))

                    await pilot.press("space")
                    self.assertEqual([row["enabled"] for row in load()], [True, False])
                    self.assertEqual(table.cursor_row, 1)
                    await pilot.press("space")
                    self.assertEqual([row["enabled"] for row in load()], [True, True])

                    await pilot.click(table, offset=(1, 2), button=3)
                    await pilot.click(table, offset=(10, 2))
                    self.assertEqual([row["enabled"] for row in load()], [True, True])
                    await pilot.click(table, offset=(1, 2))
                    self.assertEqual([row["enabled"] for row in load()], [False, True])
                    await pilot.click("#hfm_btn_close")

    async def test_removing_another_filter_keeps_the_edit_open_in_both_tabs(self):
        app = NoxenApp(project_args_without_device_scan(str(self.settings_path.parent / "filters.noxen")))
        async with app.run_test(size=(108, 38)) as pilot:
            for tab, manager in (("intercept", app.filter_manager), ("history", app._history_filter_manager)):
                with self.subTest(tab=tab):
                    manager.add("ignore", ["action=FIRST"])
                    manager.add("ignore", ["action=SECOND"])
                    app.query_one("#main_tabs").active = f"tab_{tab}"
                    await pilot.pause()
                    await pilot.click(f"#btn_{tab}_filters")
                    await pilot.pause()
                    modal = app.screen
                    self.assertIsInstance(modal, FilterModal)
                    table = modal.query_one("#hfm_filters_table")
                    title = modal.query_one("#hfm_form_title")
                    await pilot.click(table, offset=(10, 2))
                    await pilot.click("#hfm_btn_edit")
                    field = modal.query_one(f"#hfm_pv_{modal._active_pairs[-1]}", Input)
                    field.value = "FIRST_DRAFT"
                    await pilot.click(table, offset=(10, 3))
                    self.assertTrue(modal.query_one("#hfm_btn_edit").disabled)
                    await pilot.click("#hfm_btn_remove")
                    self.assertEqual(str(title.render()), "Edit filter #1")
                    self.assertTrue(field.is_mounted)
                    self.assertEqual(field.value, "FIRST_DRAFT")
                    self.assertEqual([f["rule"] for f in manager.export()], [{"action": "FIRST"}])
                    await pilot.click("#hfm_btn_add_filter")
                    self.assertEqual([f["rule"] for f in manager.export()], [{"action": "FIRST_DRAFT"}])

                    await pilot.click(table, offset=(10, 2))
                    await pilot.click("#hfm_btn_edit")
                    await pilot.click("#hfm_btn_remove")
                    self.assertEqual(str(title.render()), "Add filter")
                    self.assertEqual(manager.export(), [])
                    await pilot.click("#hfm_btn_close")

    async def test_filter_modal_adds_edits_and_copies_a_provider_rule(self):
        app = NoxenApp(project_args_without_device_scan(str(self.settings_path.parent / "filters.noxen")))
        async with app.run_test(size=(100, 36)) as pilot:
            app.query_one("#main_tabs").active = "tab_intercept"
            await pilot.pause()
            self.assertFalse(app.query("#intercept_command_input"))
            self.assertFalse(app.query("#history_command_input"))
            await pilot.click("#btn_intercept_filters")
            await pilot.pause()
            modal = app.screen
            self.assertIsInstance(modal, FilterModal)
            modal.query_one("#hfm_pk_1", Select).value = "event"
            await pilot.pause()
            self.assertFalse(modal.query_one("#hfm_pv_1", Input).display)
            modal.query_one("#hfm_choice_1", Select).value = "provider"
            await pilot.click("#hfm_btn_add_pair")
            modal.query_one("#hfm_pk_2", Select).value = "authority"
            modal.query_one("#hfm_pv_2", Input).value = "dev.demo"
            await pilot.click("#hfm_btn_add_filter")
            expected = {"event": "provider", "authority": "dev.demo"}
            self.assertEqual(app.db.load_intercept_filters()[0]["rule"], expected)
            await pilot.click("#hfm_filters_table", offset=(10, 2))
            await pilot.click("#hfm_btn_copy")
            self.assertEqual(app.db.load_history_filters()[0]["rule"], expected)
            await pilot.click("#hfm_btn_edit")
            await pilot.pause()
            pid = modal._active_pairs[-1]
            modal.query_one(f"#hfm_pv_{pid}", Input).value = "dev.other"
            await pilot.click("#hfm_btn_add_filter")
            self.assertEqual(app.db.load_intercept_filters()[0]["rule"]["authority"], "dev.other")
            self.assertEqual(app.db.load_history_filters()[0]["rule"], expected)
            await pilot.resize_terminal(60, 30)
            await pilot.pause()
            copy_button = modal.query_one("#hfm_btn_copy")
            self.assertLessEqual(copy_button.region.right, copy_button.parent.content_region.right)
            condition = modal.query_one(f"#hfm_pk_{modal._active_pairs[0]}", Select)
            await pilot.click(condition)
            await pilot.pause()
            overlay = condition.query_one("SelectOverlay")
            lines = [overlay.render_line(y).text.strip() for y in range(overlay.scrollable_content_region.height)]
            for label in ("Authority", "Component", "Direction"):
                self.assertIn(label, lines)

    async def test_intercept_action_buttons_use_state_classes(self):
        with tempfile.TemporaryDirectory() as tmp:
            previous_cwd = os.getcwd()
            os.chdir(tmp)
            try:
                app = NoxenApp(project_args_without_device_scan(os.path.join(tmp, "missing.noxen")))
                async with app.run_test(size=(100, 32)):
                    intercept = app.query_one("#intercept_toggle")
                    forward = app.query_one("#btn_forward")
                    drop = app.query_one("#btn_drop")
                    edit = app.query_one("#btn_edit")

                    self.assertEqual(intercept.variant, "default")
                    self.assertIn("intercept-on", intercept.classes)

                    app.set_intercept_state(True)
                    self.assertIn("forward-ready", forward.classes)
                    self.assertIn("drop-ready", drop.classes)
                    self.assertIn("edit-ready", edit.classes)

                    app.set_intercept_state(False)
                    self.assertNotIn("forward-ready", forward.classes)
                    self.assertNotIn("drop-ready", drop.classes)
                    self.assertNotIn("edit-ready", edit.classes)
            finally:
                os.chdir(previous_cwd)

    async def test_history_search_value_updates_and_clears_visual_search(self):
        with tempfile.TemporaryDirectory() as tmp:
            previous_cwd = os.getcwd()
            os.chdir(tmp)
            try:
                app = NoxenApp(project_args_without_device_scan(os.path.join(tmp, "search.noxen")))
                async with app.run_test(size=(100, 32)) as pilot:
                    app.query_one("#main_tabs").active = "tab_history"
                    await pilot.pause()
                    search = app.query_one("#history_search", Input)

                    search.value = "payment  token"
                    await pilot.pause()

                    self.assertEqual(search.value, "payment  token")
                    self.assertEqual(app._history_search_text, "payment  token")

                    search.value = ""
                    await pilot.pause()

                    self.assertEqual(search.value, "")
                    self.assertEqual(app._history_search_text, "")
            finally:
                os.chdir(previous_cwd)



if __name__ == "__main__":
    unittest.main()
