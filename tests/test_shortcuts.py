import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from textual.widgets import Button, Input, Label

from noxen.app import NoxenApp
from noxen.sender_ui import SenderPane
from noxen.shortcut_ui import ShortcutKeyModal, ShortcutsModal
from noxen.shortcuts import DEFAULTS, keymap, load_shortcuts, normalize_key, save_shortcuts, terminal_key, validate
from tests.ui_test_case import IsolatedAppTestCase


class ShortcutConfigTests(unittest.TestCase):
    def test_defaults_swaps_contexts_and_conflicts(self):
        self.assertEqual(validate({}), {})
        self.assertEqual(validate({"quit": "ctrl+r", "to_sender": "ctrl+q"}),
                         {"quit": "ctrl+r", "to_sender": "ctrl+q"})
        self.assertEqual(validate({"refresh": "ctrl+l"}), {"refresh": "ctrl+l"})
        for overrides in ({"quit": "ctrl+r"}, {"format": "ctrl+r"}, {"refresh": "ctrl+r"},
                          {"forward": "ctrl+d"}, {"fold": "ctrl+n"}):
            with self.subTest(overrides=overrides), self.assertRaises(ValueError):
                validate(overrides)

    def test_reserved_and_invalid_keys(self):
        for key in ("ctrl+c", "ctrl+z", "ctrl+v", "ctrl+left", "f6", "tab", "enter", "escape", "a", "shift+a", "shift+tab"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                validate({"format": key})
        for key in ("", "ctrl+", "ctrl+r,ctrl+t", "magic+r", "ctrl+ctrl+r", "f25", None, 7):
            with self.subTest(key=key), self.assertRaises(ValueError):
                normalize_key(key)
        with self.assertRaises(ValueError):
            validate({"missing": "f8"})

    def test_normalization_and_terminal_aliases(self):
        for raw, expected in ((" Control + R ", "ctrl+r"), ("shift+alt+f8", "alt+shift+f8"),
                              ("ctrl+alt+r", "alt+ctrl+r"),
                              ("ctrl+@", "ctrl+space"), ("ctrl+i", "tab"), ("ctrl+m", "enter"),
                              ("ctrl+[", "escape"), ("esc", "escape")):
            self.assertEqual(normalize_key(raw), expected)
        self.assertEqual(terminal_key("ctrl+R"), "ctrl+shift+r")
        self.assertEqual(terminal_key("alt+ctrl+R"), "alt+ctrl+shift+r")

    def test_full_keymap_preserves_grouped_actions_and_aliases(self):
        result = keymap({"to_sender": "f8", "forward": "f9", "suggest": "f10"})
        self.assertEqual(result["to_sender.0"], "f8")
        self.assertEqual(result["to_sender.1"], "f8")
        self.assertEqual(result["forward.0"], result["forward.1"])
        self.assertEqual(result["suggest_alias"], "f10")
        self.assertEqual(keymap({})["suggest_alias"], "ctrl+@")
        self.assertEqual(result["quit.0"], DEFAULTS["quit"])

    def test_persistence_errors_leave_previous_configuration_intact(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "shortcuts.json"
            self.assertEqual(load_shortcuts(path), ({}, None))
            save_shortcuts({"format": "f8"}, path)
            original = path.read_bytes()
            self.assertEqual(load_shortcuts(path), ({"format": "f8"}, None))
            with patch.object(Path, "replace", side_effect=OSError("read-only")):
                with self.assertRaises(OSError):
                    save_shortcuts({"format": "f9"}, path)
            self.assertEqual(path.read_bytes(), original)
            self.assertEqual(list(path.parent.iterdir()), [path])
            for value in ("broken", "[]", '{"version": 2}', json.dumps({"version": 1, "shortcuts": {"format": "ctrl+r"}})):
                path.write_text(value)
                overrides, warning = load_shortcuts(path)
                self.assertEqual(overrides, {})
                self.assertIn("Using defaults", warning)


class ShortcutUITests(IsolatedAppTestCase):
    def app(self, name="shortcuts"):
        return NoxenApp(SimpleNamespace(project=None, new_project=str(self.settings_path.parent / name), skip_device_scan=True))

    async def open_tab(self, app, pilot, id):
        await pilot.pause()
        self.assertTrue(await pilot.click(app.query_one("#main_tabs").get_tab(id)))
        await pilot.pause()
        self.assertEqual(app._active_tab, id)

    async def test_real_dispatch_remaps_grouped_actions_and_editor(self):
        app = self.app()
        async with app.run_test(size=(130, 42)) as pilot:
            app.apply_shortcuts(validate({"to_sender": "f8", "forward": "f9", "format": "f10"}))
            await self.open_tab(app, pilot, "tab_sender")
            area = app.query_one(SenderPane).editor.area
            area.focus()
            await pilot.pause()
            with patch.object(app, "action_duplicate_sender_request") as duplicate:
                await pilot.press("ctrl+r")
                duplicate.assert_not_called()
                await pilot.press("f8")
                duplicate.assert_called_once()
            area.load_text('{"operation":"sendBroadcast","intent":{}}')
            await pilot.press("f10")
            self.assertIn('\n  "operation"', area.text)
            await pilot.pause()
            keys = [key.key for key in app.query("FooterKey")]
            self.assertEqual(keys[:4], ["ctrl+q", "alt+left", "alt+right", "f8"])
            self.assertIn("f10", keys)
            await self.open_tab(app, pilot, "tab_history")
            with patch.object(app, "action_send_to_sender") as send:
                await pilot.press("f8")
                send.assert_called_once()
            await self.open_tab(app, pilot, "tab_intercept")
            app._intent_blocked = True
            with patch.object(app, "action_forward_current") as forward, patch.object(app, "action_apply_edit") as apply:
                await pilot.press("f9")
                forward.assert_called_once()
                app._edit_mode = True
                await pilot.press("f9")
                apply.assert_called_once()
                app._edit_mode = False
                app._intent_blocked = False

    async def test_recording_consumes_priority_keys_escape_and_times_out(self):
        app = self.app()
        async with app.run_test(size=(120, 40)) as pilot:
            with patch.object(app, "action_quit", Mock()) as quit:
                for key in ("ctrl+q", "ctrl+c", "escape", "ctrl+f", "f8"):
                    modal = ShortcutKeyModal("format", "alt+f")
                    app.push_screen(modal)
                    await pilot.pause()
                    self.assertTrue(await pilot.click("#shortcut_record"))
                    await pilot.press(key)
                    await pilot.pause()
                    self.assertIs(app.screen, modal)
                    self.assertFalse(modal.recording)
                    self.assertEqual(modal.query_one("#shortcut_key", Input).value, normalize_key(key))
                    quit.assert_not_called()
                    await pilot.click("#shortcut_key_cancel")
                    await pilot.pause()
                modal = ShortcutKeyModal("format", "alt+f")
                app.push_screen(modal)
                await pilot.pause()
                await pilot.click("#shortcut_record")
                modal.recording_timeout()
                self.assertFalse(modal.recording)
                self.assertIn("No key received", str(modal.query_one("#shortcut_received", Label).render()))

    async def test_settings_apply_cancel_restore_and_reopen(self):
        app = self.app()
        async with app.run_test(size=(130, 42)) as pilot:
            await self.open_tab(app, pilot, "tab_settings")
            app.query_one("#settings_shortcuts").scroll_visible(animate=False)
            await pilot.pause()
            await pilot.click("#settings_shortcuts")
            await pilot.pause()
            modal = app.screen
            self.assertIsInstance(modal, ShortcutsModal)
            search = modal.query_one("#shortcut_search", Input)
            search.focus()
            await pilot.press("tab")
            self.assertIsNot(app.focused, search)
            await pilot.press("shift+tab")
            self.assertIs(app.focused, search)
            modal.selected = "format"
            modal.change_selected()
            await pilot.pause()
            app.screen.query_one("#shortcut_key", Input).value = "f8"
            await pilot.click("#shortcut_key_use")
            await pilot.pause()
            self.assertEqual(modal.pending["format"], "f8")
            self.assertEqual(app._shortcut_overrides, {})
            with patch("noxen.shortcut_ui.save_shortcuts", side_effect=OSError("disk full")):
                await pilot.click("#shortcuts_apply")
                await pilot.pause()
            self.assertIs(app.screen, modal)
            self.assertEqual(app._shortcut_overrides, {})
            self.assertIn("Could not save", str(modal.query_one("#shortcut_error", Label).render()))
            # Retry saving independently of Button's 200 ms click animation.
            modal.query_one("#shortcuts_apply", Button).press()
            await pilot.pause()
            self.assertEqual(app._shortcut_overrides, {"format": "f8"})
            self.assertEqual(load_shortcuts(self.settings_path.with_name("shortcuts.json")), ({"format": "f8"}, None))
            app.push_screen(ShortcutsModal(app._shortcut_overrides))
            await pilot.pause()
            await pilot.click("#shortcut_restore_all")
            await pilot.click("#shortcuts_cancel")
            await pilot.pause()
            self.assertEqual(app._shortcut_overrides, {"format": "f8"})
        reopened = self.app("reopened")
        self.assertEqual(reopened._shortcut_overrides, {"format": "f8"})
        async with reopened.run_test(size=(130, 42)) as pilot:
            reopened.push_screen(ShortcutsModal(reopened._shortcut_overrides))
            await pilot.pause()
            await pilot.click("#shortcut_restore_all")
            await pilot.click("#shortcuts_apply")
            await pilot.pause()
            self.assertEqual(reopened._shortcut_overrides, {})

    async def test_swaps_disjoint_context_keys_and_modal_isolation(self):
        app = self.app()
        async with app.run_test(size=(130, 42)) as pilot:
            app.apply_shortcuts(validate({"to_sender": "ctrl+q", "quit": "ctrl+r", "refresh": "ctrl+l"}))
            await self.open_tab(app, pilot, "tab_info")
            with patch.object(app, "action_info_refresh") as refresh, patch.object(app, "action_clear_log") as clear:
                await pilot.press("ctrl+l")
                refresh.assert_called_once()
                clear.assert_not_called()
                app.push_screen(ShortcutsModal(app._shortcut_overrides))
                await pilot.pause()
                await pilot.press("ctrl+l")
                refresh.assert_called_once()
            await pilot.click("#shortcuts_cancel")
            await self.open_tab(app, pilot, "tab_sender")
            with patch.object(app, "action_quit") as quit, patch.object(app, "action_duplicate_sender_request") as duplicate:
                await pilot.press("ctrl+q")
                duplicate.assert_called_once()
                quit.assert_not_called()
                await pilot.press("ctrl+r")
                quit.assert_called_once()

    async def test_conflict_blocks_apply_but_allows_swap_and_search(self):
        app = self.app()
        async with app.run_test(size=(120, 40)) as pilot:
            modal = ShortcutsModal({})
            app.push_screen(modal)
            await pilot.pause()
            modal.pending["quit"] = "ctrl+r"
            modal.refresh_rows()
            self.assertTrue(modal.query_one("#shortcuts_apply", Button).disabled)
            modal.pending["to_sender"] = "ctrl+q"
            modal.refresh_rows()
            self.assertFalse(modal.query_one("#shortcuts_apply", Button).disabled)
            modal.query_one("#shortcut_search", Input).value = "nothing matching"
            await pilot.pause()
            self.assertTrue(modal.query_one("#shortcut_change", Button).disabled)
            modal.query_one("#shortcut_search", Input).value = "Format JSON"
            await pilot.pause()
            self.assertEqual(modal.selected, "format")

    async def test_nul_alias_and_editor_footer_order_with_disjoint_reuse(self):
        app = self.app()
        async with app.run_test(size=(130, 42)) as pilot:
            app.apply_shortcuts(validate({"format": "ctrl+g", "suggest": "f8", "to_sender": "ctrl+space"}))
            await self.open_tab(app, pilot, "tab_sender")
            area = app.query_one(SenderPane).editor.area
            area.focus()
            await pilot.pause()
            keys = [key.key for key in app.query("FooterKey")]
            self.assertEqual(keys, ["ctrl+q", "alt+left", "alt+right", "ctrl+space", "f8", "ctrl+o", "ctrl+n", "ctrl+g"])
            with patch.object(app, "action_duplicate_sender_request") as duplicate, patch.object(area, "action_suggest") as suggest:
                await pilot.press("ctrl+@")
                duplicate.assert_called_once()
                suggest.assert_not_called()
                await pilot.press("f8")
                suggest.assert_called_once()
            # Newly mounted editors inherit the same map without rebinding widgets.
            app.push_screen(ShortcutKeyModal("format", "alt+f"))
            await pilot.pause()
            with patch.object(app, "action_duplicate_sender_request") as duplicate:
                await pilot.press("ctrl+@")
                duplicate.assert_not_called()

    async def test_layout_keeps_actions_visible_on_small_terminals(self):
        app = self.app()
        async with app.run_test(size=(120, 40)) as pilot:
            app.push_screen(ShortcutsModal({}))
            await pilot.pause()
            for theme in ("noxen-dark", "noxen-light"):
                app.theme = theme
                for width, height in ((120, 40), (80, 24), (60, 20)):
                    with self.subTest(theme=theme, size=(width, height)):
                        await pilot.resize_terminal(width, height)
                        await pilot.pause()
                        modal = app.screen
                        modal.pending["quit"] = "ctrl+r"
                        modal.refresh_rows()
                        await pilot.pause()
                        for id in ("shortcut_change", "shortcuts_apply", "shortcuts_cancel", "shortcut_restore_all"):
                            region = modal.query_one(f"#{id}").region
                            self.assertGreaterEqual(region.x, 0)
                            self.assertLessEqual(region.right, width)
                            self.assertLess(region.bottom, height)

    async def test_multiple_modifiers_and_uppercase_terminal_encoding(self):
        app = self.app()
        async with app.run_test(size=(120, 40)) as pilot:
            app.apply_shortcuts(validate({"to_sender": "alt+ctrl+r", "suggest": "ctrl+shift+r"}))
            await self.open_tab(app, pilot, "tab_sender")
            area = app.query_one(SenderPane).editor.area
            area.focus()
            await pilot.pause()
            with patch.object(app, "action_duplicate_sender_request") as duplicate, patch.object(area, "action_suggest") as suggest:
                await pilot.press("alt+ctrl+r")
                duplicate.assert_called_once()
                await pilot.press("ctrl+R")
                suggest.assert_called_once()
