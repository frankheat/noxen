import asyncio
import os
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from textual.widgets import Input, Label, Select, Switch, TabbedContent

from tests.ui_test_case import IsolatedAppTestCase

from noxen.app import NoxenApp, markup_renderable
from noxen.settings import DARK_THEME, LIGHT_THEME, load_settings, save_settings
from noxen.ui_theme import (
    DARK_COLORS,
    LIGHT_COLORS,
    NOXEN_DARK_THEME,
    NOXEN_LIGHT_THEME,
    themed_markup,
)


def _relative_luminance(color: str) -> float:
    channels = [int(color[index:index + 2], 16) / 255 for index in (1, 3, 5)]
    linear = [
        channel / 12.92 if channel <= 0.04045
        else ((channel + 0.055) / 1.055) ** 2.4
        for channel in channels
    ]
    return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]


def _contrast(first: str, second: str) -> float:
    bright, dark = sorted(
        (_relative_luminance(first), _relative_luminance(second)),
        reverse=True,
    )
    return (bright + 0.05) / (dark + 0.05)


class ThemePaletteTests(unittest.TestCase):
    def test_semantic_colors_meet_normal_text_contrast(self):
        palettes = (
            (NOXEN_DARK_THEME.panel, NOXEN_DARK_THEME.foreground, DARK_COLORS),
            (NOXEN_LIGHT_THEME.panel, NOXEN_LIGHT_THEME.foreground, LIGHT_COLORS),
        )
        for background, foreground, colors in palettes:
            with self.subTest(background=background):
                for color in (
                    foreground,
                    colors.success,
                    colors.warning,
                    colors.error,
                    colors.info,
                    colors.muted,
                ):
                    self.assertGreaterEqual(_contrast(color, background), 4.5)

    def test_semantic_markup_tracks_active_palette(self):
        source = "[#26a368]OK[/#26a368] [bold yellow]WARN[/bold yellow] [red]ERROR[/red]"
        light = themed_markup(source, dark=False)
        self.assertIn(LIGHT_COLORS.success, light)
        self.assertIn(LIGHT_COLORS.warning, light)
        self.assertIn(LIGHT_COLORS.error, light)
        self.assertNotIn("#26a368", light.lower())

    def test_markup_rendering_preserves_literal_data(self):
        rendered = markup_renderable("[yellow]A:CD:B[/yellow]", dark=False)
        self.assertEqual(rendered.plain, "A:CD:B")
        self.assertNotIn("💿", rendered.plain)


class ThemeRuntimeTests(IsolatedAppTestCase):
    def test_depth_error_update_after_screens_are_removed(self):
        app = NoxenApp(SimpleNamespace(project=None, new_project=str(self.settings_path.parent / "closed"),
                                       skip_device_scan=True))
        self.assertFalse(app.screen_stack)
        app._show_settings_depth_error(False)

    async def test_depth_save_finishes_with_another_modal_open(self):
        from noxen.shortcut_ui import ShortcutsModal
        app = NoxenApp(SimpleNamespace(project=None, new_project=str(self.settings_path.parent / "depth-modal"),
                                       skip_device_scan=True))
        async with app.run_test(size=(120, 40)) as pilot:
            area = app.query_one("#settings_depth_input", Input)
            area.value = "24"
            await pilot.pause()
            app.push_screen(ShortcutsModal({}))
            await self.wait_for_depth_save(app, pilot)
            self.assertEqual(load_settings()["stack_depth"], 24)

    async def wait_for_depth_save(self, app, pilot):
        await pilot.pause()
        async def settled():
            while app._settings_depth_timer is not None:
                await asyncio.sleep(0.02)
        await asyncio.wait_for(settled(), timeout=5)

    async def test_cursor_updates_are_serial_and_unrelated_preferences_do_not_send_rpc(self):
        app = NoxenApp(SimpleNamespace(project=None, new_project=str(self.settings_path.parent / "cursor-order"),
                                       skip_device_scan=True))
        async with app.run_test(size=(120, 40)) as pilot:
            started, release = asyncio.Event(), asyncio.Event()
            calls = []
            session = SimpleNamespace(set_cursor_previews=lambda enabled: None)

            async def rpc(method, enabled):
                calls.append(enabled)
                if len(calls) == 1:
                    started.set()
                    await release.wait()

            app.frida_session = session
            try:
                with patch("noxen.app.sender_io", side_effect=rpc):
                    app._save_preference("cursor_previews", True)
                    await asyncio.wait_for(started.wait(), 2)
                    app._save_preference("cursor_previews", False)
                    app._save_preference("stack_depth", 24)
                    await pilot.pause()
                    self.assertEqual(calls, [True])
                    release.set()
                    await app.workers.wait_for_complete()
                    self.assertEqual(calls, [True, False])
            finally:
                release.set()
                app.frida_session = None

    async def test_depth_debounces_and_flushes_on_close(self):
        app = NoxenApp(SimpleNamespace(project=None, new_project=str(self.settings_path.parent / "depth-close"),
                                       skip_device_scan=True))
        async with app.run_test(size=(120, 40)) as pilot:
            await self.wait_for_depth_save(app, pilot)
            self.assertFalse(self.settings_path.exists())
            depth = app.query_one("#settings_depth_input", Input)
            with patch("noxen.app.save_settings", wraps=save_settings) as save:
                depth.value = "3"
                depth.value = "32"
                await self.wait_for_depth_save(app, pilot)
                self.assertEqual(save.call_count, 1)
            depth.value = "48"
            await pilot.pause()
        self.assertEqual(load_settings()["stack_depth"], 48)

    async def test_failed_switch_save_restores_control_and_depth_can_retry(self):
        app = NoxenApp(SimpleNamespace(project=None, new_project=str(self.settings_path.parent / "save-errors"),
                                       skip_device_scan=True))
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.click("#--content-tab-tab_settings")
            switch = app.query_one("#settings_stack", Switch)
            depth = app.query_one("#settings_depth_input", Input)
            with patch("noxen.app.save_settings", side_effect=OSError("disk full")), patch.object(app, "notify"):
                switch.value = True
                depth.value = "24"
                await self.wait_for_depth_save(app, pilot)
                self.assertFalse(switch.value)
                self.assertEqual(app._settings["stack_depth"], 15)
            depth.focus()
            await pilot.press("enter")
            self.assertEqual(load_settings()["stack_depth"], 24)

    async def test_settings_autosave_independently_and_reject_invalid_depth(self):
        app = NoxenApp(SimpleNamespace(project=None, new_project=str(self.settings_path.parent / "autosave"),
                                       skip_device_scan=True))
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.click("#--content-tab-tab_settings")
            depth = app.query_one("#settings_depth_input", Input)
            depth.value = "0"
            app.query_one("#settings_theme", Select).value = LIGHT_THEME
            app.query_one("#settings_stack", Switch).value = True
            await self.wait_for_depth_save(app, pilot)
            self.assertTrue(app.query_one("#settings_depth_error", Label).display)
            self.assertEqual(load_settings()["stack_depth"], 15)
            self.assertTrue(load_settings()["stack"])
            self.assertEqual(app.theme, LIGHT_THEME)
            depth.value = "32"
            await self.wait_for_depth_save(app, pilot)
            self.assertEqual(load_settings()["stack_depth"], 32)
            self.assertFalse(app.query_one("#settings_depth_error", Label).display)
            with patch("noxen.app.save_settings", side_effect=PermissionError("read only")), patch.object(app, "notify") as notify:
                app.query_one("#settings_theme", Select).value = DARK_THEME
                await pilot.pause()
                self.assertEqual(app.query_one("#settings_theme", Select).value, LIGHT_THEME)
                self.assertEqual(app.theme, LIGHT_THEME)
                notify.assert_called_once_with("Unable to save settings", severity="error", timeout=3)
            self.assertFalse(list(app.query("#settings_save")))

    async def test_save_theme_applies_it_and_restores_it_in_a_new_project(self):
        with tempfile.TemporaryDirectory() as tmp:
            args = SimpleNamespace(
                project=None,
                new_project=os.path.join(tmp, "first.noxen"),
                skip_device_scan=True,
            )
            app = NoxenApp(args)
            async with app.run_test(size=(120, 40)) as pilot:
                await pilot.click("#--content-tab-tab_settings")
                theme = app.query_one("#settings_theme", Select)
                self.assertEqual(theme.value, DARK_THEME)
                await pilot.click("#settings_theme")
                await pilot.press("end", "enter")
                self.assertEqual(theme.value, LIGHT_THEME)
                await pilot.pause()
                self.assertEqual(app.theme, LIGHT_THEME)
                self.assertEqual(load_settings()["theme"], LIGHT_THEME)

                app.action_toggle_theme()
                await pilot.pause()
                self.assertEqual(app.theme, DARK_THEME)
                self.assertEqual(theme.value, LIGHT_THEME)
                self.assertEqual(load_settings()["theme"], LIGHT_THEME)

            args.new_project = os.path.join(tmp, "second.noxen")
            restarted = NoxenApp(args)
            async with restarted.run_test(size=(120, 40)):
                self.assertEqual(restarted.theme, LIGHT_THEME)
                self.assertEqual(restarted.screen.styles.background.hex, "#FFFFFF")
                self.assertEqual(restarted.query_one("#settings_theme", Select).value, LIGHT_THEME)

    async def test_theme_action_uses_paired_noxen_palettes(self):
        cwd = os.getcwd()
        with tempfile.TemporaryDirectory() as tmp:
            os.chdir(tmp)
            try:
                args = SimpleNamespace(
                    project=None,
                    new_project=os.path.join(tmp, "p.noxen"),
                    skip_device_scan=True,
                )
                app = NoxenApp(args)

                def assert_uniform_background():
                    background = app.screen.styles.background
                    for selector in (
                        "#home_form", "#intercept_header", "#intercept_output", "#edit_form",
                        "#history_search", "#history_table", "#history_detail", "#tab_history",
                        "#monitor_search", "#monitor_events", "#monitor_profiles",
                        "#monitor_hooks", "#monitor_detail", "#log_verbose_group", "#log_output",
                        "#info_perm_search",
                        "#info_perm_table", "#info_comp_table", "#info_comp_detail", "#tab_info",
                        "Footer",
                    ):
                        with self.subTest(theme=app.theme, selector=selector):
                            self.assertEqual(app.query_one(selector).background_colors[1], background)

                async with app.run_test(size=(120, 40)) as pilot:
                    self.assertEqual(app.theme, "noxen-dark")
                    self.assertEqual(app.current_theme.background, NOXEN_DARK_THEME.background)
                    self.assertEqual(app.query_one("#session_bar").styles.background, app.screen.styles.background)
                    self.assertEqual(app.query_one("#session_info").styles.color.hex, "#E8EFEC99")
                    assert_uniform_background()

                    app.action_toggle_theme()
                    await pilot.pause()
                    await pilot.pause()

                    self.assertEqual(app.theme, "noxen-light")
                    self.assertEqual(app.current_theme.background, NOXEN_LIGHT_THEME.background)
                    self.assertFalse(app.current_theme.dark)
                    self.assertEqual(app.screen.styles.background.hex, "#FFFFFF")
                    self.assertEqual(app.screen.styles.color.hex, "#17211D")
                    self.assertEqual(app.query_one("#session_bar").styles.background, app.screen.styles.background)
                    self.assertEqual(app.query_one("#session_info").styles.color.hex, LIGHT_COLORS.muted)
                    self.assertEqual(
                        app.query_one("#log_verbose_label").styles.color.hex,
                        "#17211D",
                    )
                    assert_uniform_background()
                    self.assertEqual(
                        app.query_one("#settings_shortcuts").styles.color.hex,
                        "#17211D",
                    )

                    intercept = app.query_one("#intercept_toggle")
                    intercept.remove_class("intercept-on")
                    intercept.add_class("intercept-off")
                    await pilot.pause()
                    self.assertGreaterEqual(
                        _contrast(intercept.styles.color.hex, NOXEN_LIGHT_THEME.panel),
                        6.5,
                    )

                    app._apply_app_info({
                        "identity": {"package": "dev.test"},
                        "build": {},
                        "signing": {},
                        "permissions": [],
                        "components": [],
                    })
                    app.query_one("#main_tabs").active = "tab_info"
                    app.query_one("#info_views", TabbedContent).active = "info_view_permissions"
                    await pilot.pause()
                    permission_search = app.query_one("#info_perm_search")
                    history_search = app.query_one("#history_search")
                    # Boxed fields share one look: the same border, accented while focused.
                    self.assertEqual(permission_search.styles.border.top, history_search.styles.border.top)
                    permission_search.focus()
                    await pilot.pause()
                    self.assertEqual(permission_search.styles.border.top[0], "round")
                    self.assertNotEqual(permission_search.styles.border.top[1], history_search.styles.border.top[1])
                    table = app.query_one("#info_perm_table")
                    table.focus()
                    await pilot.pause()
                    self.assertTrue(table.has_focus)
                    self.assertEqual(table.styles.background_tint.a, 0)
                    self.assertEqual(
                        table.get_component_styles("datatable--header").background_tint.a,
                        0,
                    )
            finally:
                os.chdir(cwd)

    async def test_action_buttons_have_visible_semantic_hover(self):
        cwd = os.getcwd()
        with tempfile.TemporaryDirectory() as tmp:
            os.chdir(tmp)
            try:
                args = SimpleNamespace(
                    project=None,
                    new_project=os.path.join(tmp, "p.noxen"),
                    skip_device_scan=True,
                )
                app = NoxenApp(args)
                async with app.run_test(size=(120, 40)) as pilot:
                    app.query_one("#main_tabs").active = "tab_settings"
                    await pilot.pause()
                    shortcuts_button = app.query_one("#settings_shortcuts")
                    self.assertEqual(shortcuts_button.styles.color.hex, "#E8EFEC")
                    await pilot.hover("#settings_shortcuts")
                    await pilot.pause()
                    self.assertNotEqual(shortcuts_button.styles.color.hex, "#E8EFEC")

                    app.query_one("#main_tabs").active = "tab_history"
                    await pilot.pause()
                    await pilot.click("#btn_history_stack")
                    await pilot.pause()
                    stack_save = app.screen.query_one("#sm_save")
                    self.assertEqual(stack_save.styles.color.hex, "#E8EFEC")
                    await pilot.hover("#sm_save")
                    await pilot.pause()
                    self.assertEqual(stack_save.styles.color.hex, DARK_COLORS.success)
                    await pilot.click("#sm_close")
                    await pilot.pause()

                    await pilot.click("#btn_history_filters")
                    await pilot.pause()
                    add_filter = app.screen.query_one("#hfm_btn_add_filter")
                    self.assertEqual(add_filter.styles.color.hex, "#E8EFEC")
                    await pilot.hover("#hfm_btn_add_filter")
                    await pilot.pause()
                    self.assertEqual(add_filter.styles.color.hex, DARK_COLORS.success)
            finally:
                os.chdir(cwd)


if __name__ == "__main__":
    unittest.main()
