import copy
import json
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from noxen.app import NoxenApp
from noxen.intent_mods import apply_mods_to_intent
from noxen.intercept_json import editable_intent, json_to_mods
from tests.ui_test_case import IsolatedAppTestCase


def scalar(java_type, value):
    return {"kind": "scalar", "type": java_type, "value": value}


def extra(node):
    return {"type": node.get("type"), "value": str(node.get("value")), "structuredVersion": 1, "structured": node}


def captured():
    nested = {"kind": "intent", "type": "android.content.Intent", "component": "a.b/a.b.X", "action": "in.ACT",
              "data": None, "mimeType": None, "package": None, "flags": 0, "categories": [],
              "extras": {"kind": "bundle", "type": "android.os.Bundle", "count": 1,
                         "items": [{"key": "k", "value": scalar("java.lang.String", "v")}]},
              "selector": None, "clipData": None}
    return {"component": "test.app/test.app.Receiver", "action": "test.PING", "data": None, "mimeType": None,
            "package": None, "flags": 0x10, "categories": ["c1"], "selector": None, "clipData": None,
            "extrasMeta": {"omitted": 0},
            "extras": {"n": extra(scalar("java.lang.Integer", "3")),
                       "obj": extra({"kind": "object", "type": "test.Custom"}),
                       "inner": extra(nested)}}


def clip_data(capture, *, skip_first=False):
    inner = capture["extras"]["inner"]["structured"]
    return {"kind": "clipdata", "count": 2, "mimeTypes": ["text/plain"], "items": [
        {"kind": "clipitem", "text": "x" * 2048 if skip_first else "first", "html": None,
         "uri": None, "intent": {**inner, "action": "FIRST"}},
        {"kind": "clipitem", "text": "second", "html": None,
         "uri": None, "intent": {**inner, "action": "SECOND"}},
    ]}


class InterceptJsonTests(unittest.TestCase):
    def setUp(self):
        self.captured = captured()
        self.shown, self.notes = editable_intent({"intent": self.captured})

    def mods(self, change):
        edited = copy.deepcopy(self.shown)
        change(edited)
        return json_to_mods(self.captured, self.shown, edited)

    def test_shown_json_leaves_out_what_was_not_captured_and_says_so(self):
        self.assertEqual(self.shown["extras"]["n"], {"type": "int", "value": 3})
        self.assertNotIn("obj", self.shown["extras"])
        self.assertTrue(any("obj" in note and "test.Custom" in note for note in self.notes))
        self.assertEqual(self.mods(lambda edited: None), [])

    def test_only_changed_fields_become_modifications(self):
        self.assertEqual(self.mods(lambda e: e.update(action="X")), [("action", "", "X", "")])
        self.assertEqual(self.mods(lambda e: e.update(component="test.app/.Other")),
                         [("component", "", "test.app/test.app.Other", "")])
        self.assertEqual(self.mods(lambda e: (e.update(flags=0x10000010), e["categories"].append("c2"))),
                         [("cat_add", "", "c2", ""), ("flag_rem", "", "16", ""), ("flag_add", "", "268435472", "")])
        self.assertEqual(self.mods(lambda e: e["extras"]["n"].update(value=4)),
                         [("extra_rem", "n", "", ""), ("extra_add", "n", "4", "int")])
        self.assertEqual(self.mods(lambda e: e["extras"].pop("n")), [("extra_rem", "n", "", "")])
        # A field deleted from the JSON is cleared; the uncaptured extra is never removed.
        self.assertEqual(self.mods(lambda e: e.pop("action")), [("action", "", None, "")])
        self.assertEqual(self.mods(lambda e: e.update(action="")), [("action", "", "", "")])  # Empty, not cleared.
        for clear in (lambda e: e.pop("extras"), lambda e: e.update(extras=None),
                      lambda e: e["extras"].clear()):
            self.assertCountEqual(self.mods(clear), [("extra_rem", "n", "", ""), ("extra_rem", "inner", "", "")])

    def test_typed_values_are_written_the_way_the_agent_reads_them(self):
        add = lambda key, item: self.mods(lambda e: e["extras"].update({key: item}))  # noqa: E731
        self.assertEqual(add("s", {"type": "String", "value": None}), [("extra_add", "s", "", "null")])
        self.assertEqual(add("l", {"type": "long", "value": "5000000000"}), [("extra_add", "l", "5000000000", "long")])
        self.assertEqual(add("b", {"type": "boolean", "value": False}), [("extra_add", "b", "false", "bool")])
        # Only list items are escaped: a single String is passed as it is.
        self.assertEqual(add("s", {"type": "String", "value": "a,b\\c"}), [("extra_add", "s", "a,b\\c", "string")])
        self.assertEqual(add("a", {"type": "String[]", "value": ["a,b", "c\\d"]}),
                         [("extra_add", "a", "a\\,b,c\\\\d", "string[]")])
        result = apply_mods_to_intent(self.captured, add("a", {"type": "String[]", "value": ["a,b", "c\\d"]}))
        self.assertEqual(result["extras"]["a"]["noxenType"], "string[]")

    def test_invalid_changes_are_refused_with_the_reason(self):
        for change, message in (
            (lambda e: e.update(component="x"), "package/class"),
            (lambda e: e.update(flags=-1), "flags"),
            (lambda e: e.update(flags=16.0), "flags"),
            (lambda e: e.update(extras=[]), "intent.extras"),
            (lambda e: e.update(extras=False), "intent.extras"),
            (lambda e: e.update(categories=["a", "a"]), "duplicate category"),
            (lambda e: e.update(extra=1), "unsupported fields"),
            (lambda e: e["extras"].update(s={"type": "short", "value": 1 << 20}), "short out of range"),
            (lambda e: e["extras"].update(s={"type": "Parcel", "value": 1}), "unsupported type"),
            (lambda e: e.update(package="p", selector={"action": "a"}), "package and selector"),
        ):
            with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                self.mods(change)

    def test_bool_cannot_pass_as_the_same_int_at_any_depth(self):
        self.captured["flags"] = 1
        self.shown, _ = editable_intent({"intent": self.captured})
        with self.assertRaisesRegex(ValueError, "flags"):
            self.mods(lambda e: e.update(flags=True))
        with self.assertRaisesRegex(ValueError, "flags"):
            self.mods(lambda e: e["extras"]["inner"]["value"].update(flags=False))

    def test_named_flags_stage_numeric_mods_at_the_root_and_in_nested_intents(self):
        self.assertEqual(self.shown["flags"], ["FLAG_EXCLUDE_STOPPED_PACKAGES"])
        self.assertEqual(self.mods(lambda e: e.update(flags=16)), [])
        self.assertEqual(self.mods(lambda e: e["extras"]["inner"]["value"].update(flags=0)), [])
        self.assertEqual(self.mods(lambda e: e.update(flags=["FLAG_ACTIVITY_NEW_TASK"])),
                         [("flag_rem", "", "16", ""), ("flag_add", "", "268435456", "")])
        nested = self.mods(lambda e: e["extras"]["inner"]["value"].update(
            flags=["FLAG_GRANT_READ_URI_PERMISSION"]))
        self.assertEqual(json.loads(nested[0][2])["value"]["flags"], 1)
        with self.assertRaisesRegex(ValueError, "unknown Intent flag"):
            self.mods(lambda e: e.update(flags=["FLAG_TYPO"]))

    def test_clipdata_that_would_shift_indices_is_hidden_and_preserved(self):
        clip = clip_data(self.captured, skip_first=True)
        self.captured["clipData"] = clip
        self.captured["extras"]["inner"]["structured"]["clipData"] = copy.deepcopy(clip)
        self.shown, notes = editable_intent({"intent": self.captured})
        self.assertNotIn("clipData", self.shown)
        self.assertNotIn("clipData", self.shown["extras"]["inner"]["value"])
        self.assertTrue(any("preserve item positions" in note for note in notes))
        self.assertEqual(self.mods(lambda e: e.update(action="X")), [("action", "", "X", "")])
        with self.assertRaisesRegex(ValueError, "not captured in full"):
            self.mods(lambda e: e.update(clipData={"items": []}))

    def test_complete_clipdata_keeps_indices_and_checks_keys(self):
        self.captured["clipData"] = clip_data(self.captured)
        self.shown, _ = editable_intent({"intent": self.captured})
        self.assertEqual(self.mods(lambda e: e["clipData"]["items"][1]["intent"].update(action="X")),
                         [("nested_action", "", "X", '["clipData", 1]')])
        with self.assertRaisesRegex(ValueError, "unsupported fields: mimeTypez"):
            self.mods(lambda e: e["clipData"].update(mimeTypez=["text/plain"]))

    def test_any_sender_type_and_structure_is_set_as_a_whole_value(self):
        whole = lambda key, item: ("extra_json", key, json.dumps(item, ensure_ascii=False), "")  # noqa: E731
        short = {"type": "short", "value": 1}
        self.assertEqual(self.mods(lambda e: e["extras"].update(s=short)), [whole("s", short)])
        empty = {"type": "int[]", "value": []}
        self.assertEqual(self.mods(lambda e: e["extras"].update(a=empty)), [whole("a", empty)])
        # A Bundle's contents or a nested Intent's other fields: the extra, captured in full, is rebuilt.
        def nested_flags(e):
            e["extras"]["inner"]["value"].update(flags=1)
        edited = copy.deepcopy(self.shown)
        nested_flags(edited)
        self.assertEqual(self.mods(nested_flags), [whole("inner", edited["extras"]["inner"])])
        self.assertEqual(self.mods(lambda e: e.update(package="p")), [("package", "", "p", "")])
        selector = {"component": "a.b/a.b.S", "action": "s", "flags": 0, "categories": [], "extras": None}
        self.assertEqual(self.mods(lambda e: e.update(selector=selector)),
                         [("selector_json", "", json.dumps(selector), "")])
        # Package is cleared before a selector is set, never together.
        with_package = {**self.shown, "package": "p"}
        mods = json_to_mods({**self.captured, "package": "p"}, with_package,
                            {**with_package, "package": None, "selector": selector})
        self.assertEqual([mod[0] for mod in mods], ["package", "selector_json"])

    def test_values_not_captured_in_full_are_never_replaced_as_a_whole(self):
        captured = self.captured
        captured["extras"]["inner"]["structured"]["extras"]["items"].append(
            {"key": "opaque", "value": {"kind": "object", "type": "x.Y"}})
        captured["extras"]["inner"]["structured"]["extras"]["count"] = 2
        shown, _ = editable_intent({"intent": captured})
        edited = copy.deepcopy(shown)
        edited["extras"]["inner"]["value"]["action"] = "NEW"  # A field: still possible.
        self.assertEqual(json_to_mods(captured, shown, edited), [("nested_action", "inner", "NEW", "")])
        edited["extras"]["inner"]["value"]["flags"] = 1  # The whole Intent: would lose "opaque".
        with self.assertRaisesRegex(ValueError, "not captured in full"):
            json_to_mods(captured, shown, edited)

    def test_fields_of_nested_intents_can_change(self):
        self.assertEqual(self.mods(lambda e: e["extras"]["inner"]["value"].update(action="NEW")),
                         [("nested_action", "inner", "NEW", "")])


class InterceptJsonEditorTests(IsolatedAppTestCase):
    async def test_editor_shows_json_reports_errors_forwards_changes_and_escape_cancels(self):
        app = NoxenApp(SimpleNamespace(project=None,
            new_project=str(self.settings_path.parent / "editor.noxen"), skip_device_scan=True))
        self.addCleanup(app.db.close)
        async with app.run_test(size=(120, 45)) as pilot:
            app.query_one("#main_tabs").active = "tab_intercept"
            await pilot.pause()
            app._current_intercepted_entry = {"id": 1, "method": "getIntent", "intent": captured()}
            app._enter_edit_mode()
            await pilot.pause()
            editor = app.query_one("#edit_form")
            self.assertTrue(editor.display)
            self.assertFalse(app.query_one("#intercept_output").display)
            self.assertIs(app.focused, editor.area)
            self.assertEqual(json.loads(editor.area.text)["action"], "test.PING")
            self.assertEqual(json.loads(editor.area.text)["flags"], ["FLAG_EXCLUDE_STOPPED_PACKAGES"])
            self.assertIn("test.Custom", str(editor.query_one(".json_status").content))
            self.assertFalse(app.check_action("toggle_detail_view", ()))  # Already JSON.

            sent = []
            with patch.object(app, "_apply_mods_and_forward_worker", side_effect=sent.append):
                editor.area.load(editor.area.text.replace('"test.PING",', '"test.PING", oops'))
                app._forward_from_edit_mode()  # What Ctrl+F does while an Intent is held.
                await pilot.pause()
                status = editor.query_one(".json_status")
                self.assertTrue(status.has_class("error"))
                self.assertIn("Line 3", str(status.content))
                self.assertEqual(sent, [])
                original = json.loads(editor.area.text.replace('"test.PING", oops', '"test.PING",'))
                editor.area.load(json.dumps({**original, "extras": []}))
                app._forward_from_edit_mode()
                await pilot.pause()
                self.assertIn("intent.extras", str(status.content))
                self.assertEqual(sent, [])
                editor.area.load(json.dumps({**original, "action": "EDITED", "flags": ["FLAG_GRANT_READ_URI_PERMISSION"]}))
                app._forward_from_edit_mode()
                await pilot.pause()
            self.assertEqual(sent, [[("action", "", "EDITED", ""), ("flag_rem", "", "16", ""),
                                     ("flag_add", "", "1", "")]])

            app._exit_edit_mode()
            app._intent_blocked = True  # Held, so the edit bindings apply.
            app._enter_edit_mode()
            await pilot.pause()
            editor.area.focus()
            await pilot.press("ctrl+space")  # Escape first closes the suggestions...
            await pilot.pause()
            await pilot.press("escape")
            await pilot.pause()
            self.assertTrue(app._edit_mode)
            await pilot.press("escape")  # ...then cancels the edit.
            await pilot.pause()
            self.assertFalse(app._edit_mode)
            self.assertTrue(app.query_one("#intercept_output").display)
            self.assertEqual(app._current_intercepted_entry["intent"], captured())

    async def test_disabling_interception_validates_the_open_draft_before_releasing(self):
        app = NoxenApp(SimpleNamespace(
            project=None, new_project=str(self.settings_path.parent / "toggle.noxen"), skip_device_scan=True,
        ))
        async with app.run_test(size=(120, 45)) as pilot:
            app.query_one("#main_tabs").active = "tab_intercept"
            await pilot.pause()
            app._init_session(SimpleNamespace())
            session = app.frida_session
            with patch.object(session, "is_ready", return_value=True), patch.object(
                session, "intercept_on"
            ) as on, patch.object(app, "_resolve_interception", return_value=True) as resolve:
                await app._intercept_action_worker("on").wait()
                on.assert_called_once_with()
                self.assertTrue(app._intercept_mode)
                entry = {"id": 1, "method": "getIntent", "intent": captured()}
                app._on_intercept_display("", decision_id="decision", entry=entry)
                app.set_intercept_state(True)
                app._enter_edit_mode()
                await pilot.pause()
                area = app.query_one("#edit_form").area
                document = json.loads(area.text)
                area.load("{")
                await app._intercept_action_worker("off").wait()
                resolve.assert_not_called()
                self.assertTrue(app._edit_mode)
                self.assertTrue(app._intercept_mode)

                area.load(json.dumps({**document, "action": "EDITED"}))
                await app._intercept_action_worker("off").wait()
                resolve.assert_called_once_with(session, "off", "decision", 1, entry, [
                    ("action", "", "EDITED", ""),
                ])
                app._exit_edit_mode()
                await pilot.pause()


if __name__ == "__main__":
    unittest.main()
