import json
import unittest

from textual import events
from textual.app import App

from noxen.sender import OPERATIONS, validate_request
from noxen.sender_json import (apply_completion, completions, expand, format_request, highlights, parse, pretty_json,
                               toggle_fold)
from noxen.sender_json_editor import JsonRequestEditor


def complete(marked, pick=None, always=False):
    """`|` marks the cursor. Returns the offered names, or the text after accepting `pick`."""
    offset = marked.index("|")
    text = marked.replace("|", "")
    found, matches = completions(text, offset, always)
    if pick is None:
        return [name for name, _ in matches]
    snippet = next(snippet for name, snippet in matches if name == pick)
    text, cursor, selected = apply_completion(text, offset, found, snippet)
    return text[:cursor] + "|" + text[cursor:]


class SenderJsonTests(unittest.TestCase):
    def test_receiver_permission_is_only_suggested_for_broadcasts(self):
        for operation in OPERATIONS:
            with self.subTest(operation=operation):
                options = complete('{"operation": "' + operation + '", |}', always=True)
                self.assertEqual("receiverPermission" in options,
                                 operation in ("sendBroadcast", "sendOrderedBroadcast"))
        self.assertNotIn("receiverPermission", complete('{|}', always=True))

    def test_key_suggestions_exclude_fields_on_both_sides_of_cursor(self):
        query = ('{"operation":"query","uri":"content://demo/notes","projection":[],'
                 '"selection":"","selectionArgs":[],"sortOrder":"_id ASC","maxRows":100,"maxBytes":262144}')
        for value in ('"projection":[]', '"maxRows":100'):
            self.assertEqual(complete(query.replace(value, value + "|"), always=True), [])
        self.assertEqual(complete(query.replace('"maxBytes":262144', '"max|Bytes":262144'), always=True), [])

        nested = '{"operation":"startActivity","intent":{"flags":[],| "selector":{"action":"example"}}}'
        self.assertIn("action", complete(nested, always=True))
        self.assertNotIn("selector", complete(nested, always=True))
        edited = complete(nested, "action", always=True).replace("|", "parent")
        self.assertEqual(parse(edited)["intent"]["action"], "parent")
        self.assertEqual(parse(edited)["intent"]["selector"], {"action": "example"})

    def test_free_keys_and_text_never_offer_types_or_literals(self):
        def choices(marked, root="request"):
            offset = marked.index("|")
            _, matches = completions(marked.replace("|", ""), offset, True, root=root)
            return matches

        for operation in ("insert", "update"):
            for key in ('"|', '"tit|'):
                document = '{"operation": "' + operation + '", "values": {' + key + '": {"type": "String", "value": "demo"}}}'
                self.assertEqual(choices(document), [], document)
        for operation in OPERATIONS:
            document = '{"operation": "' + operation + '", "extras": {"|": {"type": "String", "value": ""}}}'
            self.assertEqual(choices(document), [], operation)
        for marked in (
            '{"intent":{"extras":{"|":{"type":"String","value":""}}}}',
            '{"operation":"query","selection":"tit|"}',
            '{"operation":"query","selectionArgs":["fir|"]}',
            '{"operation":"insert","values":{"title":{"type":"String","value":"te|"}}}',
            '{"operation":"call","method":"ec|"}',
            '{"operation":"query","uri":"content://de|"}',
        ):
            self.assertEqual(choices(marked), [], marked)
        self.assertEqual(choices('{"values":{"|":{"type":"String","value":""}}}', root="provider"), [])
        self.assertEqual(choices('{"value":"te|"}', root="providerResponse"), [])
        self.assertEqual(choices('{"rows":[[{"type":"string","value":"te|"}]]}', root="cursor"), [])
        self.assertEqual(choices('{"operation":"query","maxRows":|}'), [("maxRows", "100$0")])
        self.assertEqual(choices('{"operation":"query","projection":[|]}'), [])

    def test_provider_content_values_types_and_defaults_match_the_editor(self):
        def offered(marked, root="provider", operation="insert"):
            offset = marked.index("|")
            _, options = completions(marked.replace("|", ""), offset, True, root=root, operation=operation)
            return options

        self.assertEqual([name for name, _ in offered('{"values": {|}}')],
                         ["String", "boolean", "int", "long"])
        self.assertEqual([name for name, _ in offered('{"values": {"x": {"type": "|"}}}')],
                         ["String", "boolean", "int", "long"])
        sender = '{"operation": "insert", "values": {"x": {"type": "|"}}}'
        names = [name for name, _ in offered(sender, root="request")]
        self.assertIn("double", names)
        self.assertIn("byte[]", names)
        self.assertNotIn("Intent", names)
        self.assertNotIn("Bundle", names)
        self.assertEqual(offered('{"values": {"x": {"type": "long", "value": |}}}'), [("long", '"0$0"')])
        self.assertEqual([name for name, _ in offered('{"values": {"x": {"type": "boolean", "value": |}}}')],
                         ["true", "false"])
        self.assertEqual([name for name, _ in offered('{"queryArguments": {|}}', operation="query")],
                         ["selection", "selectionArgs", "sortOrder"])
        self.assertEqual(offered('{"value": |}', root="providerResponse"), [("String", '"$0"'), ("null", "null$0")])
        self.assertEqual(offered('{"rows": [[{"type": "integer", "value": |}]]}', root="cursor"),
                         [("integer", '"0$0"')])

    def test_names_follow_the_object_under_the_cursor(self):
        self.assertEqual(complete('{"operation": "sendBroadcast", "intent": {fl|}}'), ["flags"])
        self.assertEqual(complete('{"operation": "st|"}')[:2], ["startActivity", "startService"])
        self.assertEqual(complete('{"operation": "query", |}', always=True),
                         ["uri", "projection", "selection", "selectionArgs", "sortOrder", "maxRows", "maxBytes"])
        self.assertNotIn("action", complete('{"operation": "sendBroadcast", "intent": {"action": "a", a|}}'))
        self.assertEqual(complete('{"operation": "call", "extras": {"k": {"type": "In|"}}}')[:2], ["Intent", "Intent[]"])
        # The value of a typed entry is known from the type written before it.
        self.assertIn("action", complete('{"operation": "call", "extras": {"k": {"type": "Intent", "value": {a|}}}}'))
        self.assertEqual(complete('{"operation": "call", "extras": {"k": {"type": "Bundle", "value": {St|}}}}'),
                         ["String", "String[]"])
        self.assertEqual(complete('{"operation": "sendBroadcast", "intent": {"clipData": {"items": [{te|}]}}}'),
                         ["text", "htmlText", "intent"])
        self.assertEqual(complete('{"operation": "sendBroadcast", "intent": {"action": "plain te|"}}'), [])
        self.assertEqual(complete('{"operation": "sendBroadcast", |}'), [])  # Nothing typed, nothing offered.

    def test_accepting_a_name_writes_its_structure(self):
        self.assertEqual(complete('{\n  "operation": "sendBroadcast",\n  in|\n}', "intent"),
                         '{\n  "operation": "sendBroadcast",\n  "intent": {\n    "component": |null,\n'
                         '    "action": null,\n    "data": null,\n    "flags": [],\n'
                         '    "categories": [],\n    "extras": {}\n  }\n}')
        # A missing comma after the previous member is added; a typed quote pair is consumed.
        self.assertEqual(complete('{\n    "intent": {\n        "action": "x"\n        "ca|"\n    }\n}', "categories"),
                         '{\n    "intent": {\n        "action": "x",\n        "categories": [|]\n    }\n}')
        self.assertEqual(complete('{"operation": "call", "extras": {\n    St|\n}}', "String"),
                         '{"operation": "call", "extras": {\n    "|": {"type": "String", "value": ""}\n}}')
        self.assertEqual(complete('{"operation": "st|"}', "startActivity"), '{"operation": "startActivity"|}')
        self.assertEqual(complete('{\n    "operation": "|",\n    "intent": {}\n}', "query", always=True),
                         '{\n    "operation": "query"|,\n    "intent": {}\n}')

    def test_new_request_templates_include_operation_arguments(self):
        provider_fields = {
            "query": {"projection": None, "selection": None, "selectionArgs": None, "sortOrder": None},
            "getType": {},
            "insert": {"values": {}},
            "update": {"selection": None, "selectionArgs": None, "values": {}},
            "delete": {"selection": None, "selectionArgs": None},
            "call": {"method": "", "arg": None, "extras": None},
            "openFileDescriptor": {},
        }
        for operation in OPERATIONS:
            with self.subTest(operation=operation):
                text = complete('{\n  "operation": "|"\n}', operation, always=True)
                if operation in provider_fields:
                    self.assertIn('"content://|"', text)
                    document = text.replace("|", "demo/notes")
                    request = parse(document)
                    self.assertEqual(request, {"operation": operation, "uri": "content://demo/notes",
                                               **provider_fields[operation]})
                else:
                    self.assertIn('"component": |null', text)
                    document = text.replace("|", "")
                    request = parse(document)
                    flags = ["FLAG_ACTIVITY_NEW_TASK"] if operation == "startActivity" else []
                    expected = {"operation": operation, "intent": {
                        "component": None, "package": None, "action": None, "data": None,
                        "mimeType": None, "flags": flags, "categories": [], "extras": None,
                    }}
                    if operation in ("sendBroadcast", "sendOrderedBroadcast"):
                        expected["receiverPermission"] = None
                    self.assertEqual(request, expected)
                expected_text = json.dumps(request, indent=2).replace(
                    '[\n      "FLAG_ACTIVITY_NEW_TASK"\n    ]', '["FLAG_ACTIVITY_NEW_TASK"]',
                )
                self.assertEqual(document, expected_text)
                validate_request(request)

    def test_snippets_produce_requests_that_validate(self):
        text = complete('{\n    "operation": "sendBroadcast",\n    in|\n}', "intent").replace("|", "")
        self.assertEqual(validate_request(parse(text))["intent"]["flags"], [])
        text = complete('{\n    "operation": "|"\n}', "startActivity", always=True).replace("|", "")
        self.assertEqual(validate_request(parse(text))["intent"]["flags"], ["FLAG_ACTIVITY_NEW_TASK"])

    def test_flag_choices_complete_inside_arrays_and_at_the_value(self):
        activity = '{"operation": "startActivity", "intent": {"flags": [|]}}'
        broadcast = activity.replace("startActivity", "sendBroadcast")
        self.assertTrue(complete(activity)[0].startswith("FLAG_ACTIVITY_"))
        self.assertTrue(complete(broadcast)[0].startswith("FLAG_RECEIVER_"))
        typed = activity.replace('[|]', '["new_t|"]')
        result = complete(typed, "FLAG_ACTIVITY_NEW_TASK").replace("|", "")
        self.assertEqual(validate_request(parse(result))["intent"]["flags"], ["FLAG_ACTIVITY_NEW_TASK"])
        self.assertNotIn("FLAG_ACTIVITY_NEW_TASK",
                         complete(activity.replace("[|]", '["FLAG_ACTIVITY_NEW_TASK", |]')))
        typed = activity.replace('[|]', '|')
        result = complete(typed, "FLAG_ACTIVITY_NEW_TASK", always=True).replace("|", "")
        self.assertEqual(validate_request(parse(result))["intent"]["flags"], ["FLAG_ACTIVITY_NEW_TASK"])
        nested = activity.replace('"flags": [|]', '"selector": {"flags": [|]}')
        self.assertTrue(complete(nested)[0].startswith("FLAG_GRANT_"))
        text = '{"flags": ["NEW_T"]}'
        _, options = completions(text, text.index('T"') + 1, root="intent")
        self.assertEqual([name for name, _ in options], ["FLAG_ACTIVITY_NEW_TASK"])
        text = '{"flags": []}'
        _, options = completions(text, text.index("[") + 1, root="intent", operation="sendBroadcast")
        self.assertTrue(options[0][0].startswith("FLAG_RECEIVER_"))

    def test_folding_hides_blocks_without_changing_the_request(self):
        request = {"operation": "sendBroadcast", "intent": {"action": "a", "extras": {
            "k": {"type": "Bundle", "value": {"x": {"type": "int", "value": 1}}}}}}
        text, folds = format_request(request), {}
        inner, cursor = toggle_fold(text, text.index('"value": {'), folds)
        self.assertIn('"value": {⋯₁}', inner)
        outer, cursor = toggle_fold(inner, inner.index('"intent"'), folds)  # The block opening on that line.
        self.assertEqual(outer, '{\n  "operation": "sendBroadcast",\n  "intent": {⋯₂}\n}')
        self.assertEqual(parse(outer, folds), request)
        self.assertEqual(expand(outer, folds), text)
        opened, cursor = toggle_fold(outer, outer.index("⋯"), folds)
        self.assertEqual(opened, inner)
        self.assertEqual(list(folds), [1, 2])  # Undo may restore the outer marker.

        folded_again, _ = toggle_fold(opened, opened.index('"intent"'), folds)
        self.assertEqual(folded_again, outer)
        self.assertEqual(list(folds), [1, 2])  # An identical block can reuse its number.
        self.assertIsNone(toggle_fold('{"a": 1}', 3, {}))  # Nothing spans several lines.
        self.assertIsNone(toggle_fold(text, 0, {}))        # The request itself stays open.

    def test_a_marker_pasted_from_elsewhere_cannot_make_a_fold_contain_itself(self):
        text = '{\n    "a": {\n        "b": {⋯₁}\n    }\n}'
        folds = {}
        folded, cursor = toggle_fold(text, text.index('"a"'), folds)
        self.assertEqual(list(folds), [2])  # 1 is still written in the text, so it is not reused.
        self.assertEqual(expand(folded, folds), text)
        self.assertEqual(expand("{⋯₁}", {1: '{"self":{⋯₁}}'}), '{"self":{⋯₁}}')

    def test_invalid_markers_remain_invalid_with_matching_numbers_in_storage(self):
        for marker in ("[⋯₁}", "{⋯₁]", "[⋯₁]", "{⋯₀₁}", "{⋯" + "₁" * 4500 + "}"):
            with self.subTest(marker=marker[:16]):
                text = '{"value":' + marker + '}'
                folds = {1: '{"key":1}'}
                self.assertEqual(expand(text, folds), text)
                self.assertIsNone(toggle_fold(text, 10, folds))
                with self.assertRaisesRegex(ValueError, "Line 1, column"):
                    parse(text, folds)

    def test_pasted_large_marker_does_not_raise_the_next_fold_number(self):
        text = '{\n    "pasted": {⋯₉₉₉₉₉₉₉₉₉},\n    "block": [\n        1\n    ]\n}'
        folds = {}
        folded, _ = toggle_fold(text, text.index('"block"'), folds)
        self.assertIn('"block": [⋯₁]', folded)
        self.assertEqual(expand(folded, folds), text)

    def test_literal_markers_do_not_reserve_fold_numbers(self):
        text = '{\n    "note": "{⋯₉}",\n    "block": [\n        1\n    ]\n}'
        folds = {}
        folded, _ = toggle_fold(text, text.index('"block"'), folds)
        self.assertIn('"block": [⋯₁]', folded)
        self.assertEqual(expand(folded, folds), text)

    def test_folding_uses_marker_span_when_two_markers_are_adjacent(self):
        text = '{"items":[{⋯₁₂₃₄₅},{⋯₂}]}'
        folds = {12345: '{"first":1}', 2: '{"second":2}'}
        for offset in range(text.index("{⋯"), text.index("},{") + 1):
            with self.subTest(offset=offset):
                opened, _ = toggle_fold(text, offset, folds)
                self.assertEqual(opened, '{"items":[{"first":1},{⋯₂}]}')

    def test_parse_forgives_trailing_commas_and_reports_the_line(self):
        self.assertEqual(parse('{"a": [1, 2,], "b": {"c": "x,}",},}'), {"a": [1, 2], "b": {"c": "x,}"}})
        with self.assertRaisesRegex(ValueError, "Line 2, column"):
            parse('{"a": 1\n "b": }')
        with self.assertRaisesRegex(ValueError, "JSON object"):
            parse("[1]")

    def test_commas_without_an_existing_value_are_not_normalized(self):
        for text in ('{,}', '{"a":{ , }}', '{"a":[,]}', '{"a":[1,,]}', '{"a":,}', '{"a":1,,}'):
            with self.subTest(text=text):
                with self.assertRaisesRegex(ValueError, "Line 1, column"):
                    parse(text)
                with self.assertRaisesRegex(ValueError, "Line 1, column"):
                    pretty_json(text, 0)

        text = '{"a":[false, null, {}, [],], "b":{"c":true,},}'
        self.assertEqual(json.loads(pretty_json(text, 0)[0]), parse(text))

    def test_parse_rejects_duplicate_fields_and_nonfinite_numbers(self):
        for text in ('{"operation":"query","operation":"getType"}', r'{"values":{"x":1,"\u0078":2}}'):
            with self.subTest(text=text), self.assertRaisesRegex(ValueError, "Duplicate JSON field"):
                parse(text)
        for literal in ("NaN", "Infinity", "-Infinity", "1e999", "-1e999"):
            with self.subTest(literal=literal), self.assertRaisesRegex(ValueError, "must be finite"):
                parse('{"value":' + literal + '}')

    def test_pretty_json_preserves_values_order_and_literals(self):
        text = r' { "z" : [true,null,{},[],-0,1.0000000000000000001e+02,], "a":"é \u00e9 \/ \" , }", } '
        formatted, cursor = pretty_json(text, text.index("é"))
        self.assertEqual(json.loads(formatted), parse(text))
        self.assertEqual(list(json.loads(formatted)), ["z", "a"])
        self.assertIn(r'"é \u00e9 \/ \" , }"', formatted)
        self.assertIn("1.0000000000000000001e+02", formatted)
        self.assertIn("    -0,", formatted)
        self.assertEqual(formatted[cursor], "é")
        self.assertEqual(pretty_json(formatted, cursor), (formatted, cursor))

    def test_pretty_json_matches_standard_indentation(self):
        for request in (
            {}, {"draft": {"nested": [[], [{}], [1, 2], False, None]}},
            {"operation": "query", "projection": ["title", "body"], "selectionArgs": ["a,b"]},
            {"operation": "sendBroadcast", "intent": {"flags": ["FLAG_GRANT_READ_URI_PERMISSION"],
                                                     "extras": {"hello": {"type": "String", "value": "☕"}}}},
            {"values": list(range(1000))},
        ):
            with self.subTest(name=next(iter(request), "empty")):
                inline = json.dumps(request, ensure_ascii=False, separators=(",", ":"))
                self.assertEqual(pretty_json(inline, len(inline))[0], json.dumps(request, ensure_ascii=False, indent=2))

    def test_pretty_json_rejects_invalid_input(self):
        for text in ("{", '{"x":}', '{"x":1} garbage', "[]", "null", '{"x":NaN}', '{"x":1e999}',
                     '{"x":1,"x":2}', r'{"x":1,"\u0078":2}', '{"x":{⋯₉}}',
                     '{"x":' + "[" * 1500 + "0" + "]" * 1500 + "}"):
            with self.subTest(text=text[:40]), self.assertRaises(ValueError):
                pretty_json(text, 0)

    def test_highlight_spans_are_byte_offsets_per_line(self):
        spans = highlights('{\n  "k€y": "v", "n": -1.5e3, "b": true, {⋯₁}\n}')
        self.assertEqual(spans[1][0], (2, 9, "json.key"))        # € is three bytes.
        self.assertEqual(spans[1][2], (11, 14, "json.string"))
        self.assertEqual([name for _, _, name in spans[1]][-3:], ["json.constant", "json.punct", "json.fold"])


class SenderFlagEditorTests(unittest.IsolatedAsyncioTestCase):
    async def test_continuations_keep_the_source_indent_and_cursor_mapping(self):
        class EditorApp(App):
            def compose(self):
                yield JsonRequestEditor()

        async with EditorApp().run_test(size=(36, 24)) as pilot:
            editor = pilot.app.query_one(JsonRequestEditor).area
            text = '{\n  "nested": {\n\t\t"long": "' + "路" * 50 + '"\n  }\n}'
            editor.load(text)
            editor.focus()
            await pilot.pause()
            wrapped = editor.wrapped_document
            first_break = wrapped.get_offsets(2)[0]
            loc = (2, first_break)
            offset = wrapped.location_to_offset(loc)
            self.assertEqual(offset.x, 4)
            self.assertEqual(wrapped.offset_to_location(offset), loc)
            visual = editor.render_line(offset.y).text
            self.assertEqual(visual[editor.gutter_width:editor.gutter_width + 5], "    路")
            click = (editor.gutter.left + editor.gutter_width + offset.x, editor.gutter.top + offset.y)
            self.assertTrue(await pilot.click(editor, offset=click))
            self.assertEqual(editor.cursor_location, loc)
            await pilot.press("shift+right")
            self.assertEqual(editor.selected_text, "路")
            editor.move_cursor(loc)
            await pilot.press("down")
            self.assertEqual(wrapped.location_to_offset(editor.cursor_location), offset + (0, 1))
            await pilot.press("up")
            self.assertEqual(editor.cursor_location, loc)
            self.assertEqual(editor.text, text)

    async def test_wrapped_editor_preserves_document_and_completion_on_resize(self):
        class EditorApp(App):
            def compose(self):
                yield JsonRequestEditor()

        async with EditorApp().run_test(size=(48, 24)) as pilot:
            editor = pilot.app.query_one(JsonRequestEditor).area
            text = '{"uri":"content://demo/' + "路" * 60 + '","operation":"qu"}'
            editor.load(text)
            editor.focus()
            editor.move_cursor(editor.location(text.index('qu"') + 2))
            await pilot.pause()
            self.assertEqual(editor.document.line_count, 1)
            self.assertGreater(editor.virtual_size.height, 1)
            self.assertFalse(editor.show_horizontal_scrollbar)
            await pilot.press("ctrl+space")
            self.assertTrue(editor.popup.display)
            cursor = editor.cursor_location
            await pilot.resize_terminal(70, 24)
            await pilot.pause()
            self.assertTrue(editor.popup.display)
            self.assertEqual(editor.cursor_location, cursor)
            self.assertEqual(editor.text, text)
            self.assertFalse(editor.show_horizontal_scrollbar)
            await pilot.press("enter")
            self.assertEqual(parse(editor.text), {**parse(text), "operation": "query"})

    async def test_typing_uses_two_spaces_per_indentation_level(self):
        class EditorApp(App):
            def compose(self):
                yield JsonRequestEditor()

        async with EditorApp().run_test() as pilot:
            editor = pilot.app.query_one(JsonRequestEditor).area
            editor.focus()
            await pilot.press("{")
            self.assertEqual(editor.text, "{\n  \n}")
            self.assertEqual(editor.cursor_location, (1, 2))
            await pilot.press("backspace")
            self.assertEqual(editor.text, "{\n\n}")
            self.assertEqual(editor.cursor_location, (1, 0))
            await pilot.press("tab")
            self.assertEqual(editor.text, "{\n  \n}")
            editor.load('{\n  "items": []\n}')
            editor.move_cursor((1, len('  "items": [')))
            await pilot.press("enter")
            self.assertEqual(editor.text, '{\n  "items": [\n    \n  ]\n}')

    async def test_json_editor_preserves_unicode_separators_on_load_paste_and_undo(self):
        class EditorApp(App):
            def compose(self):
                yield JsonRequestEditor()

        app = EditorApp()
        async with app.run_test() as pilot:
            editor = app.query_one(JsonRequestEditor).area
            value = "a\u2028b\u2029c\x85d"
            request = {"value": value}
            text = json.dumps(request, ensure_ascii=False, separators=(",", ":"))
            editor.load(text)
            self.assertEqual(editor.text, text)
            self.assertEqual(editor.document.line_count, 1)

            editor.focus()
            await pilot.press("alt+f")
            self.assertEqual(parse(editor.text), request)
            self.assertEqual(editor.document.line_count, 3)

            editor.load("{\r\n}")
            editor.move_cursor((0, 1))
            await pilot.pause()
            app.post_message(events.Paste('\r\n    "value": "' + value + '"'))
            await pilot.pause()
            self.assertEqual(parse(editor.text), request)
            self.assertEqual(editor.document.line_count, 3)
            self.assertEqual(editor.document.newline, "\r\n")
            self.assertEqual(editor.cursor_location, (1, len('    "value": "' + value + '"')))
            await pilot.press("ctrl+z")
            self.assertEqual(editor.text, "{\r\n}")
            await pilot.press("ctrl+y")
            self.assertEqual(parse(editor.text), request)

            invalid = '{"value":"one\v two"}'
            editor.load(invalid)
            self.assertEqual(editor.text, invalid)
            with self.assertRaises(ValueError):
                parse(editor.text)

    async def test_editor_commands_keep_positions_with_windows_and_cr_line_endings(self):
        class EditorApp(App):
            def compose(self):
                yield JsonRequestEditor()

        async with EditorApp().run_test() as pilot:
            editor = pilot.app.query_one(JsonRequestEditor).area
            for newline in ("\n", "\r\n", "\r"):
                with self.subTest(newline=newline):
                    request = newline.join(("{", '    "name":"value",', '    "items":[', "        1", "    ]", "}"))
                    editor.load(request)
                    editor.focus()
                    editor.move_cursor((1, 13))
                    self.assertEqual(editor.text[editor.offset()], "a")
                    self.assertTrue(editor._highlights[1])
                    await pilot.press("alt+f")
                    self.assertEqual(editor.cursor_location, (1, 12))
                    self.assertEqual(editor.text[editor.offset()], "a")
                    self.assertEqual(editor.document.newline, newline)
                    await pilot.press("alt+f", "ctrl+z")
                    self.assertEqual(editor.text, request)

                    editor.move_cursor((2, 5))
                    await pilot.press("ctrl+o")
                    self.assertIn("[⋯₁]", editor.text)
                    await pilot.press("ctrl+n")
                    self.assertEqual(editor.text, request)

                    editor.load(newline.join(("{", '    "operation": ""', "}")))
                    editor.move_cursor((1, len('    "operation": "')))
                    await pilot.press("q", "u", "enter")
                    self.assertEqual(parse(editor.text)["uri"], "content://")
                    self.assertTrue(editor.text[:editor.offset()].endswith('"content://'))

    async def test_shortcuts_leave_malformed_json_and_fold_markers_intact(self):
        class EditorApp(App):
            def compose(self):
                yield JsonRequestEditor()

        async with EditorApp().run_test() as pilot:
            editor = pilot.app.query_one(JsonRequestEditor).area
            for value in ("[,]", "[⋯₁}", "[⋯₁]", "{⋯" + "₁" * 4500 + "}"):
                with self.subTest(value=value[:16]):
                    text = '{"values":' + value + '}'
                    editor.load(text, {1: '{"key":1}'})
                    editor.focus()
                    editor.move_cursor((0, 10))
                    await pilot.press("ctrl+o", "ctrl+n", "alt+f")
                    self.assertEqual(editor.text, text)
                    self.assertEqual(editor.folds, {1: '{"key":1}'})

            editor.load('{"values":[1,]}')
            await pilot.press("alt+f")
            self.assertEqual(json.loads(editor.text), {"values": [1]})

    async def test_folds_survive_undo_and_redo_across_editor_commands(self):
        class EditorApp(App):
            def compose(self):
                yield JsonRequestEditor()

        async with EditorApp().run_test() as pilot:
            editor = pilot.app.query_one(JsonRequestEditor).area
            folded = '{\n    "literal": "{⋯₁}",\n    "block": {⋯₂}\n}'
            hidden = {1: '[42]', 2: '{"items":[⋯₁]}'}
            expected = parse(folded, hidden)
            for key in ("ctrl+o", "ctrl+n", "alt+f"):
                with self.subTest(key=key):
                    editor.load(folded, hidden)
                    editor.focus()
                    editor.move_cursor(editor.location(folded.rindex("⋯")))
                    await pilot.press(key)
                    opened = editor.text
                    self.assertNotEqual(opened, folded)
                    self.assertEqual(parse(editor.full_text()), expected)
                    self.assertEqual(editor.has_folded_text(), key == "ctrl+o")
                    if key != "ctrl+o":
                        await pilot.press("ctrl+n")  # An already expanded document adds no undo step.
                    await pilot.press("ctrl+z")
                    self.assertEqual(editor.text, folded)
                    self.assertEqual(parse(editor.full_text()), expected)
                    await pilot.press("ctrl+y")
                    self.assertEqual(editor.text, opened)
                    self.assertEqual(parse(editor.full_text()), expected)

    async def test_fold_shortcut_only_unfolds_markers_outside_json_strings(self):
        class EditorApp(App):
            def compose(self):
                yield JsonRequestEditor()

        async with EditorApp().run_test() as pilot:
            editor = pilot.app.query_one(JsonRequestEditor).area
            for marker, hidden in (("{⋯₁}", '{"key":1}'), ("[⋯₁]", '["value"]')):
                with self.subTest(marker=marker):
                    note = json.dumps(f'quoted "{marker}"', ensure_ascii=False)
                    line = f'    {note}: {note}'
                    for gap in (',\n', ', '):
                        folded = "{\n" + line + gap + '"block": ' + marker + "\n}"
                        editor.load(folded, {1: hidden})
                        editor.focus()
                        editor.move_cursor(editor.location(folded.index(marker)))
                        if gap.endswith("\n"):
                            await pilot.press("ctrl+o")
                            self.assertEqual(editor.text, folded)
                            self.assertEqual(editor.folds, {1: hidden})
                            editor.move_cursor(editor.location(folded.rindex(marker)))
                        await pilot.press("ctrl+o")
                        self.assertEqual(editor.text, "{\n" + line + gap + '"block": ' + hidden + "\n}")
                        self.assertEqual(json.loads(editor.text)["block"], json.loads(hidden))

    async def test_format_shortcut_preserves_folded_text_and_supports_undo(self):
        class EditorApp(App):
            def compose(self):
                yield JsonRequestEditor()
                yield JsonRequestEditor(root="intent", id="intercept")

        async with EditorApp().run_test() as pilot:
            editor = pilot.app.query_one(JsonRequestEditor).area
            folded = '{"x":{⋯₂},"literal":"{⋯₁}"}'
            hidden = {1: '{"number":-0}', 2: '{"nested":{⋯₁}}'}
            editor.load(" ")
            editor.focus()
            editor.set_text(folded, 0)
            editor.folds.update(hidden)
            await pilot.press("alt+f")
            self.assertEqual(json.loads(editor.text), {"x": {"nested": {"number": 0}}, "literal": "{⋯₁}"})
            self.assertIn('"number": -0', editor.text)
            formatted = editor.text
            await pilot.press("alt+f")  # Idempotent, including the undo history.
            await pilot.press("ctrl+z")
            self.assertEqual(editor.text, folded)
            self.assertEqual(editor.folds, hidden)
            self.assertEqual(parse(editor.full_text()), json.loads(formatted))
            await pilot.press("ctrl+y")
            self.assertEqual(editor.text, formatted)

            for draft in ("", '{"x":', '{"x":1,"x":2}'):
                editor.load(draft)
                original_selection = editor.selection
                await pilot.press("alt+f")
                self.assertEqual(editor.text, draft)
                self.assertEqual(editor.selection, original_selection)

            inline = '{"x":1}'
            editor.load(inline)
            editor.read_only = True
            await pilot.press("alt+f")
            self.assertEqual(editor.text, inline)
            intercept = pilot.app.query_one("#intercept", JsonRequestEditor).area
            intercept.load(inline)
            intercept.focus()
            await pilot.press("alt+f")
            self.assertEqual(intercept.text, inline)

    async def test_column_name_has_no_type_popup_but_type_field_does(self):
        class EditorApp(App):
            def compose(self):
                yield JsonRequestEditor()

        app = EditorApp()
        async with app.run_test(size=(100, 30)) as pilot:
            editor = app.query_one(JsonRequestEditor).area
            text = '{"operation":"insert","values":{"":{"type":"String","value":"test2"}}}'
            editor.load(text)
            editor.focus()
            editor.move_cursor((0, text.index('"":') + 1))
            await pilot.press("ctrl+space")
            self.assertFalse(editor.popup.display)
            await pilot.press("t", "i", "t", "l", "e")
            self.assertEqual(parse(editor.text)["values"]["title"]["value"], "test2")
            self.assertFalse(editor.popup.display)
            editor.move_cursor((0, editor.text.index("String") + 1))
            await pilot.press("ctrl+space")
            self.assertTrue(editor.popup.display)
            self.assertTrue(any(name == "String" for name, _ in editor._matches))

    async def test_flag_picker_completes_a_json_string_with_the_keyboard(self):
        class EditorApp(App):
            def compose(self):
                yield JsonRequestEditor()

        app = EditorApp()
        async with app.run_test(size=(100, 30)) as pilot:
            editor = app.query_one(JsonRequestEditor).area
            text = '{"operation":"startActivity","intent":{"flags":["new_t"]}}'
            editor.load(text)
            editor.focus()
            editor.move_cursor((0, text.index("new_t") + len("new_t")))
            await pilot.press("ctrl+space")
            self.assertTrue(editor.popup.display)
            self.assertEqual(editor._matches[0][0], "FLAG_ACTIVITY_NEW_TASK")
            await pilot.press("enter")
            self.assertEqual(parse(editor.text)["intent"]["flags"], ["FLAG_ACTIVITY_NEW_TASK"])


if __name__ == "__main__":
    unittest.main()
