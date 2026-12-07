import unittest

from noxen.intent_mods import (
    VALID_EXTRA_TYPES,
    confirmed_modification,
    apply_mods_to_intent,
    diff_intents,
    normalize_extra_type,
    parse_flag_value,
    split_extra_values,
    validate_extra_value,
)


class IntentModsTests(unittest.TestCase):
    def test_apply_mods_to_intent_updates_multiple_fields(self):
        entry = {
            "intent": {
                "action": "old.action",
                "data": "content://old",
                "mimeType": "text/plain",
                "flags": 1,
                "categories": ["old.category"],
                "extras": {
                    "token": {"type": "java.lang.String", "value": "old"},
                    "remove_me": {"type": "java.lang.String", "value": "gone"},
                },
            }
        }

        draft = apply_mods_to_intent(entry["intent"], [
            ("action", "", "new.action", ""),
            ("data", "", "content://new", ""),
            ("mime", "", "application/pdf", ""),
            ("cat_rem", "", "old.category", ""),
            ("cat_add", "", "new.category", ""),
            ("flag_add", "", "0x10", ""),
            ("extra_rem", "remove_me", "", ""),
            ("extra_add", "token", "new", "string"),
            ("extra_add", "added", "42", "int"),
        ])

        self.assertEqual(entry["intent"]["action"], "old.action")
        self.assertEqual(draft["action"], "new.action")
        self.assertEqual(draft["data"], "content://new")
        self.assertEqual(draft["mimeType"], "application/pdf")
        self.assertEqual(draft["flags"], 17)
        self.assertEqual(draft["categories"], ["new.category"])
        self.assertNotIn("remove_me", draft["extras"])
        self.assertEqual(
            draft["extras"]["token"],
            {"type": "java.lang.String", "value": "new", "noxenType": "string"},
        )
        self.assertEqual(
            draft["extras"]["added"],
            {"type": "java.lang.Integer", "value": "42", "noxenType": "int"},
        )

    def test_apply_mods_to_intent_removes_flags(self):
        entry = {"intent": {"flags": 0x11, "categories": [], "extras": {}}}

        draft = apply_mods_to_intent(entry["intent"], [("flag_rem", "", "0x10", "")])

        self.assertEqual(draft["flags"], 1)

    def test_apply_mods_to_intent_is_pure_and_diff_round_trips(self):
        original = {
            "action": "old.action",
            "data": None,
            "mimeType": "text/plain",
            "flags": -1,
            "categories": ["old.category", "keep.category"],
            "extras": {
                "keep": {"type": "java.lang.Short", "value": "5"},
                "change": {"type": "java.lang.String", "value": "old"},
                "opaque": {
                    "type": "com.example.Secret", "value": "(opaque object)",
                    "editable": False,
                },
            },
        }
        draft = apply_mods_to_intent(original, [
            ("action", "", "new.action", ""),
            ("data", "", "content://items/1", ""),
            ("mime", "", "application/json", ""),
            ("cat_rem", "", "old.category", ""),
            ("cat_add", "", "new.category", ""),
            ("flag_rem", "", "0x80000000", ""),
            ("extra_rem", "change", "", ""),
            ("extra_add", "change", "1,2,3", "int[]"),
            ("extra_add", "empty", "", "string"),
            ("extra_add", "optional", "", "null"),
        ])

        self.assertEqual(original["action"], "old.action")
        self.assertEqual(original["extras"]["change"]["value"], "old")
        replayed = apply_mods_to_intent(original, diff_intents(original, draft))
        self.assertEqual(replayed, draft)
        self.assertEqual(replayed["mimeType"], "application/json")
        self.assertEqual(replayed["extras"]["keep"]["type"], "java.lang.Short")
        self.assertEqual(replayed["extras"]["opaque"], original["extras"]["opaque"])

    def test_data_and_mime_modifications_preserve_each_other(self):
        original = {
            "data": "content://items/1",
            "mimeType": "text/plain",
            "categories": [],
            "extras": {},
            "flags": 0,
        }

        changed_data = apply_mods_to_intent(
            original,
            [("data", "", "content://items/2", "")],
        )
        changed_mime = apply_mods_to_intent(
            original,
            [("mime", "", "application/pdf", "")],
        )

        self.assertEqual(changed_data["mimeType"], "text/plain")
        self.assertEqual(changed_mime["data"], "content://items/1")
        self.assertEqual(
            diff_intents(original, changed_data),
            [("data", "", "content://items/2", "")],
        )
        self.assertEqual(
            diff_intents(original, changed_mime),
            [("mime", "", "application/pdf", "")],
        )

    def test_diff_treats_signed_and_unsigned_flags_as_the_same_mask(self):
        self.assertEqual(
            diff_intents(
                {"flags": -1, "categories": [], "extras": {}},
                {"flags": 0xFFFFFFFF, "categories": [], "extras": {}},
            ),
            [],
        )

    def test_opaque_extra_can_be_removed_but_is_never_reconstructed(self):
        opaque = {"type": "com.example.Secret", "value": "opaque", "editable": False}
        original = {"categories": [], "extras": {"secret": opaque}, "flags": 0}

        self.assertEqual(
            diff_intents(original, {"categories": [], "extras": {}, "flags": 0}),
            [("extra_rem", "secret", "", "")],
        )
        changed = {"categories": [], "extras": {"secret": {**opaque, "value": "changed"}}, "flags": 0}
        self.assertEqual(diff_intents(original, changed), [])

    def test_parse_flag_value(self):
        self.assertEqual(parse_flag_value("16"), 16)
        self.assertEqual(parse_flag_value("0x10"), 16)
        self.assertEqual(parse_flag_value("-2147483648"), -2147483648)
        self.assertEqual(parse_flag_value("0xFFFFFFFF"), 0xFFFFFFFF)
        self.assertIsNone(parse_flag_value("not-an-int"))
        self.assertIsNone(parse_flag_value("-2147483649"))
        self.assertIsNone(parse_flag_value("0x100000000"))

    def test_validate_every_adb_extra_type(self):
        types_with_values = {
            "string": "hello", "bool": "t", "int": "0x10", "long": "10",
            "float": "1.5", "double": "2.5", "uri": "content://items/1",
            "component": "dev.example/.MainActivity", "int[]": "1,2",
            "long[]": "1,2", "float[]": "1.0,2.0", "double[]": "1.0,2.0",
            "string[]": r"one,two\,three", "int-list": "1,2",
            "long-list": "1,2", "float-list": "1.0,2.0",
            "double-list": "1.0,2.0", "string-list": r"one,two\,three",
        }
        self.assertEqual(VALID_EXTRA_TYPES, set(types_with_values) | {"null"})
        for extra_type, value in types_with_values.items():
            with self.subTest(extra_type=extra_type):
                self.assertIsNone(validate_extra_value(extra_type, value))
        self.assertIsNone(validate_extra_value("null", ""))

    def test_adb_flag_aliases_are_accepted(self):
        self.assertEqual(normalize_extra_type("--eia"), "int[]")
        self.assertEqual(normalize_extra_type("esal"), "string-list")
        self.assertEqual(normalize_extra_type("boolean"), "bool")

    def test_validate_extra_values(self):
        for value in ("true", "f", "0", "-2", "0x10"):
            self.assertIsNone(validate_extra_value("bool", value))
        self.assertIsNone(validate_extra_value("int", "#7fffffff"))
        self.assertIsNone(validate_extra_value("int[]", "1,-2,0x10"))
        self.assertIsNone(validate_extra_value("long-list", "1,9223372036854775807"))
        self.assertIsNone(validate_extra_value("double[]", "NaN,Infinity,-1.5e2"))
        self.assertIsNone(validate_extra_value("component", "dev.example/.MainActivity"))
        self.assertIsNotNone(validate_extra_value("bool", "yes"))
        self.assertIsNotNone(validate_extra_value("int", "2147483648"))
        self.assertIsNotNone(validate_extra_value("long", "9223372036854775808"))
        self.assertIsNotNone(validate_extra_value("float[]", "1.0,nope"))
        self.assertIsNotNone(validate_extra_value("component", "MainActivity"))

    def test_split_extra_values_supports_escaped_commas_and_backslashes(self):
        self.assertEqual(
            split_extra_values(r"first,comma\,inside,path\\name"),
            ["first", "comma,inside", r"path\name"],
        )

    def test_history_representation_preserves_collection_type_and_null(self):
        entry = {"intent": {"categories": [], "extras": {}}}
        draft = apply_mods_to_intent(entry["intent"], [
            ("extra_add", "ids", "1,2", "int[]"),
            ("extra_add", "names", "one,two", "string-list"),
            ("extra_add", "optional", "ignored", "null"),
        ])
        self.assertEqual(draft["extras"]["ids"]["type"], "[I")
        self.assertEqual(draft["extras"]["ids"]["noxenType"], "int[]")
        self.assertEqual(draft["extras"]["names"]["type"], "java.util.ArrayList")
        self.assertEqual(draft["extras"]["names"]["noxenType"], "string-list")
        self.assertIsNone(draft["extras"]["optional"]["value"])


class ConfirmedModificationTests(unittest.TestCase):
    @staticmethod
    def observed(**overrides):
        return {
            "action": "old", "data": None, "mimeType": None,
            "flags": 0, "categories": [], "extras": {}, **overrides,
        }

    def test_complete_result_uses_observed_values_not_requested_values(self):
        original = {"action": "old", "flags": None, "categories": [], "extras": {}}
        actual, changed, warning = confirmed_modification(original, {
            "ok": True, "infoIntent": self.observed(action="observed"),
        })
        self.assertEqual(actual["action"], "observed")
        self.assertTrue(changed)
        self.assertIsNone(warning)

    def test_partial_result_keeps_only_observed_changes_and_warns(self):
        original = {"action": "old", "extras": {}}
        actual, changed, warning = confirmed_modification(original, {
            "ok": False, "error": "NumberFormatException",
            "infoIntent": self.observed(action="changed"),
        })
        self.assertEqual(actual["action"], "changed")
        self.assertEqual(actual["extras"], {})
        self.assertTrue(changed)
        self.assertIn("NumberFormatException", warning)

    def test_failed_modification_without_changes_is_not_marked_modified(self):
        actual, changed, warning = confirmed_modification(
            {"action": "old", "extras": {}},
            {"ok": False, "error": "failed", "infoIntent": self.observed()},
        )
        self.assertFalse(changed)
        self.assertIn("failed", warning)

    def test_missing_confirmation_never_predicts_requested_changes(self):
        self.assertEqual(confirmed_modification({"action": "old"}, None)[0], None)
        self.assertIn("could not be verified", confirmed_modification({}, None)[2])

    def test_incomplete_extras_preserve_original_snapshot_with_warning(self):
        original = {"action": "old", "extras": {"secret": {"value": "kept"}}}
        actual, changed, warning = confirmed_modification(original, {
            "ok": True,
            "infoIntent": self.observed(action="changed", extrasMeta={"omitted": 1}),
        })
        self.assertEqual(actual["extras"], original["extras"])
        self.assertTrue(changed)
        self.assertIn("could not be fully verified", warning)

    def test_incomplete_result_cannot_replace_captured_intent(self):
        actual, changed, warning = confirmed_modification(
            {"action": "old"}, {"ok": True, "infoIntent": {"action": "changed"}},
        )
        self.assertIsNone(actual)
        self.assertFalse(changed)
        self.assertIn("could not be verified", warning)

    def test_truncated_categories_are_not_claimed_as_complete(self):
        actual, changed, warning = confirmed_modification(
            {"action": "old", "categories": ["original"]},
            {"ok": True, "infoIntent": self.observed(categories=["observed"], categoriesTruncated=True)},
        )
        self.assertEqual(actual["categories"], ["original"])
        self.assertFalse(changed)
        self.assertIn("categories", warning)


if __name__ == "__main__":
    unittest.main()
