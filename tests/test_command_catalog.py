import unittest

from noxen.commands import (
    INTENT_COMMAND_BASES,
    parse_command,
    parse_intent_command,
    parse_intercept_command,
)


class CommandCatalogTests(unittest.TestCase):
    def test_intent_command_bases_exclude_app_commands(self):
        self.assertIn("forward", INTENT_COMMAND_BASES)
        self.assertIn("+x", INTENT_COMMAND_BASES)
        self.assertIn("mime", INTENT_COMMAND_BASES)
        self.assertNotIn("stack", INTENT_COMMAND_BASES)
        self.assertNotIn("filter", INTENT_COMMAND_BASES)
        self.assertNotIn("off", INTENT_COMMAND_BASES)

    def test_parse_command_normalizes_base(self):
        parsed = parse_command("FoRwArD")

        self.assertEqual(parsed.base, "forward")
        self.assertEqual(parsed.parts, ["FoRwArD"])
        self.assertIsNone(parse_command("   "))

    def test_parse_intent_command_accepts_only_intent_commands(self):
        self.assertEqual(parse_intent_command("+x string token value").base, "+x")
        self.assertEqual(parse_intent_command("mime application/pdf").base, "mime")
        self.assertIsNone(parse_intent_command("stack on"))
        self.assertIsNone(parse_intent_command("/stack on"))

    def test_parse_intercept_command(self):
        self.assertEqual(parse_intercept_command(["/intercept"]).action, "status")
        self.assertEqual(parse_intercept_command(["/intercept", "off"]).action, "off")
        self.assertIsNone(parse_intercept_command(["/intercept", "pause"]))


if __name__ == "__main__":
    unittest.main()
