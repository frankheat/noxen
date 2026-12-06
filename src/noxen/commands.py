from dataclasses import dataclass


INTENT_COMMAND_BASES = frozenset({
    "forward", "f", "drop", "d",
    "component", "action", "data", "mime",
    "+cat", "-cat", "+flag", "-flag", "+x", "-x",
})


@dataclass(frozen=True)
class ParsedCommand:
    raw: str
    parts: list[str]
    base: str


@dataclass(frozen=True)
class ParsedInterceptCommand:
    action: str


def parse_command(text: str) -> ParsedCommand | None:
    parts = text.split()
    if not parts:
        return None
    return ParsedCommand(raw=text, parts=parts, base=parts[0].lower())


def parse_intent_command(text: str) -> ParsedCommand | None:
    command = parse_command(text)
    if command is None or command.base.startswith("/") or command.base not in INTENT_COMMAND_BASES:
        return None
    return command


def parse_intercept_command(parts: list[str]) -> ParsedInterceptCommand | None:
    if len(parts) < 2:
        return ParsedInterceptCommand("status")

    action = parts[1].lower()
    if action in ("on", "off", "status"):
        return ParsedInterceptCommand(action)
    return None
