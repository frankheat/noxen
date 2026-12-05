"""Application actions, key validation and global keyboard preferences."""

import json
import re
from contextlib import suppress
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from tempfile import NamedTemporaryFile

from textual.binding import Binding
from textual.keys import _character_to_key
from textual.widgets import DataTable, Input, TextArea

from noxen import settings


@dataclass(frozen=True)
class Shortcut:
    id: str
    name: str
    key: str
    contexts: frozenset[str]
    description: str
    # Multiple dispatch actions can represent one user-facing operation.
    actions: tuple[tuple[str, str], ...]
    editor: bool = False
    priority: bool = True


def shortcut(id, name, key, contexts, description, *actions, editor=False, priority=True):
    return Shortcut(id, name, key, frozenset(contexts.split()), description, actions, editor, priority)


SHORTCUTS = (
    shortcut("quit", "Quit", "ctrl+q", "*", "Close noxen. Ctrl+C remains available as a fixed shortcut.", ("quit", "Quit")),
    shortcut("clear", "Clear", "ctrl+l", "history monitor log", "Clear the active History, Monitor events or Log.", ("clear_log", "Clear")),
    shortcut("resize_up", "Resize details up", "alt+up", "history monitor info", "Move the horizontal divider up.", ("resize_panel_up", "▲"), priority=False),
    shortcut("resize_down", "Resize details down", "alt+down", "history monitor info", "Move the horizontal divider down.", ("resize_panel_down", "▼"), priority=False),
    shortcut("resize_left", "Resize Sender left", "alt+left", "sender", "Move the request / result divider left.", ("sender_divider(-1)", "◀"), priority=False),
    shortcut("resize_right", "Resize Sender right", "alt+right", "sender", "Move the request / result divider right.", ("sender_divider(1)", "▶"), priority=False),
    shortcut("refresh", "Refresh app information", "ctrl+g", "info", "Refresh the connected application's information.", ("info_refresh", "Refresh")),
    shortcut("to_sender", "Create Sender request", "ctrl+r", "history monitor info sender", "Send the selection to Sender, or duplicate the current Sender request or viewed run. This does not send it.", ("send_to_sender", "To Sender"), ("duplicate_sender_request", "Duplicate")),
    shortcut("detail_view", "JSON / Details", "ctrl+t", "history intercept", "Switch the capture between JSON and Details.", ("toggle_detail_view", "JSON / Details")),
    shortcut("forward", "Forward", "ctrl+f", "intercept", "Forward the held call, applying the editor's changes when editing.", ("forward_current", "Forward"), ("apply_edit", "Apply & Forward")),
    shortcut("drop", "Drop", "ctrl+d", "intercept", "Drop the current held call.", ("drop_current", "Drop")),
    shortcut("cancel_edit", "Cancel Intercept edit", "escape", "intercept", "Leave Intercept editing without applying changes. Escape still closes menus and dialogs.", ("cancel_edit", "Cancel edit"), priority=False),
    shortcut("suggest", "Suggest", "ctrl+space", "sender intercept editor", "Show suggestions in a focused JSON editor.", ("suggest", "Suggest"), editor=True),
    shortcut("fold", "Fold", "ctrl+o", "sender intercept editor", "Fold or unfold the current JSON structure.", ("fold", "Fold"), editor=True),
    shortcut("unfold", "Unfold all", "ctrl+n", "sender intercept editor", "Expand all folded JSON structures.", ("unfold_all", "Unfold all"), editor=True),
    shortcut("format", "Format JSON", "alt+f", "sender intercept editor", "Format valid JSON without changing its values.", ("format_json", "Format JSON"), editor=True),
)
BY_ID = {item.id: item for item in SHORTCUTS}
DEFAULTS = {item.id: item.key for item in SHORTCUTS}
CONTEXT_ACTIONS = frozenset(action.split("(")[0] for item in SHORTCUTS
                            if not item.editor and item.id != "quit" for action, _ in item.actions)


def bindings(*, editor=False):
    result = [] if editor else [Binding("ctrl+c", "quit", show=False, priority=True)]
    for item in SHORTCUTS:
        if item.editor == editor:
            for index, (action, label) in enumerate(item.actions):
                result.append(Binding(item.key, action, label, priority=item.priority, id=f"{item.id}.{index}"))
    if editor:
        # Keep the visible binding first when both map to the same custom key.
        result.append(Binding("ctrl+@", "suggest", show=False, priority=True, id="suggest_alias"))
    return result


def keymap(overrides):
    """Map every managed binding, including context-dependent variants.

    Textual removes an existing binding when an override takes its key. Supplying
    the complete map preserves both swaps and keys shared by disjoint contexts.
    """
    values = DEFAULTS | overrides
    result = {f"{item.id}.{index}": values[item.id]
              for item in SHORTCUTS for index in range(len(item.actions))}
    result["suggest_alias"] = "ctrl+@" if values["suggest"] == "ctrl+space" else values["suggest"]
    return result


def normalize_key(value):
    if not isinstance(value, str):
        raise ValueError("Enter one key combination.")
    parts = value.strip().lower().split("+")
    aliases = {"control": "ctrl", "option": "alt", "esc": "escape", "return": "enter", "pgup": "pageup", "pgdown": "pagedown"}
    parts = [aliases.get(part.strip(), part.strip()) for part in parts]
    base, modifiers = parts[-1], parts[:-1]
    if len(set(modifiers)) != len(modifiers) or any(m not in ("ctrl", "alt", "shift", "super") for m in modifiers):
        raise ValueError("Use one combination, such as ctrl+r, alt+f or f8.")
    if len(base) == 1:
        base = _character_to_key(base)
    special = {"escape", "enter", "tab", "space", "backspace", "delete", "insert", "home", "end", "pageup", "pagedown", "up", "down", "left", "right"}
    punctuation = {_character_to_key(chr(c)) for c in range(33, 127) if not chr(c).isalnum()}
    if not (re.fullmatch(r"[a-z0-9]|f(?:[1-9]|1[0-9]|2[0-4])", base) or base in special | punctuation):
        raise ValueError("Unknown key. Use Record to read the key received from your terminal.")
    # Textual's terminal parser orders modifiers alphabetically.
    key = "+".join(sorted(modifiers) + [base])
    # Legacy terminals cannot distinguish these combinations reliably.
    return {"ctrl+at": "ctrl+space", "ctrl+i": "tab", "ctrl+m": "enter", "ctrl+j": "enter", "ctrl+h": "backspace", "ctrl+left_square_bracket": "escape"}.get(key, key)


def terminal_key(key):
    """Normalize received keys without losing Shift encoded as an uppercase letter."""
    parts = key.split("+")
    if len(parts) > 1 and len(parts[-1]) == 1 and parts[-1].isascii() and parts[-1].isupper():
        parts[-1] = parts[-1].lower()
        if "shift" not in parts[:-1]:
            parts.insert(0, "shift")
    return normalize_key("+".join(parts))


@lru_cache(maxsize=1)
def reserved_keys():
    result = {"ctrl+c": "Quit / Copy", "tab": "Focus navigation", "shift+tab": "Focus navigation", "escape": "Close menu / dialog", "space": "Activate control"}
    for widget in (TextArea, Input, DataTable):
        for binding in Binding.make_bindings(widget.BINDINGS):
            for key in binding.key.split(","):
                result.setdefault(normalize_key(key), binding.action.split("(")[0].replace("_", " "))
    return result


def validate(overrides):
    unknown = set(overrides) - BY_ID.keys()
    if unknown:
        raise ValueError("Unknown action: " + ", ".join(sorted(unknown)))
    values = DEFAULTS | {id: normalize_key(key) for id, key in overrides.items()}
    reserved = reserved_keys()
    for item in SHORTCUTS:
        key = values[item.id]
        if key != item.key:
            if key in reserved:
                raise ValueError(f"{item.name}: {key} is reserved for {reserved[key]}.")
            base = key.split("+")[-1]
            if not any(modifier in key.split("+")[:-1] for modifier in ("ctrl", "alt", "super")) and not re.fullmatch(r"f\d+", base):
                raise ValueError(f"{item.name}: use a modifier or a function key to preserve typing and navigation.")
        for other in SHORTCUTS:
            if other.id == item.id or values[other.id] != key:
                continue
            shared = item.contexts & other.contexts
            if shared or "*" in item.contexts | other.contexts:
                where = ", ".join(sorted(shared)) or "all screens"
                raise ValueError(f"{key}: {item.name} conflicts with {other.name} ({where}).")
    return {id: key for id, key in values.items() if key != DEFAULTS[id]}


def shortcuts_path():
    return settings.settings_file_path().with_name("shortcuts.json")


def load_shortcuts(path=None):
    path = Path(path) if path is not None else shortcuts_path()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or data.get("version") != 1 or not isinstance(data.get("shortcuts"), dict):
            raise ValueError("Unsupported shortcut configuration.")
        return validate(data["shortcuts"]), None
    except FileNotFoundError:
        return {}, None
    except (OSError, ValueError, TypeError, RecursionError) as error:
        return {}, f"Could not load keyboard shortcuts. Using defaults. {error}"


def save_shortcuts(overrides, path=None):
    overrides = validate(overrides)
    path = Path(path) if path is not None else shortcuts_path()
    path = path.resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as file:
            temporary = Path(file.name)
            json.dump({"version": 1, "shortcuts": overrides}, file, indent=2)
            file.write("\n")
        temporary.replace(path)
    finally:
        if temporary is not None:
            with suppress(OSError):
                temporary.unlink()
