"""JSON editing support for Sender requests: tokens, cursor context, completions and folds.

Pure text logic. The widget lives in `sender_json_editor`; `validate_request`
stays authoritative for what a request may contain.
"""

import json
import math
import re

from noxen.sender import (
    BROADCAST_OPERATIONS, INTENT_OPERATIONS, NAMED_INTENT_FLAGS, OPERATIONS, PROVIDER_OPERATIONS, intent_flag_family,
)

INDENT = "  "
MAX_FORMAT_DEPTH = 256
SUBSCRIPT = str.maketrans("0123456789", "₀₁₂₃₄₅₆₇₈₉")
FOLD_DIGITS = str.maketrans("₀₁₂₃₄₅₆₇₈₉", "0123456789")
BRACKET_PAIRS = {"{": "}", "[": "]"}
NEWLINE = re.compile(r"\r\n|\r|\n")
TOKEN = re.compile(r"""
    (?P<fold>\{⋯[₁-₉][₀-₉]*\}|\[⋯[₁-₉][₀-₉]*\])
  | (?P<string>"(?:[^"\\\r\n]|\\[^\r\n])*"?)
  | (?P<number>-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)
  | (?P<constant>\b(?:true|false|null)\b)
  | (?P<punct>[{}\[\]:,])
  | (?P<word>[A-Za-z_][\w\[\]]*)
""", re.VERBOSE)

TYPES = ("String", "boolean", "byte", "short", "int", "long", "float", "double", "char", "Uri", "Bundle", "Intent",
         "String[]", "boolean[]", "byte[]", "short[]", "int[]", "long[]", "float[]", "double[]", "char[]", "Intent[]")
CONTENT_VALUE_TYPES = ("String", "boolean", "byte", "short", "int", "long", "float", "double", "byte[]")
INTERCEPT_CONTENT_VALUE_TYPES = ("String", "boolean", "int", "long")
TYPE_DEFAULTS = {"String": '"$0"', "char": '"$0"', "Uri": '"$0"', "boolean": "false$0", "long": '"0$0"',
                 "float": "0.0$0", "double": "0.0$0", "Bundle": "{$0}", "Intent": "{$0}"}
INTENT_SNIPPET = (
    f'{{\n{INDENT}"component": ${{null}},\n{INDENT}"action": null,\n{INDENT}"data": null,\n'
    f'{INDENT}"flags": [],\n{INDENT}"categories": [],\n{INDENT}"extras": {{}}\n}}'
)
CLIP_ITEM_SNIPPET = '{"text": "$0"}'
TEXT, NUMBER, LIST, BLOCK = '"$0"', "$0", "[$0]", f"{{\n{INDENT}$0\n}}"
KEYS = {
    "intent": {"component": TEXT, "package": TEXT, "action": TEXT, "data": TEXT, "mimeType": TEXT, "flags": '["$0"]',
               "categories": LIST, "extras": BLOCK, "selector": INTENT_SNIPPET,
               "clipData": (f'{{\n{INDENT}"label": null,\n{INDENT}"mimeTypes": ["text/plain"],\n'
                            f'{INDENT}"items": [\n{INDENT * 2}{CLIP_ITEM_SNIPPET}\n{INDENT}]\n}}')},
    "clip": {"label": TEXT, "mimeTypes": '["$0"]', "items": f'[\n{INDENT}{CLIP_ITEM_SNIPPET}\n]'},
    "item": {"text": TEXT, "htmlText": TEXT, "uri": TEXT, "intent": INTENT_SNIPPET},
    "entry": {"type": TEXT, "value": NUMBER},
}
PROVIDER_KEYS = {
    "query": ("uri", "projection", "selection", "selectionArgs", "sortOrder", "maxRows", "maxBytes"),
    "getType": ("uri",), "insert": ("uri", "values"), "update": ("uri", "selection", "selectionArgs", "values"),
    "delete": ("uri", "selection", "selectionArgs"), "call": ("uri", "method", "arg", "extras"),
    "openFileDescriptor": ("uri", "maxBytes"),
}
REQUEST_SNIPPETS = {"operation": TEXT, "intent": INTENT_SNIPPET, "receiverPermission": TEXT, "uri": '"content://$0"',
                    "projection": LIST, "selection": TEXT, "selectionArgs": LIST, "sortOrder": TEXT,
                    "values": BLOCK, "method": TEXT, "arg": TEXT, "extras": BLOCK, "maxRows": "100$0",
                    "maxBytes": "65536$0"}
PROVIDER_SNIPPETS = {
    **REQUEST_SNIPPETS, "authority": TEXT, "mode": TEXT, "mimeType": TEXT,
    "queryArguments": BLOCK,
}

# Fields to fill in when selecting the operation of a new request.
NEW_INTENT_FIELDS = (
    f',\n"intent": {{\n{INDENT}"component": ${{null}},\n{INDENT}"package": null,\n'
    f'{INDENT}"action": null,\n{INDENT}"data": null,\n{INDENT}"mimeType": null,\n'
    f'{INDENT}"flags": [],\n{INDENT}"categories": [],\n{INDENT}"extras": null\n}}'
)
PROVIDER_URI = ',\n"uri": "content://$0"'
SELECTION_FIELDS = ',\n"selection": null,\n"selectionArgs": null'
CONTENT_VALUES_FIELD = ',\n"values": {}'

OPERATION_SKELETONS = {
    **dict.fromkeys(INTENT_OPERATIONS, NEW_INTENT_FIELDS),
    "startActivity": NEW_INTENT_FIELDS.replace('"flags": []', '"flags": ["FLAG_ACTIVITY_NEW_TASK"]'),
    **dict.fromkeys(BROADCAST_OPERATIONS, NEW_INTENT_FIELDS + ',\n"receiverPermission": null'),
    "query": PROVIDER_URI + ',\n"projection": null' + SELECTION_FIELDS + ',\n"sortOrder": null',
    "getType": PROVIDER_URI,
    "insert": PROVIDER_URI + CONTENT_VALUES_FIELD,
    "update": PROVIDER_URI + SELECTION_FIELDS + CONTENT_VALUES_FIELD,
    "delete": PROVIDER_URI + SELECTION_FIELDS,
    "call": PROVIDER_URI + ',\n"method": "",\n"arg": null,\n"extras": null',
    "openFileDescriptor": PROVIDER_URI,
}


def format_request(request):
    if isinstance(request, dict) and request.get("operation") in PROVIDER_KEYS and "hook" not in request:
        from noxen.provider_fields import ordered_provider_request
        request = ordered_provider_request(request)
    return json.dumps(request, indent=INDENT, ensure_ascii=False)


def same_payload(left, right):
    """Compare JSON values independent of key order, keeping numeric and boolean types distinct."""
    return json.dumps(left, sort_keys=True) == json.dumps(right, sort_keys=True)


def same_document(left, right):
    if left == right:
        return True
    try:
        return same_payload(parse(left), parse(right))
    except ValueError:
        return False


# ---------------------------------------------------------------- tokens

def line_start(text, offset):
    return max(text.rfind("\n", 0, offset), text.rfind("\r", 0, offset)) + 1


def tokens(text):
    """Yield (kind, start, end, text). Strings before a colon are keys."""
    found = [(match.lastgroup, match.start(), match.end(), match.group()) for match in TOKEN.finditer(text)]
    for index, (kind, start, end, value) in enumerate(found):
        if kind == "string" and index + 1 < len(found) and found[index + 1][3] == ":":
            kind = "key"
        yield kind, start, end, value


def highlights(text):
    """Per line, (start byte, end byte, name) spans in the form TextArea draws."""
    starts = [0]
    for match in NEWLINE.finditer(text):
        starts.append(match.end())
    result, line = {}, 0
    for kind, start, end, _ in tokens(text):
        while line + 1 < len(starts) and starts[line + 1] <= start:
            line += 1
        prefix = text[starts[line]:start]
        begin = len(prefix.encode("utf-8"))
        result.setdefault(line, []).append((begin, begin + len(text[start:end].encode("utf-8")), "json." + kind))
    return result


# ---------------------------------------------------------------- context

class Frame:
    def __init__(self, bracket, start):
        self.bracket, self.start = bracket, start
        self.key = None            # Key whose value is being written.
        self.state = "key" if bracket == "{" else "value"
        self.fields = {}           # Keys seen so far; text values are kept for `type` and `operation`.
        self.values = set()        # String members already written in this array.
        self.last_end = start + 1  # Where a missing comma would go.


def _scan(text):
    frames = []
    for kind, start, end, value in tokens(text):
        top = frames[-1] if frames else None
        if value in ("{", "["):
            frames.append(Frame(value, start))
            continue
        if value in ("}", "]"):
            if frames:
                frames.pop()
            if frames:
                frames[-1].state, frames[-1].last_end = "after", end
            continue
        if top is None:
            continue
        if value == ":":
            top.state = "value"
        elif value == ",":
            top.state = "key" if top.bracket == "{" else "value"
        elif top.bracket == "{" and top.state in ("key", "after") and kind in ("string", "key"):
            top.key = _plain(value)
            top.fields.setdefault(top.key, None)
            top.state, top.last_end = "colon", end
        else:
            if top.bracket == "{" and top.key is not None and kind == "string":
                top.fields[top.key] = _plain(value)
            elif top.bracket == "[" and kind == "string":
                top.values.add(_plain(value))
            top.state, top.last_end = "after", end
    return frames


def _plain(literal):
    try:
        return json.loads(literal if literal.endswith('"') and len(literal) > 1 else literal + '"')
    except ValueError:
        return literal.strip('"')


def _following_fields(suffix):
    """Find sibling keys after the cursor, stopping at the end of the object."""
    depth, candidate = 0, None
    fields = set()
    for kind, _, _, value in tokens(suffix):
        if value in ("}", "]"):
            if depth == 0:
                break
            depth -= 1
        elif value in ("{", "["):
            depth += 1
        elif depth == 0 and kind in ("string", "key"):
            candidate = value
            continue
        elif depth == 0 and value == ":" and candidate is not None:
            fields.add(_plain(candidate))
        candidate = None
    return fields


def _kind(frames, root="request"):
    """What the innermost object describes: request, intent, bundle, entry, clip or item."""
    kind = None
    for index, frame in enumerate(frames):
        parent = frames[index - 1] if index else None
        if frame.bracket == "[":
            if kind == "cursor" and parent.key == "rows":
                kind = "cursorRows"
                continue
            if kind == "cursorRows":
                kind = "cursorRow"
                continue
            kind = {"clip:items": "items", "entry:value": "elements", "intent:flags": "flags"}.get(
                f"{kind}:{parent.key if parent else ''}")
            if kind == "elements" and (parent.fields.get("type") or "") != "Intent[]":
                kind = None
            continue
        if parent is None:
            kind = root
        elif kind in ("items", "elements"):
            kind = "item" if kind == "items" else "intent"
        elif kind == "cursorRow":
            kind = "cursorCell"
        elif kind in ("bundle", "contentValues"):
            kind = "entry" if kind == "bundle" else "contentValue"
        elif kind == "entry" and parent.key == "value":
            kind = {"Intent": "intent", "Bundle": "bundle"}.get(parent.fields.get("type"))
        elif parent.key in ("intent", "selector") and kind in ("request", "intent", "item"):
            kind = "intent"
        elif parent.key == "values" and kind in ("request", "provider"):
            kind = "contentValues"
        elif parent.key == "extras" and kind in ("request", "intent", "provider"):
            kind = "bundle"
        elif parent.key == "queryArguments" and kind == "provider":
            kind = "queryArguments"
        elif parent.key == "clipData" and kind == "intent":
            kind = "clip"
        else:
            kind = None
    return kind


def _flag_names(operation, root_intent):
    """Put the relevant family first without hiding aliases or other known names."""
    family = intent_flag_family(operation) if root_intent else None
    return sorted(NAMED_INTENT_FLAGS, key=lambda name: (
        not (family == "FLAG_ACTIVITY_" and name == "FLAG_ACTIVITY_NEW_TASK"),
        not (family and name.startswith(family)), not name.startswith("FLAG_GRANT_"), name))


def context(text, offset, root="request", operation=None):
    """Describe the cursor: what is being typed, where it starts, and which names fit there."""
    before = text[:offset]
    last = None
    for last in tokens(before):
        pass
    if last is not None and last[0] == "string" and last[2] == offset and \
            (len(last[3]) == 1 or not re.search(r'(?<!\\)(?:\\\\)*"$', last[3])):
        word = last[3]  # Inside an open string: all of it is the word, spaces included.
    else:
        match = re.search(r"[A-Za-z_][\w\[\]]*$", before)
        word = match.group() if match else ""
    start = offset - len(word)
    frames = _scan(text[:start])
    top = frames[-1] if frames else None
    result = {"prefix": word.lstrip('"'), "start": start, "quoted": word.startswith('"'), "options": [],
              "comma_at": None, "trailing_comma": False, "position": None}
    if top is None:
        return result
    outer_intent_depth = 2 if root == "request" else 1
    kind = _kind(frames, root)
    intercept_provider = root == "provider"
    content_types = INTERCEPT_CONTENT_VALUE_TYPES if intercept_provider else CONTENT_VALUE_TYPES
    root = frames[0].fields
    if top.bracket == "{" and top.state in ("key", "after"):
        result["position"] = "key"
        suffix = text[offset:]
        if word:
            token = next(tokens(text[start:]), None)
            if token is not None and token[1] == 0:
                suffix = text[start + token[2]:]
            if suffix.lstrip().startswith(":"):
                return result  # A key with its own value already exists here.
        following = _following_fields(suffix)
        result["trailing_comma"] = bool(following) and not suffix.lstrip().startswith(",")
        if top.state == "after":
            result["comma_at"] = top.last_end
        if kind == "request":
            operation = root.get("operation")
            if operation in BROADCAST_OPERATIONS:
                names = ("operation", "intent", "receiverPermission")
            elif operation in INTENT_OPERATIONS:
                names = ("operation", "intent")
            elif operation in PROVIDER_OPERATIONS:
                names = ("operation", *PROVIDER_KEYS[operation])
            else:
                names = tuple(name for name in REQUEST_SNIPPETS if name != "receiverPermission")
            options = [(name, f'"{name}": {REQUEST_SNIPPETS[name]}') for name in names]
        elif kind == "provider":
            names = PROVIDER_KEYS.get(operation, ("uri",))
            names = [name for name in names if name not in ("maxRows", "maxBytes", "extras")]
            options = [(name, f'"{name}": {PROVIDER_SNIPPETS[name]}') for name in names]
        elif kind == "queryArguments":
            options = [(name, f'"{name}": {REQUEST_SNIPPETS[name]}')
                       for name in ("selection", "selectionArgs", "sortOrder")]
        elif kind == "providerResponse":
            options = [("value", '"value": null$0')]
        elif kind == "cursor":
            options = [("columns", '"columns": [$0]'), ("rows", '"rows": [$0]')]
        elif kind == "cursorCell":
            options = [("type", '"type": "$0"'), ("value", '"value": null$0')]
        elif kind in ("bundle", "contentValues"):
            # Quoted keys are user-defined names, including after inserting a typed snippet.
            if result["quoted"]:
                return result
            names = TYPES if kind == "bundle" else content_types
            options = [(name, f'"$0": {{"type": "{name}", "value": {_entry_value(name)}}}') for name in names]
        elif kind == "contentValue":
            options = [("type", '"type": "$0"'),
                       ("value", f'"value": {_entry_value(top.fields.get("type"))}$0')]
        else:
            options = [(name, f'"{name}": {snippet}') for name, snippet in KEYS.get(kind, {}).items()]
        result["options"] = [(name, snippet) for name, snippet in options
                             if kind in ("bundle", "contentValues") or
                             (name not in top.fields and name not in following)]
    elif top.state == "value":
        result["position"] = "value"
        # Text already inside quotes is free input unless this is an enum.
        enum_field = ((top.key == "operation" and kind == "request") or
                      (top.key == "type" and kind in ("entry", "contentValue", "cursorCell")) or
                      kind == "flags" or (kind == "intent" and top.key == "flags"))
        if result["quoted"] and not enum_field:
            return result
        names = ()
        if top.bracket == "{" and top.key == "operation" and kind == "request":
            names = OPERATIONS
        elif top.bracket == "{" and top.key == "type" and kind == "entry":
            names = TYPES
        elif top.bracket == "{" and top.key == "type" and kind == "contentValue":
            names = content_types
        elif kind == "providerResponse" and top.key == "value":
            result["options"] = [("String", '"$0"'), ("null", "null$0")]
            return result
        elif kind == "cursorCell" and top.key == "type":
            names = ("null", "string", "integer", "float")
        elif kind == "cursorCell" and top.key == "value":
            choices = {"null": [("null", "null$0")], "string": [("string", '"$0"')],
                       "integer": [("integer", '"0$0"')], "float": [("float", "0.0$0")]}
            result["options"] = choices.get(top.fields.get("type"), [])
            return result
        elif top.bracket == "{" and top.key == "value" and kind == "contentValue":
            entry_type = top.fields.get("type")
            snippets = {"String": [("String", '"$0"'), ("null", "null$0")],
                        "boolean": [("true", "true$0"), ("false", "false$0")],
                        "long": [("long", '"0$0"')], "byte[]": [("byte[]", "[]$0")]}
            options = snippets.get(entry_type, [("number", "0$0")] if entry_type in content_types else [])
            result["options"] = options
            return result
        elif top.bracket == "{" and top.key == "value" and kind == "entry":
            entry_type = top.fields.get("type")
            if entry_type == "boolean":
                result["options"] = [(name, name + "$0") for name in ("true", "false")]
            elif entry_type in TYPES:
                result["options"] = [(entry_type, _entry_value(entry_type) + "$0")]
                if entry_type in ("String", "Uri", "Bundle", "Intent"):
                    result["options"].append(("null", "null$0"))
            return result
        elif kind == "flags" or (kind == "intent" and top.key == "flags"):
            in_array = kind == "flags"
            names = _flag_names(root.get("operation") or operation, len(frames) == outer_intent_depth + in_array)
            result["flag_choices"] = True
            result["options"] = [
                (name, f'"{name}"$0' if in_array else f'["{name}"$0]')
                for name in names if name not in top.values
            ]
            return result
        # Only an empty request receives the operation template.
        skeleton = names is OPERATIONS and not set(root) - {"operation"} and re.fullmatch(
            r'"?[ \t]*(?:\r\n|\r|\n)\s*\}\s*', text[offset:])
        result["options"] = [(name, f'"{name}"' + (OPERATION_SKELETONS[name] if skeleton else "$0")) for name in names]
        if not names and top.bracket == "{":
            if kind in ("request", "provider", "queryArguments"):
                snippet = PROVIDER_SNIPPETS.get(top.key)
                if snippet:
                    result["options"] = [(top.key, snippet)]
            elif kind in KEYS and top.key in KEYS[kind]:
                result["options"] = [(top.key, KEYS[kind][top.key])]
    return result


def _entry_value(kind):
    """Inside an entry snippet the cursor goes to the key, so the value is only a valid default."""
    if kind.endswith("[]"):
        return "[]"
    return TYPE_DEFAULTS.get(kind, "0$0").replace("$0", "")


def completions(text, offset, always=False, root="request", operation=None):
    """Matching (label, snippet) pairs, best first. Empty unless something was typed or `always`.

    `root` is what the whole document is: a Sender "request", or an "intent" on its own.
    """
    found = context(text, offset, root, operation)
    prefix = found["prefix"].casefold()
    if not prefix and not always and not (
        found.get("flag_choices") and (found["quoted"] or text[:offset].rstrip().endswith(("[", ",")))
    ):
        return found, []
    exact = [option for option in found["options"] if option[0].startswith(found["prefix"])]
    starts = [option for option in found["options"] if option[0].casefold().startswith(prefix) and option not in exact]
    contains = [option for option in found["options"]
                if prefix in option[0].casefold() and option not in exact and option not in starts]
    matches = exact + starts + contains
    if (len(matches) == 1 and matches[0][0] == found["prefix"] and found["position"] == "value"
            and not found.get("flag_choices")):
        return found, []  # Already written in full.
    return found, matches


def apply_completion(text, offset, found, snippet):
    """Insert `snippet` over the typed word. Returns (text, cursor offset, selected length).

    `$0` marks where the cursor goes; `${text}` leaves `text` selected so typing replaces it.
    """
    start_of_line = line_start(text, found["start"])
    indent = re.match(r"[ \t]*", text[start_of_line:]).group()
    end = offset
    if found["quoted"]:
        start = found["start"]
        if text[end:end + 1] == '"':
            end += 1  # The closing quote typed by auto-pairing.
    else:
        start = found["start"]
    body = snippet.replace("\n", "\n" + indent)
    selected = 0
    if placeholder := re.search(r"\$\{([^}]*)\}", body):
        cursor, selected = placeholder.start(), len(placeholder.group(1))
        body = body[:cursor] + placeholder.group(1) + body[placeholder.end():]
    else:
        cursor = body.find("$0")
    body = body.replace("$0", "")
    if found.get("trailing_comma"):
        body += ","
    head = text[:start]
    comma = found.get("comma_at")
    if comma is not None and comma <= len(head):
        head = head[:comma] + "," + head[comma:]
        start += 1
    return head + body + text[end:], start + (cursor if cursor >= 0 else len(body)), selected


# ---------------------------------------------------------------- folding

def _pairs(text):
    """(open, close) offsets of every bracket pair, innermost last for a given position."""
    stack, pairs = [], []
    for _, start, end, value in tokens(text):
        if value in BRACKET_PAIRS:
            stack.append(start)
        elif value in ("}", "]") and stack:
            if BRACKET_PAIRS[text[stack[-1]]] == value:
                pairs.append((stack.pop(), end))
            else:
                stack.clear()
    return pairs


def toggle_fold(text, offset, folds):
    """Unfold the marker on the cursor line, or fold the smallest multi-line block around the cursor.

    `folds` keeps hidden text for both current markers and markers in undo history.
    Returns (text, cursor offset), or None when there is nothing to do.
    """
    start_of_line = line_start(text, offset)
    newline = NEWLINE.search(text, offset)
    end_of_line = newline.start() if newline else len(text)
    markers = [match for match in TOKEN.finditer(text) if match.lastgroup == "fold"]
    on_line = [match for match in markers if start_of_line <= match.start() < end_of_line]
    if on_line:
        marker = min(on_line, key=lambda match: max(match.start() - offset, offset - match.end() + 1, 0))
        hidden = _fold_text(marker, folds)
        if hidden is None:
            return None
        return text[:marker.start()] + hidden + text[marker.end():], marker.start() + 1
    blocks = [(start, end) for start, end in _pairs(text)
              if NEWLINE.search(text, start, end) and text[:start].strip()]
    # A block that opens on this line is the one meant; otherwise the smallest one around the cursor.
    opening = [pair for pair in blocks if start_of_line <= pair[0] < end_of_line]
    around = [pair for pair in blocks if pair[0] <= offset <= pair[1]]
    if not opening and not around:
        return None
    start, end = min(opening, key=lambda pair: pair[0]) if opening else max(around, key=lambda pair: pair[0])
    hidden = text[start:end]
    number = next((key for key, value in folds.items() if value == hidden), None)
    if number is None:
        # A pasted marker without a known value must not acquire a new meaning.
        written = {_fold_number(match) for match in markers}
        number = max(folds, default=0) + 1
        while number in written:
            number += 1
        folds[number] = hidden
    marker = f"{text[start]}⋯{str(number).translate(SUBSCRIPT)}{BRACKET_PAIRS[text[start]]}"
    return text[:start] + marker + text[end:], start


def _fold_number(match):
    # IDs are local to one editor document. Refuse oversized pasted IDs before int().
    if match.end() - match.start() > 12:  # Nine digits plus the brackets and ellipsis.
        return None
    return int(match.group()[2:-1].translate(FOLD_DIGITS))


def _fold_text(match, folds):
    hidden = folds.get(_fold_number(match))
    marker = match.group()
    if hidden and hidden.startswith(marker[0]) and hidden.endswith(marker[-1]):
        return hidden
    return None


def expand(text, folds, _open=()):
    """The full text behind every fold marker, nested ones included."""
    if not folds:
        return text

    def restore(match):
        if match.lastgroup != "fold":
            return match.group()
        number = _fold_number(match)
        hidden = _fold_text(match, folds)
        if hidden is None or number in _open:
            return match.group()
        return expand(hidden, folds, (*_open, number))
    return TOKEN.sub(restore, text)


def _trailing_commas(lexemes):
    """Positions of commas between an existing value and a closing bracket."""
    for before, comma, after in zip(lexemes, lexemes[1:], lexemes[2:]):
        if comma[3] == "," and after[3] in ("}", "]") and (
                before[0] in ("string", "number", "constant") or before[3] in ("}", "]")):
            yield comma[1]


def parse(text, folds=None):
    """Read the editor text as a request object. A trailing comma before a closer is forgiven."""
    full = expand(text, folds or {})
    rebuilt, position = [], 0
    for comma in _trailing_commas(list(tokens(full))):
        rebuilt.extend((full[position:comma], " "))
        position = comma + 1
    rebuilt.append(full[position:])
    def unique_fields(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"Duplicate JSON field: {key!r}")
            result[key] = value
        return result

    def finite_float(literal):
        value = float(literal)
        if not math.isfinite(value):
            raise ValueError("JSON numbers must be finite")
        return value

    try:
        value = json.loads("".join(rebuilt), object_pairs_hook=unique_fields,
                           parse_float=finite_float, parse_constant=finite_float)
    except json.JSONDecodeError as error:
        raise ValueError(f"Line {error.lineno}, column {error.colno}: {error.msg}") from None
    except RecursionError:
        raise ValueError("JSON is nested too deeply") from None
    if not isinstance(value, dict):
        raise ValueError("A request is a JSON object: { ... }")
    return value


def pretty_json(text, offset):
    """Format validated editor JSON, keeping field order and literal spelling."""
    parse(text)
    lexemes = list(tokens(text))
    trailing_commas = set(_trailing_commas(lexemes))
    parts, depth, length, cursor = [], 0, 0, None
    previous = None
    for _, start, end, value in lexemes:
        if start in trailing_commas:
            continue  # The editor accepts trailing commas. Emit standard JSON.
        if value in ("}", "]"):
            depth -= 1
        prefix = ""
        if previous == ":":
            prefix = " "
        elif previous == "," or (previous in ("{", "[") and value not in ("}", "]")):
            prefix = "\n" + INDENT * depth
        elif value in ("}", "]") and previous not in ("{", "["):
            prefix = "\n" + INDENT * depth
        length += len(prefix)
        if cursor is None and offset <= end:
            cursor = length + max(0, offset - start)
        parts.extend((prefix, value))
        length += len(value)
        if value in ("{", "["):
            depth += 1
            if depth > MAX_FORMAT_DEPTH:
                raise ValueError(f"Cannot indent JSON beyond {MAX_FORMAT_DEPTH} levels")
        previous = value
    return "".join(parts), length if cursor is None else cursor
