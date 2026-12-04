"""A JSON editor for Sender requests: colours, auto-pairing, completion and folding."""

import re

from rich.style import Style
from rich.text import Text
from textual import events
from textual.binding import Binding
from textual.containers import Vertical
from textual.document._document import Document, EditResult
from textual.strip import Strip
from textual.widgets import Label, OptionList, RichLog, TextArea
from textual.widgets.option_list import Option
from textual.widgets.text_area import Selection, TextAreaTheme

from noxen import sender_json
from noxen.json_wrap import JsonDocumentNavigator, JsonWrappedDocument, JsonWrappedText

PAIRS = {"{": "}", "[": "]", '"': '"'}
EXTRA_LINE_BREAKS = re.compile(r"[\v\f\x1c-\x1e\x85\u2028\u2029]")
PALETTES = {
    True: {"key": "#7fd6c2", "string": "#e7be42", "number": "#c9a0ff", "constant": "#ff9d7a",
           "punct": "#8a918e", "fold": "#0e1412 on #7fd6c2", "word": "#e8efec"},
    False: {"key": "#00756a", "string": "#8a5a00", "number": "#6b3fb3", "constant": "#b5411b",
            "punct": "#6d7471", "fold": "#ffffff on #00756a", "word": "#1c2321"},
}


def json_text(text, dark=True):
    """Read-only JSON in the editor's colours, for panels that only show it."""
    result = JsonWrappedText(text, overflow="fold", no_wrap=False)
    for kind, start, end, _ in sender_json.tokens(text):
        result.stylize(PALETTES[dark][kind], start, end)
    return result


class JsonDetailLog(RichLog):
    """Reflow a JSON detail when its pane changes size."""

    _json_detail: Text | None = None
    _json_width = 0

    def clear(self):
        self._json_detail = None
        self._json_width = 0
        self.wrap = False
        return super().clear()

    def set_detail(self, detail: Text, *, wrap_json: bool):
        self.clear()
        if wrap_json:
            self._json_detail = detail
            self.wrap = True
            self._reflow_json()
        else:
            self.write(detail)

    def on_resize(self):
        if self._json_detail is not None:
            self.call_after_refresh(self._reflow_json)

    def _reflow_json(self):
        if self._json_detail is None or not self.content_size.width:
            return
        width = max(1, self.content_size.width - self.scrollbar_size_vertical)
        if width == self._json_width:
            return
        self._json_width = width
        y = self.scroll_offset.y
        super().clear()
        self.write(self._json_detail, width=width)
        self.scroll_to(x=0, y=y, animate=False)


class CompletionList(OptionList):
    """Suggestions under the cursor. The editor keeps the focus and drives the highlight."""

    can_focus = False


class JsonDocument(Document):
    """Keep characters that Python's splitlines treats as extra line boundaries."""

    def __init__(self, text):
        super().__init__(text)
        if EXTRA_LINE_BREAKS.search(text):
            self.lines[:] = sender_json.NEWLINE.split(text)

    def replace_range(self, start, end, text):
        if not EXTRA_LINE_BREAKS.search(text):
            return super().replace_range(start, end, text)

        top, bottom = sorted((start, end))
        top_row, top_column = top
        bottom_row, bottom_column = bottom
        replaced = self.get_text_range(top, bottom)
        lines = self.lines
        prefix = lines[top_row][:top_column] if top_row < len(lines) else ""
        suffix = lines[bottom_row][bottom_column:] if bottom_row < len(lines) else ""
        inserted = sender_json.NEWLINE.split(text)
        inserted[0] = prefix + inserted[0]
        destination = (top_row + len(inserted) - 1, len(inserted[-1]))
        inserted[-1] += suffix
        lines[top_row:bottom_row + 1] = inserted
        return EditResult(destination, replaced)


class JsonArea(TextArea):
    BINDINGS = [
        Binding("ctrl+@", "suggest", "Suggest", show=False, priority=True),
        Binding("ctrl+space", "suggest", "Suggest", priority=True),
        Binding("ctrl+o", "fold", "Fold", priority=True),
        Binding("ctrl+n", "unfold_all", "Unfold all", priority=True),
        Binding("alt+f", "format_json", "Format JSON", priority=True),
    ]

    def __init__(self, root="request", escape_leaves=True, **kwargs):
        super().__init__("", soft_wrap=True, show_line_numbers=True, tab_behavior="indent", **kwargs)
        self.root = root  # What the document is: a Sender "request", or an "intent".
        self.operation = None  # Optional outer Intent context for Intercept suggestions.
        # Escape moves focus out of the editor, or is left to the app (Intercept cancels the edit with it).
        self.escape_leaves = escape_leaves
        self.indent_width = len(sender_json.INDENT)
        self.folds = {}
        self._found = None
        self._matches = []

    def on_mount(self):
        for dark, colours in PALETTES.items():
            self.register_theme(TextAreaTheme(
                name=f"noxen_json_{'dark' if dark else 'light'}",
                syntax_styles={"json." + name: Style.parse(colour) for name, colour in colours.items()}))
        self.use_palette()
        self.watch(self.app, "theme", lambda *_: self.use_palette(), init=False)

    def use_palette(self):
        self.theme = "noxen_json_light" if "light" in str(self.app.theme) else "noxen_json_dark"

    def _build_highlight_map(self):
        """Colour JSON without a grammar package: the tokens come from `sender_json`."""
        self._line_cache.clear()
        self._highlights.clear()
        for line, spans in sender_json.highlights(self.text).items():
            self._highlights[line].extend(spans)

    def _set_document(self, text, language):
        if language:
            super()._set_document(text, language)
            return
        self._highlight_query = None
        self.document = JsonDocument(text)
        self.wrapped_document = JsonWrappedDocument(self.document, tab_width=self.indent_width)
        self.navigator = JsonDocumentNavigator(self.wrapped_document)
        self._build_highlight_map()
        self.move_cursor((0, 0))
        self._rewrap_and_refresh_virtual_size()

    def _render_line(self, y):
        strip = super()._render_line(y)
        wrapped = self.wrapped_document
        visual_row = y + self.scroll_offset.y
        if not isinstance(wrapped, JsonWrappedDocument) or visual_row >= wrapped.height:
            return strip
        row, section = wrapped._offset_to_line_info[visual_row]
        indent = wrapped.continuation_indent(row, section)
        if not indent:
            return strip
        gutter = self.gutter_width
        style = self._theme.base_style if self._theme else self.rich_style
        if row == self.cursor_location[0] and self.highlight_cursor_line and self._theme:
            style = self._theme.cursor_line_style or style
        return Strip.join((
            strip.crop(0, gutter),
            Strip.blank(indent, style),
            strip.crop(gutter, strip.cell_length - indent),
        ))

    # ------------------------------------------------------------ text

    def load(self, text, folds=None):
        self.folds = dict(folds or {})
        self.load_text(text)
        self.close_completions()

    def full_text(self):
        return sender_json.expand(self.text, self.folds)

    def has_folded_text(self):
        return bool(self.folds) and self.full_text() != self.text

    def offset(self):
        row, column = self.cursor_location
        return sum(len(line) for line in self.document.lines[:row]) + row * len(self.document.newline) + column

    def location(self, offset, text=None):
        before = (self.text if text is None else text)[:offset]
        lines = sender_json.NEWLINE.split(before)
        return len(lines) - 1, len(lines[-1])

    def set_text(self, text, offset):
        """Replace the document as one undoable edit and put the cursor at `offset`."""
        self.replace(text, (0, 0), self.document.end)
        self.move_cursor(self.location(offset, text))

    # ------------------------------------------------------------ completion

    @property
    def popup(self):
        return self.parent.query_one(CompletionList)

    def close_completions(self):
        self._matches = []
        if self.parent is not None and self.parent.query(CompletionList):
            self.popup.display = False

    def show_completions(self, always=False):
        if self.read_only:
            return
        self._found, self._matches = sender_json.completions(self.text, self.offset(), always, self.root, self.operation)
        popup = self.popup
        if not self._matches:
            popup.display = False
            return
        flag_choices = self._found.get("flag_choices")
        popup.clear_options()
        options = self._matches if flag_choices else self._matches[:40]
        popup.add_options([Option(Text(label)) for label, _ in options])
        popup.highlighted = 0
        self._position_completions()
        popup.display = True

    def on_resize(self):
        if self.has_focus:
            self.call_after_refresh(self._sync_wrapped_cursor)

    def _sync_wrapped_cursor(self):
        if not self.is_attached or not self.has_focus:
            return
        self.scroll_cursor_visible()
        self.record_cursor_width()
        self._position_completions()

    def _position_completions(self):
        if not self._matches or not self.is_attached:
            return
        popup = self.popup
        flag_choices = self._found.get("flag_choices")
        max_width = min(self.parent.region.width, 64 if flag_choices else 40)
        options = self._matches if flag_choices else self._matches[:40]
        width = min(max_width, max(len(label) for label, _ in options) + 4)
        height = min(8, len(self._matches)) + 2
        origin = self.parent.region.offset
        cursor = self.cursor_screen_offset
        start = self.location(self.offset() - len(self._found["prefix"]))
        start_cell = self.wrapped_document.location_to_offset(start)
        cursor_cell = self.wrapped_document.location_to_offset(self.cursor_location)
        prefix_width = cursor_cell.x - start_cell.x if start_cell.y == cursor_cell.y else 0
        x = max(0, min(cursor.x - origin.x - prefix_width, self.parent.region.width - width))
        y = cursor.y - origin.y + 1
        if y + height > self.parent.region.height:  # No room below: open above the line.
            y = max(0, cursor.y - origin.y - height)
        popup.styles.width, popup.styles.height = width, height
        popup.styles.offset = (x, y)

    def accept_completion(self, index=None):
        popup = self.popup
        index = popup.highlighted if index is None else index
        if not self._matches or index is None:
            return
        text, offset, selected = sender_json.apply_completion(
            self.text, self.offset(), self._found, self._matches[index][1])
        self.close_completions()
        self.set_text(text, offset)
        if selected:
            self.selection = Selection(self.location(offset, text), self.location(offset + selected, text))
        # A snippet that ends inside a value may itself offer names (operation, type).
        self.call_after_refresh(self.show_completions, True if text[offset - 1:offset] == '"' and
                                self._value_has_choices() else False)

    def _value_has_choices(self):
        found, matches = sender_json.completions(self.text, self.offset(), True, self.root, self.operation)
        return found["position"] == "value" and found["quoted"] and bool(matches)

    def action_suggest(self):
        self.show_completions(always=True)

    def check_action(self, action, parameters):
        if action == "format_json":
            return self.root == "request"
        return super().check_action(action, parameters)

    def action_format_json(self):
        if self.root != "request" or self.read_only or not self.text.strip():
            return
        try:
            full = self.full_text()
            offset = self.offset()
            if full != self.text:
                offset = len(sender_json.expand(self.text[:offset], self.folds))
            formatted, cursor = sender_json.pretty_json(full, offset)
        except (ValueError, RecursionError) as error:
            reason = "JSON is nested too deeply" if isinstance(error, RecursionError) else str(error)
            self.notify(f"Could not format JSON: {reason}", severity="warning")
            return
        self.replace_fold_view(formatted, cursor)

    # ------------------------------------------------------------ folding

    def replace_fold_view(self, text, offset):
        self.close_completions()
        if sender_json.NEWLINE.sub(self.document.newline, text) == self.text:
            return
        self.history.checkpoint()
        self.set_text(text, offset)
        self.history.checkpoint()

    def action_fold(self):
        if self.read_only:
            return
        result = sender_json.toggle_fold(self.text, self.offset(), self.folds)
        if result is not None:
            self.replace_fold_view(*result)

    def action_unfold_all(self):
        if self.read_only:
            return
        full = self.full_text()
        if full != self.text:
            prefix = sender_json.expand(self.text[:self.offset()], self.folds)
            self.replace_fold_view(full, min(len(prefix), len(full)))

    # ------------------------------------------------------------ keys

    async def _on_key(self, event: events.Key):
        if self.read_only:
            await super()._on_key(event)
            return
        popup_open = bool(self._matches) and self.popup.display
        if popup_open and event.key in ("down", "up", "tab", "enter", "escape"):
            event.stop()
            event.prevent_default()
            popup = self.popup
            if event.key == "escape":
                self.close_completions()
            elif event.key in ("tab", "enter"):
                self.accept_completion()
            else:
                step = 1 if event.key == "down" else -1
                popup.highlighted = (popup.highlighted + step) % popup.option_count
            return
        if event.key == "escape" and not self.escape_leaves:
            return  # Not handled here: the app's binding gets it.
        if self.selection.start == self.selection.end and self._edit_pair(event):
            event.stop()
            event.prevent_default()
        else:
            await super()._on_key(event)
        if event.is_printable or event.key == "backspace":
            self.call_after_refresh(self.show_completions)
        elif event.key not in ("shift", "ctrl"):
            self.close_completions()

    def _edit_pair(self, event):
        """Brackets and quotes come in pairs; Enter keeps the indentation and opens a block."""
        text, offset = self.text, self.offset()
        before, after = text[offset - 1:offset], text[offset:offset + 1]
        line_start = sender_json.line_start(text, offset)
        indent = text[line_start:offset]
        indent = indent[:len(indent) - len(indent.lstrip(" "))]
        char = event.character
        if char in ("}", "]", '"') and after == char and (char != '"' or before != "\\"):
            self.move_cursor(self.location(offset + 1))  # Type over the closer that is already there.
            return True
        if char == "{":
            inner = indent + sender_json.INDENT
            self.set_text(f"{text[:offset]}{{\n{inner}\n{indent}}}{text[offset:]}", offset + 2 + len(inner))
            return True
        if char in ("[", '"'):
            if char == '"' and (after.isalnum() or before.isalnum()):
                return False
            self.set_text(text[:offset] + char + PAIRS[char] + text[offset:], offset + 1)
            return True
        if event.key == "enter":
            inner = indent + (sender_json.INDENT if before in ("{", "[") else "")
            tail = f"\n{indent}" if before in ("{", "[") and after == PAIRS.get(before) else ""
            self.set_text(f"{text[:offset]}\n{inner}{tail}{text[offset:]}", offset + 1 + len(inner))
            return True
        if event.key == "backspace" and before in PAIRS and after == PAIRS[before]:
            self.set_text(text[:offset - 1] + text[offset + 1:], offset - 1)
            return True
        if (event.key == "backspace" and before == " " and not text[line_start:offset].strip()
                and (offset - line_start) % self.indent_width == 0):
            start = offset - self.indent_width
            self.set_text(text[:start] + text[offset:], start)
            return True
        return False

    def on_blur(self):
        self.close_completions()


class JsonRequestEditor(Vertical):
    """The editor with its suggestion list and a one-line status."""

    DEFAULT_CSS = """
    JsonRequestEditor { height: 1fr; }
    JsonRequestEditor > JsonArea { height: 1fr; border: none; padding: 0; background: $background; }
    JsonRequestEditor > CompletionList {
        position: absolute; overlay: screen; display: none;
        border: round $accent; background: $surface; padding: 0;
    }
    JsonRequestEditor > CompletionList > .option-list--option-highlighted { background: $accent 35%; color: $foreground; text-style: bold; }
    JsonRequestEditor > .json_status { height: 1; color: $foreground-muted; }
    JsonRequestEditor > .json_status.error { color: $error; }
    """

    def __init__(self, root="request", escape_leaves=True, *, show_status=True, **kwargs):
        super().__init__(**kwargs)
        self.root, self.escape_leaves = root, escape_leaves
        self.show_status = show_status

    def compose(self):
        yield JsonArea(root=self.root, escape_leaves=self.escape_leaves)
        yield CompletionList()
        if self.show_status:
            yield Label("", classes="json_status", markup=False)

    @property
    def area(self):
        return self.query_one(JsonArea)

    def say(self, message, error=False):
        status = self.query_one(".json_status", Label)
        status.set_class(error, "error")
        status.update(Text(message))

    def on_option_list_option_selected(self, event):
        event.stop()
        self.area.accept_completion(event.option_index)
        self.area.focus()
