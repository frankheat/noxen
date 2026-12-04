"""Visual continuation lines for JSON, keeping document positions intact."""

from bisect import bisect_right

from rich.cells import cell_len, get_character_cell_size
from rich.containers import Lines
from rich.text import Text
from textual.document._document_navigator import DocumentNavigator
from textual.document._wrapped_document import WrappedDocument
from textual.expand_tabs import get_tab_widths
from textual.geometry import Offset

try:
    from rich.cells import split_graphemes
except ImportError:
    def split_graphemes(text):
        # Older Rich releases expose widths per code point.
        return [(index, index + 1, get_character_cell_size(char))
                for index, char in enumerate(text)], cell_len(text)


def line_wrap(line, width, tab_widths=()):
    """Return break positions and the display indent of subsequent sections."""
    leading = len(line) - len(line.lstrip(" \t"))
    tabs = iter(tab_widths)
    indent = sum(next(tabs) if char == "\t" else 1 for char in line[:leading])
    # A deeply nested line still needs room for its content on narrow terminals.
    indent = min(indent, width // 2)
    if not width:
        return [], 0
    if line.isascii() and line.isprintable():
        return list(range(width, len(line), width - indent)), indent

    positions = []
    cells = 0
    tabs = iter(tab_widths)
    for start, _, size in split_graphemes(line)[0]:
        if line[start] == "\t":
            size = next(tabs)
        if size and cells and cells + size > width:
            positions.append(start)
            cells = indent
        cells += size
    return positions, indent


class JsonWrappedText(Text):
    """Wrap a renderable without adding whitespace to its underlying Text."""

    def copy(self):
        copy = JsonWrappedText(
            self.plain, style=self.style, justify=self.justify, overflow=self.overflow,
            no_wrap=self.no_wrap, end=self.end, tab_size=self.tab_size, spans=self.spans.copy(),
        )
        return copy

    def wrap(self, console, width, *, justify=None, overflow=None, tab_size=8, no_wrap=None):
        if width < 2:
            return super().wrap(console, width, justify=justify, overflow=overflow,
                                tab_size=tab_size, no_wrap=no_wrap)
        lines = Lines()
        for line in self.split("\n", allow_blank=True):
            line.expand_tabs(tab_size)
            breaks, indent = line_wrap(line.plain, width)
            for index, section in enumerate(line.divide(breaks)):
                lines.append(Text.assemble(" " * indent, section) if index and indent else section)
        return lines


class JsonWrappedDocument(WrappedDocument):
    """Supply Textual with visual sections while leaving the source document alone."""

    def wrap(self, width, tab_width=None):
        self._width = width
        if tab_width:
            self._tab_width = tab_width
        self._layout = [self._layout_line(line) for line in self.document.lines]
        self._index_layout()

    def wrap_range(self, start, old_end, new_end):
        top = max(0, min(start[0], old_end[0], new_end[0],
                         len(self._layout) - 1, self.document.line_count - 1))
        old_bottom = max(start[0], old_end[0])
        new_bottom = max(start[0], new_end[0])
        self._layout[top:old_bottom + 1] = [
            self._layout_line(line) for line in self.document.lines[top:new_bottom + 1]
        ]
        self._index_layout()

    @property
    def height(self):
        return len(self._offset_to_line_info)

    def _layout_line(self, line):
        tabs = [width for _, width in get_tab_widths(line, self._tab_width)] if "\t" in line else []
        breaks, indent = line_wrap(line, self._width, tabs)
        return breaks, indent, tabs

    def _index_layout(self):
        self._wrap_offsets = []
        self._tab_width_cache = []
        self._offset_to_line_info = []
        self._line_index_to_offsets = []
        for row, (breaks, _, tabs) in enumerate(self._layout):
            start = len(self._offset_to_line_info)
            count = len(breaks) + 1
            self._wrap_offsets.append(breaks)
            self._tab_width_cache.append(tabs)
            self._offset_to_line_info.extend((row, section) for section in range(count))
            self._line_index_to_offsets.append(list(range(start, start + count)))

    def continuation_indent(self, row, section):
        return self._layout[row][1] if section else 0

    def _section_bounds(self, row, section):
        breaks = self._wrap_offsets[row]
        start = breaks[section - 1] if section else 0
        end = breaks[section] if section < len(breaks) else len(self.document[row])
        return start, end

    def _section_spans(self, row, start, end):
        line = self.document[row]
        tabs = iter(self._tab_width_cache[row][line.count("\t", 0, start):])
        for offset, stop, size in split_graphemes(line[start:end])[0]:
            yield offset, stop, next(tabs) if line[start + offset] == "\t" else size

    def location_to_offset(self, location):
        row, column = location
        section = bisect_right(self._wrap_offsets[row], column)
        start, _ = self._section_bounds(row, section)
        cells = sum(size for _, _, size in self._section_spans(row, start, column))
        return Offset(cells + self.continuation_indent(row, section),
                      self._line_index_to_offsets[row][section])

    def get_target_document_column(self, line_index, x_offset, y_offset):
        last_section = len(self._wrap_offsets[line_index])
        section = y_offset if y_offset >= 0 else last_section
        start, end = self._section_bounds(line_index, section)
        cells = self.continuation_indent(line_index, section)
        last_start = start
        for offset, _, size in self._section_spans(line_index, start, end):
            cells += size
            last_start = start + offset
            if cells > x_offset:
                return last_start
        # The end of an intermediate section belongs to the following display line.
        return end if section == last_section else last_start


class JsonDocumentNavigator(DocumentNavigator):
    """Keep vertical motion at the same display column across continuation indents."""

    def get_location_above(self, location):
        _, y = self._wrapped_document.location_to_offset(location)
        if y == 0:
            return 0, 0
        return self._wrapped_document.offset_to_location(Offset(self.last_x_offset, y - 1))

    def get_location_below(self, location):
        _, y = self._wrapped_document.location_to_offset(location)
        if y + 1 == self._wrapped_document.height:
            return self._document.end
        return self._wrapped_document.offset_to_location(Offset(self.last_x_offset, y + 1))
