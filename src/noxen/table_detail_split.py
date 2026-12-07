"""Keep a table and its details visible as the space around them changes."""

from textual.containers import Vertical


class TableDetailSplit(Vertical):
    DEFAULT_CSS = "TableDetailSplit { height: 1fr; }"

    def __init__(self, *, resize_table=False, preferred_height=None, **kwargs):
        super().__init__(**kwargs)
        self.resize_table = resize_table
        self.preferred_height = preferred_height

    def on_mount(self):
        table, _separator, detail = self.children
        table_minimum, detail_minimum, chrome = self._height_requirements(table, detail)
        self.styles.min_height = table_minimum + detail_minimum + chrome

    def on_resize(self):
        self._apply_height()

    def adjust_detail(self, delta):
        if not self.size.height:
            return
        table, _separator, detail = self.children
        panel = table if self.resize_table else detail
        self._apply_height(panel.region.height + (-delta if self.resize_table else delta))

    @staticmethod
    def _height_requirements(table, detail):
        # The one-row separator has no vertical margins.
        chrome = 1 + table.styles.margin.height + detail.styles.margin.height
        # Reserve a header and two rows, even when the table needs a horizontal scrollbar.
        table_minimum = 3 + table.styles.gutter.height + table.styles.scrollbar_size_horizontal
        detail_minimum = 3 + detail.styles.gutter.height
        return table_minimum, detail_minimum, chrome

    def _apply_height(self, requested=None):
        table, _separator, detail = self.children
        table_minimum, detail_minimum, chrome = self._height_requirements(table, detail)
        available = self.size.height - chrome
        if available < table_minimum + detail_minimum:
            return
        panel = table if self.resize_table else detail
        wanted = self.preferred_height if requested is None else requested
        if wanted is None and available >= 2 * max(table_minimum, detail_minimum):
            panel.styles.height = None
            return
        minimum, reserved = (table_minimum, detail_minimum) if self.resize_table else (detail_minimum, table_minimum)
        height = max(minimum, min(available // 2 if wanted is None else wanted, available - reserved))
        panel.styles.height = height
        if requested is not None:
            self.preferred_height = height
