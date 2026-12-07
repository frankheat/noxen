"""Fit controls to their available width without cutting a row in half."""

from textual.containers import Horizontal
from textual.geometry import Offset
from textual.layout import WidgetPlacement
from textual.layouts.horizontal import HorizontalLayout


class WrappingLayout(HorizontalLayout):
    """Keep Textual's native sizing and redistribute widths within each row."""

    def arrange(self, parent, children, size, greedy=True):
        arrange = super().arrange
        single_row = arrange(parent, children, size, greedy)
        if not single_row or single_row[-1].region.right <= size.width:
            return single_row

        rows = [[]]
        start = 0
        for placement in single_row:
            if rows[-1] and placement.region.right - start > size.width:
                rows.append([])
                start = placement.region.x - placement.margin.left
            rows[-1].append(placement.widget)

        result = []
        y = 0
        for row in rows:
            placements = arrange(parent, row, size, greedy)
            result.extend(WidgetPlacement.translate(placements, Offset(0, y)))
            y += WidgetPlacement.get_bounds(placements).bottom
        return result


class WrappingRow(Horizontal):
    DEFAULT_CSS = "WrappingRow { height: auto; }"

    _wrapping_layout = WrappingLayout()

    @property
    def layout(self):
        return self._wrapping_layout
