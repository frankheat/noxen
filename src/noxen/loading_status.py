"""Delayed progress text for short background operations."""

from textual.widgets import Label


class LoadingStatus(Label):
    """Show progress only when work lasts long enough to need feedback.

    Ordinary updates are immediate and invalidate pending progress, including
    callbacks already queued when a timer is stopped.
    """

    DELAY = 0.25

    def __init__(self, *args, **kwargs):
        self._progress_timer = None
        self._progress_generation = 0
        super().__init__(*args, **kwargs)

    def cancel_progress(self):
        self._progress_generation += 1
        if self._progress_timer is not None:
            self._progress_timer.stop()
            self._progress_timer = None

    def update(self, content=''):
        self.cancel_progress()
        return super().update(content)

    def show_progress(self, message):
        self.update('')
        generation = self._progress_generation

        def reveal():
            if generation == self._progress_generation and self.is_attached:
                self._progress_timer = None
                super(LoadingStatus, self).update(message)

        self._progress_timer = self.set_timer(self.DELAY, reveal)

    def on_unmount(self):
        self.cancel_progress()
