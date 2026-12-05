import asyncio
import unittest
from unittest.mock import patch

from textual.app import App

from noxen.loading_status import LoadingStatus


class StatusApp(App):
    def compose(self):
        yield LoadingStatus('', id='status')


class LoadingStatusTests(unittest.IsolatedAsyncioTestCase):
    async def test_completion_errors_replacement_and_removal_cancel_pending_text(self):
        app = StatusApp()
        async with app.run_test():
            status = app.query_one(LoadingStatus)
            with patch.object(status, 'set_timer') as timer:
                status.show_progress('Loading first')
                first = timer.call_args.args[1]
                self.assertEqual(str(status.render()), '')
                status.update('Finished')
                first()
                self.assertEqual(str(status.render()), 'Finished')
                status.show_progress('Loading second')
                second = timer.call_args.args[1]
                status.show_progress('Loading third')
                third = timer.call_args.args[1]
                second()
                self.assertEqual(str(status.render()), '')
                third()
                self.assertEqual(str(status.render()), 'Loading third')
                status.update('Failed')
                third()
                self.assertEqual(str(status.render()), 'Failed')
                status.show_progress('Loading last')
                last = timer.call_args.args[1]
                await status.remove()
                last()
                self.assertEqual(str(status.render()), '')

    async def test_slow_operation_shows_progress_and_completion_clears_it(self):
        app = StatusApp()
        async with app.run_test():
            status = app.query_one(LoadingStatus)
            status.show_progress('Loading')
            self.assertEqual(str(status.render()), '')
            async def visible():
                while str(status.render()) != 'Loading':
                    await asyncio.sleep(.01)
            await asyncio.wait_for(visible(), 3)
            status.update('')
            self.assertEqual(str(status.render()), '')
