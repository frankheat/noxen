import asyncio
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from textual.widgets import RichLog, Switch, TabbedContent, TextArea

from noxen.app import NoxenApp
from noxen.db import ProjectDB
from noxen.frida_session import SessionConfig
from noxen.provider_service import ProviderService
from noxen.sender_json_editor import JsonRequestEditor
from noxen.providers import provider_as_json, provider_entry, provider_request, render_provider
from noxen.rendering import entry_to_filter_context
from noxen.settings import load_settings
from noxen.provider_fields import ordered_provider_arguments
from noxen.sender import validate_request
from noxen.sender_json import format_request
from tests.ui_test_case import IsolatedAppTestCase


def request(id_="provider-1"):
    return {"noxenEvent": "provider_request", "id": id_, "decisionId": id_,
            "state": "held", "direction": "outgoing", "class": "android.content.ContentResolver",
            "method": "query", "arguments": {"uri": "content://demo/notes", "selection": None},
            "time": 10, "captureSequence": 1}


def enqueue_queries(session, count):
    for number in range(count):
        id_ = f"query-{number}"
        session.provider_cb(dict(request(id_), state="forwarded", decisionId=None))
        session.provider_cb({"noxenEvent": "provider_result", "id": id_, "state": "returned",
                             "time": 20 + number, "result": {"type": "int", "value": number}})


class ProviderTests(unittest.IsolatedAsyncioTestCase):
    async def test_clear_preserves_pending_calls_if_database_clear_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = NoxenApp(SimpleNamespace(project=None, new_project=str(Path(tmp) / "providers"),
                                           skip_device_scan=True))
            self.addCleanup(app.db.close)
            service = app.provider_service
            session = SimpleNamespace(_config=SimpleNamespace(target_label=lambda: "demo"))
            service.bind(session)
            with patch.object(app.db, "save_provider_call", side_effect=sqlite3.OperationalError("busy")):
                session.provider_cb(request())
                service.drain()
            with patch.object(app.db, "clear_intents", side_effect=sqlite3.OperationalError("busy")):
                app.action_clear_history()
            self.assertEqual(service.held, "provider-1")
            self.assertEqual(len(service.unsaved), 1)
            service.retry_save()
            self.assertEqual(len(app.db.provider_calls()), 1)
            self.assertEqual(len(app._all_intents), 1)

    async def test_rebind_persists_all_accepted_events_and_refuses_late_callbacks(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "provider.noxen")
            db = ProjectDB(path)
            db.create("provider")
            try:
                service = ProviderService(db)
                config = SimpleNamespace(target_label=lambda: "demo")
                first, second = SimpleNamespace(_config=config), SimpleNamespace(_config=config)
                service.bind(first)
                old_connection = service.connection
                enqueue_queries(first, 80)
                original_save = db.save_provider_call
                def save_and_deliver_late(connection, id_, record):
                    first.provider_cb(request("late"))
                    return original_save(connection, id_, record)
                with patch.object(db, "save_provider_call", side_effect=save_and_deliver_late):
                    service.bind(second)
                self.assertEqual(service.lost, 0)
                self.assertFalse(service.inbox or service.control_inbox)
                first.provider_cb(request("also late"))
                second.provider_cb(request("new session"))
                service.drain()
                self.assertEqual(service.held, "new session")
                self.assertNotEqual(service.connection, old_connection)
                service.bind(None)
            finally:
                db.close()
            reopened = ProjectDB(path)
            try:
                rows = reopened.open_existing()
                original = [row["provider"] for row in rows if row["provider"]["id"].startswith("query-")]
                self.assertEqual(len(rows), 81)
                self.assertEqual(len(original), 80)
                self.assertTrue(all(record["state"] == "returned" for record in original))
                self.assertEqual({record["id"]: record["result"]["value"] for record in original},
                                 {f"query-{i}": i for i in range(80)})
            finally:
                reopened.close()

    async def test_live_drain_limits_passive_work_and_prioritizes_a_call_in_order(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = ProjectDB(str(Path(tmp) / "provider.noxen"))
            db.create("provider")
            self.addCleanup(db.close)
            service = ProviderService(db)
            session = SimpleNamespace(_config=SimpleNamespace(target_label=lambda: "demo"))
            service.bind(session)
            enqueue_queries(session, 40)
            session.provider_cb(dict(request("priority"), state="forwarded", decisionId=None))
            session.provider_cb({"noxenEvent": "provider_response", "id": "priority", "state": "held",
                                 "phase": "response", "decisionId": "priority:response", "time": 11})
            service.drain()
            self.assertEqual(service.held, "priority")
            self.assertEqual(service.records["priority"]["decisionId"], "priority:response")
            self.assertEqual(len(service.inbox), 80 - service.DRAIN_BATCH)
            self.assertEqual(service.lost, 0)

    async def test_final_retry_persists_every_buffered_record_after_storage_recovers(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = ProjectDB(str(Path(tmp) / "provider.noxen"))
            db.create("provider")
            self.addCleanup(db.close)
            service = ProviderService(db)
            session = SimpleNamespace(_config=SimpleNamespace(target_label=lambda: "demo"))
            service.bind(session)
            enqueue_queries(session, 80)
            with patch.object(db, "save_provider_call", side_effect=sqlite3.OperationalError("disk full")):
                service.bind(None)
                service.retry_save(final=True)
                self.assertEqual(len(service.unsaved), 80)
            original_save = db.save_provider_call
            def save_part_of_batch(connection, id_, record):
                if id_ == "query-20":
                    raise sqlite3.OperationalError("write interrupted")
                return original_save(connection, id_, record)
            with patch.object(db, "save_provider_call", side_effect=save_part_of_batch):
                version = service.version
                service.retry_save(final=True)
                self.assertEqual(len(service.unsaved), 60)
                self.assertGreater(service.version, version)
                self.assertIn("write interrupted", service.error)
            service.retry_save(final=True)
            self.assertFalse(service.unsaved)
            self.assertEqual(len(db._load_all()), 80)
            self.assertTrue(all(row["provider"]["state"] == "returned" for row in db._load_all()))

    async def test_complete_query_bundle_can_be_repeated_with_edited_selection(self):
        record = dict(request(), arguments={
            "uri": "content://demo/notes", "projection": None,
            "queryArguments": {"selection": "title = ?", "selectionArgs": ["second"], "sortOrder": None},
        }, queryArgumentsComplete=True)
        converted = provider_request(record)
        self.assertEqual(converted["selectionArgs"], ["second"])
        self.assertEqual(converted["operation"], "query")
        record["sentArguments"] = {**record["arguments"], "queryArguments": {
            "selection": "_id = ?", "selectionArgs": ["2"], "sortOrder": "_id ASC",
        }}
        self.assertEqual(provider_request(record)["selection"], "_id = ?")
        self.assertEqual(provider_request(record)["selectionArgs"], ["2"])
        record.pop("queryArgumentsComplete")
        with self.assertRaises(ValueError):
            provider_request(record)

    async def test_complete_cursor_detail_is_identical_for_previews_and_held_snapshots(self):
        table = {"columns": ["title"], "rows": [[{"type": "string", "value": "first"}]]}
        record = dict(request(), state="returned", result={"type": "android.database.Cursor"})
        snapshot = dict(provider_entry(dict(record, cursor=table), "test"), id=1)
        preview = dict(provider_entry(dict(record, cursorPreview=dict(table, complete=True)), "test"), id=1)
        snapshot_section = render_provider(snapshot).split("[CURSOR]", 1)[1]
        self.assertEqual(snapshot_section, render_provider(preview).split("[CURSOR]", 1)[1])
        self.assertIn("Contents", snapshot_section)
        self.assertIn("1 row", snapshot_section)
        self.assertIn("1 row\n\n", snapshot_section)

    async def test_provider_order_matches_details_json_editor_and_sender(self):
        arguments = {
            "values": {"title": {"value": "updated", "type": "String"},
                       "body": {"type": "String", "value": "demo"}},
            "selectionArgs": ["1"], "uri": "content://demo/notes", "selection": "_id = ?",
        }
        record = dict(request(), method="update", arguments=arguments)
        expected = ["uri", "selection", "selectionArgs", "values"]
        self.assertEqual(list(ordered_provider_arguments(arguments)), expected)
        entry = dict(provider_entry(record, "test"), id=1)
        view = provider_as_json(entry)
        self.assertEqual([key for key in view if key in expected], expected)
        request_view = provider_request(record)
        for value in (request_view, validate_request(request_view),
                      json.loads(format_request(dict(reversed(list(request_view.items())))))):
            self.assertEqual([key for key in value if key in expected], expected)
            self.assertEqual(list(value["values"]), ["body", "title"])
            self.assertEqual(list(value["values"]["title"]), ["type", "value"])
        detail = render_provider(entry)
        positions = [detail.index("  " + key + " ") for key in expected]
        self.assertEqual(positions, sorted(positions))
        self.assertLess(detail.index("selectionArgs"), detail.index("Key"))
        self.assertEqual(arguments["values"]["title"], {"value": "updated", "type": "String"})

    async def test_content_values_use_a_table_in_both_request_sections(self):
        record = dict(request(), method="insert", arguments={
            "uri": "content://demo/notes",
            "values": {"title": {"type": "String", "value": "first"},
                       "size": {"type": "long", "value": "9223372036854775807"},
                       "optional": {"type": "String", "value": None}},
        })
        record["sentArguments"] = {
            "uri": record["arguments"]["uri"],
            "values": {"title": {"type": "String", "value": "changed"}},
        }
        detail = render_provider(dict(provider_entry(record, "test"), id=1))
        self.assertEqual(detail.count("ContentValues ("), 2)
        self.assertIn('"changed"', detail)
        self.assertIn('"first"', detail)
        self.assertIn("9223372036854775807", detail)
        self.assertIn("null", detail)
        self.assertNotIn('"type":', detail)

    async def test_sender_provider_conversion_preserves_supported_operations(self):
        uri = "content://demo/notes"
        cases = [
            ("query", {"uri": uri, "projection": None, "selection": None,
                       "selectionArgs": None, "sortOrder": None}, "query"),
            ("insert", {"uri": uri, "values": {"title": {"type": "String", "value": "first"}}}, "insert"),
            ("update", {"uri": uri, "values": {}, "selection": None, "selectionArgs": None}, "update"),
            ("delete", {"uri": uri, "selection": None, "selectionArgs": None}, "delete"),
            ("call", {"authority": "demo", "method": "echo", "arg": None, "extras": None}, "call"),
            ("openFileDescriptor", {"uri": uri, "mode": "r"}, "openFileDescriptor"),
            ("openFile", {"uri": uri, "mode": "r"}, "openFileDescriptor"),
            ("openInputStream", {"uri": uri}, "openFileDescriptor"),
        ]
        for method, arguments, operation in cases:
            with self.subTest(method=method):
                record = dict(request(), method=method, arguments=arguments)
                converted = provider_request(record)
                self.assertEqual(converted["operation"], operation)
                self.assertEqual(converted["uri"], "content://demo" if method == "call" else uri)
        record = dict(request(), method="call", arguments={"uri": uri, "method": "echo", "arg": None},
                      types=["android.net.Uri", "java.lang.String", "java.lang.String", "android.os.Bundle"],
                      nullArguments=[3])
        self.assertIsNone(provider_request(record)["extras"])
        record["nullArguments"] = []
        with self.assertRaises(ValueError):
            provider_request(record)
        with self.assertRaises(ValueError):
            provider_request(dict(request(), method="openFileDescriptor", arguments={"uri": uri, "mode": "rw"}))
        with self.assertRaises(ValueError):
            provider_request(dict(request(), arguments={"uri": uri, "projection": None,
                             "queryArguments": {"selection": None, "selectionArgs": None, "sortOrder": None}}))

    async def test_get_type_capture_can_be_sent_with_its_effective_uri(self):
        record = dict(request(), method="getType", arguments={"uri": "content://demo/notes"})
        self.assertEqual(provider_request(record), {"operation": "getType", "uri": "content://demo/notes"})
        record["sentArguments"] = {"uri": "content://demo/changed"}
        self.assertEqual(provider_request(record), {"operation": "getType", "uri": "content://demo/changed"})
        view = provider_as_json(provider_entry(record, "connection"))
        self.assertEqual(view["operation"], "getType")
        self.assertEqual(view["uri"], "content://demo/changed")
        record["sentArguments"] = {}
        with self.assertRaises(ValueError):
            provider_request(record)

    async def test_json_detail_formats_reconstructible_and_partial_provider_captures(self):
        arguments = {"uri": "content://demo/notes", "projection": ["title"],
                     "selection": None, "selectionArgs": None, "sortOrder": None}
        cursor = {"columns": ["title"], "rows": [[{"type": "string", "value": "first"}]]}
        record = dict(request(), state="returned", arguments=arguments,
                      result={"type": "android.database.Cursor", "opaque": True}, cursor=cursor,
                      sentCursor=cursor, finishedAt=30)
        ui = SimpleNamespace(_detail_json=True, theme="noxen-dark")
        entry = provider_entry(record, "internal-token")
        view = json.loads(NoxenApp._entry_renderable(ui, entry).plain)
        self.assertEqual(list(view)[:3], ["hook", "operation", "uri"])
        self.assertEqual(view["hook"], "android.content.ContentResolver.query()")
        self.assertEqual(view["operation"], "query")
        self.assertEqual(view["response"]["cursor"], cursor)
        self.assertNotIn("opaque", view["response"])
        self.assertNotIn("notCaptured", view)
        self.assertNotIn("sentCursor", view["response"])
        self.assertNotIn("returnedAt", view["response"])
        self.assertNotIn("direction", view)
        detail = render_provider(dict(entry, id=1))
        self.assertIn("Direction", detail)
        self.assertIn("outgoing", detail)
        self.assertIn("Returned at", detail.split("[RESPONSE]", 1)[1].split("[CURSOR]", 1)[0])
        self.assertTrue({"noxenEvent", "connection", "decisionId"}.isdisjoint(view))

        record["arguments"] = {"uri": arguments["uri"]}
        record["opaqueArguments"] = [{"index": 1, "type": "android.os.Bundle"}]
        record.pop("cursor")
        record.pop("sentCursor")
        entry = provider_entry(record, "internal-token")
        view = json.loads(NoxenApp._entry_renderable(ui, entry).plain)
        self.assertNotIn("operation", view)
        self.assertEqual(view["arguments"], record["arguments"])
        self.assertEqual(view["response"], {"type": "android.database.Cursor"})
        self.assertEqual(view["notCaptured"], ["Argument 2 (android.os.Bundle)", "Cursor rows not read"])

    async def test_query_detail_distinguishes_unread_and_partial_results(self):
        record = dict(request(), state="returned", phase="request", decision="forwarded",
                      result={"type": "android.content.ContentResolver$CursorWrapperInner", "opaque": True})
        entry = dict(provider_entry(record, "connection"), id=1)
        detail = render_provider(entry)
        self.assertIn("Contents", detail)
        self.assertIn("Not read", detail)
        self.assertNotIn("Opaque object", detail)
        self.assertNotIn("Phase", detail)

        record.update(state="held", phase="response")
        held_detail = render_provider(dict(provider_entry(record, "connection"), id=1))
        self.assertIn("Phase", held_detail)
        self.assertIn("Not read", held_detail)
        self.assertNotIn("Next", held_detail)
        ui = SimpleNamespace(_detail_json=True, theme="noxen-dark")
        held_json = json.loads(NoxenApp._entry_renderable(ui, provider_entry(record, "connection")).plain)
        self.assertNotIn("phase", held_json)
        self.assertEqual(held_json["response"]["type"], record["result"]["type"])
        self.assertIn("Cursor rows not read", held_json["notCaptured"])

        record.update(state="returned", cursorPreview={
            "columns": ["title"], "rows": [[{"type": "string", "value": "first"}]],
            "complete": False, "reason": "Row limit reached",
        })
        preview_detail = render_provider(dict(provider_entry(record, "connection"), id=1))
        self.assertIn("1 row (partial)", preview_detail)
        self.assertIn('"first"', preview_detail)

    async def test_history_filter_uses_the_forwarded_provider_uri(self):
        record = request()
        record["sentArguments"] = {"uri": "content://demo/changed", "selection": None}
        self.assertEqual(entry_to_filter_context(provider_entry(record, "connection"))["data"],
                         "content://demo/changed")

    async def test_cursor_response_updates_one_history_entry_and_survives_reopen(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = ProjectDB(str(Path(tmp) / "provider.noxen"))
            db.create("provider")
            service = ProviderService(db)
            session = SimpleNamespace(_config=SimpleNamespace(target_label=lambda: "demo"),
                                      is_ready=lambda: True)
            service.bind(session)
            session.provider_cb(request())
            service.drain()
            original = {"columns": ["_display_name", "_size"],
                        "rows": [[{"type": "string", "value": "report.txt"},
                                  {"type": "integer", "value": "18"}]]}
            changed = {"columns": original["columns"],
                       "rows": [[{"type": "string", "value": "../files/provider-proof.txt"},
                                 {"type": "integer", "value": "18"}]]}
            session.provider_cb({"noxenEvent": "provider_update", "id": "provider-1",
                                 "phase": "request", "state": "forwarded", "releasedAt": 11})
            session.provider_cb({"noxenEvent": "provider_response", "id": "provider-1",
                                 "phase": "response", "state": "held", "time": 20,
                                 "decisionId": "provider-1:response", "cursor": original})
            service.drain()
            self.assertEqual(service.status()["held"]["decisionId"], "provider-1:response")
            session.provider_cb({"noxenEvent": "provider_update", "id": "provider-1",
                                 "phase": "response", "state": "modified_forwarded", "sentCursor": changed})
            session.provider_cb({"noxenEvent": "provider_result", "id": "provider-1",
                                 "state": "returned", "time": 30,
                                 "result": {"type": "android.database.Cursor", "opaque": True}})
            service.drain()
            [entry] = db._load_all()
            self.assertEqual(entry["provider"]["cursor"], original)
            self.assertEqual(entry["provider"]["sentCursor"], changed)
            self.assertEqual(entry["outcome"], "modified_forwarded")
            self.assertEqual(entry["provider"]["time"], 10)
            self.assertEqual(entry["provider"]["responseAt"], 20)
            self.assertEqual(entry["provider"]["finishedAt"], 30)
            db.close()
            reopened = ProjectDB(str(Path(tmp) / "provider.noxen"))
            [restored] = reopened.open_existing()
            self.assertEqual(restored["provider"]["sentCursor"], changed)
            detail = render_provider(restored)
            self.assertIn("[SENT CURSOR]", detail)
            self.assertIn("_display_name  ", detail)
            self.assertIn('"report.txt"  ', detail)
            self.assertNotIn('"columns":', detail)
            legacy = dict(restored, provider=dict(restored["provider"], sentCursor=original))
            self.assertIn("[CURSOR]", render_provider(legacy))
            self.assertNotIn("[SENT CURSOR]", render_provider(legacy))
            reopened.clear_intents()
            self.assertEqual(reopened._load_all(), [])
            self.assertEqual(reopened.provider_calls(), [])
            reopened.close()

    async def test_persist_decision_result_reopen_and_reject_stale_hold(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = ProjectDB(str(Path(tmp) / "provider.noxen"))
            db.create("provider")
            service = ProviderService(db)
            calls = []
            rpc = SimpleNamespace(resolve_provider=lambda *args: calls.append(args) or True)
            session = SimpleNamespace(_config=SimpleNamespace(target_label=lambda: "demo"),
                                      _script=SimpleNamespace(exports_sync=rpc), is_ready=lambda: True)
            service.bind(session)
            session.provider_cb(request())
            self.assertEqual(service.status()["held"]["arguments"]["selection"], None)
            with self.assertRaises(ValueError):
                await service.resolve("old", "provider-1", "drop")
            self.assertEqual(calls, [])
            await service.resolve(service.connection, "provider-1", "forward",
                                  {"uri": "content://demo/notes", "selection": "x"})
            session.provider_cb({"noxenEvent": "provider_update", "id": "provider-1", "state": "modified_forwarded",
                                 "sentArguments": {"uri": "content://demo/notes", "selection": "x"}})
            session.provider_cb({"noxenEvent": "provider_result", "id": "provider-1", "state": "returned",
                                 "time": 30, "captureSequence": 2, "result": {"type": "int", "value": 1}})
            service.drain()
            self.assertIsNone(service.held)
            [stored] = db.provider_calls()
            self.assertEqual((stored["time"], stored["finishedAt"]), (10, 30))
            self.assertIsNone(stored["arguments"]["selection"])
            self.assertEqual(stored["sentArguments"]["selection"], "x")
            self.assertEqual(stored["decision"], "modified_forwarded")
            db.close()
            db.open_existing()
            self.assertEqual(db.provider_calls()[0]["state"], "returned")
            db.close()

    async def test_failed_edit_keeps_hold_and_stale_connection_cannot_replace_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = ProjectDB(str(Path(tmp) / "provider.noxen"))
            db.create("provider")
            service = ProviderService(db)
            session = SimpleNamespace(_config=SimpleNamespace(target_label=lambda: "demo"), is_ready=lambda: True)
            service.bind(session)
            session.provider_cb(request())
            session.provider_cb({"noxenEvent": "provider_edit_error", "id": "provider-1", "state": "held", "error": "Bad value"})
            self.assertEqual(service.status()["held"]["error"], "Bad value")
            service.bind(None)
            self.assertEqual(db.provider_calls()[0]["state"], "unknown")
            session.provider_cb(request("stale"))
            service.drain()
            self.assertIsNone(service.held)
            self.assertEqual(len(db.provider_calls()), 1)
            db.close()

    async def test_pending_decision_cannot_affect_a_reconnected_session(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = ProjectDB(str(Path(tmp) / "provider.noxen"))
            db.create("provider")
            self.addCleanup(db.close)
            service = ProviderService(db)
            rpc = SimpleNamespace(resolve_provider=lambda *args: True)
            config = SimpleNamespace(target_label=lambda: "fixture")
            first = SimpleNamespace(_config=config, _script=SimpleNamespace(exports_sync=rpc))
            second = SimpleNamespace(_config=config, _script=SimpleNamespace(exports_sync=rpc))
            service.bind(first)
            with self.assertRaisesRegex(ValueError, "hold changed"):
                await service.resolve(service.connection, None, "forward")
            first.provider_cb(dict(request("forwarded"), decisionId=None, state="forwarded"))
            first.provider_cb(request("first"))
            service.drain()
            started = {name: asyncio.Event() for name in ("first", "second")}
            finish = {name: asyncio.Event() for name in started}

            async def blocked_rpc(_rpc, decision_id, *_args):
                started[decision_id].set()
                await finish[decision_id].wait()
                return True

            with patch("noxen.provider_service.sender_io", blocked_rpc):
                first_action = asyncio.create_task(service.resolve(service.connection, "first", "forward"))
                await asyncio.wait_for(started["first"].wait(), timeout=1)
                service.bind(second)
                self.assertEqual({row["state"] for row in db.provider_calls()}, {"unknown"})
                second.provider_cb(request("second"))
                second_action = asyncio.create_task(service.resolve(service.connection, "second", "forward"))
                await asyncio.wait_for(started["second"].wait(), timeout=1)
                finish["first"].set()
                with self.assertRaisesRegex(ValueError, "hold changed"):
                    await first_action
                self.assertTrue(service.busy)
                finish["second"].set()
                self.assertTrue((await second_action)["accepted"])
                self.assertFalse(service.busy)


class ProviderUITests(IsolatedAppTestCase):
    async def test_clear_history_keeps_provider_intercept_live_without_recreating_captures(self):
        app = NoxenApp(SimpleNamespace(project=None, new_project=str(self.settings_path.parent / "providers"),
                                       skip_device_scan=True))
        async with app.run_test(size=(140, 48)) as pilot:
            app.query_one("#main_tabs", TabbedContent).active = "tab_intercept"
            await pilot.pause()
            service = app.provider_service
            forwarded = []

            def resolve(decision_id, action, arguments):
                forwarded.append((decision_id, action))
                session.provider_cb({"noxenEvent": "provider_result", "id": "provider-1", "state": "returned",
                                     "decisionId": None, "time": 30})
                return True

            session = SimpleNamespace(_config=SimpleNamespace(target_label=lambda: "demo"), is_ready=lambda: True,
                                      cleanup=lambda: None,
                                      _script=SimpleNamespace(exports_sync=SimpleNamespace(resolve_provider=resolve)))
            service.bind(session)
            app.frida_session = session
            app._connection_state = "connected"
            app._intercept_mode = True
            session.provider_cb(request())
            app._provider_tick()
            self.assertEqual(app._current_decision_id, "provider-1")
            self.assertEqual(len(app.db.provider_calls()), 1)

            with patch.object(app.db, "save_provider_call", side_effect=sqlite3.OperationalError("busy")):
                session.provider_cb(dict(request("unsaved"), state="forwarded", decisionId=None))
                service.drain()
            self.assertEqual(len(service.unsaved), 1)
            session.provider_cb(dict(request("queued"), state="forwarded", decisionId=None))
            app.action_clear_history()
            self.assertEqual(service.held, "provider-1")
            self.assertFalse(service.unsaved)
            self.assertIsNone(service.error)
            app.action_toggle_theme()
            await pilot.pause()
            self.assertEqual(app._current_intercepted_entry["provider"]["id"], "provider-1")

            session.provider_cb({"noxenEvent": "provider_response", "id": "provider-1", "state": "held",
                                 "phase": "response", "decisionId": "provider-1:response", "time": 20,
                                 "result": {"type": "android.database.Cursor", "opaque": True}})
            app._provider_tick()
            self.assertEqual(app._current_decision_id, "provider-1:response")
            self.assertTrue(app.query_one("#btn_read_cursor").display)
            app.action_toggle_theme()
            await pilot.pause()
            self.assertEqual(app._current_intercepted_entry["provider"]["phase"], "response")
            self.assertTrue(app.query_one("#btn_read_cursor").display)
            self.assertTrue(app.query_one("#btn_edit").disabled)
            table = {"columns": ["title"], "rows": [[{"type": "string", "value": "note"}]]}
            session.provider_cb({"noxenEvent": "provider_response", "id": "provider-1", "state": "held",
                                 "phase": "response", "decisionId": "provider-1:response", "cursor": table})
            app._provider_tick()
            self.assertFalse(app.query_one("#btn_edit").disabled)
            app._enter_edit_mode()
            editor = app.query_one("#edit_form", JsonRequestEditor).area
            self.assertIn('"note"', editor.text)
            editor.load(editor.text.replace('"note"', '"edited note"'))
            app.action_toggle_theme()
            await pilot.pause()
            self.assertTrue(app._edit_mode)
            self.assertIn('"edited note"', editor.text)

            await pilot.click("#btn_forward")
            await asyncio.wait_for(app.workers.wait_for_complete(), timeout=5)
            self.assertEqual(forwarded, [("provider-1:response", "forward")])
            session.provider_cb({"noxenEvent": "provider_result", "id": "queued", "state": "returned",
                                 "decisionId": None, "time": 30})
            app._provider_tick()
            self.assertFalse(app._intent_blocked)
            self.assertFalse(app._edit_mode)
            self.assertEqual(app._all_intents, [])
            self.assertEqual(app.db._load_all(), [])
            self.assertEqual(app.db.provider_calls(), [])

            session.provider_cb(dict(request("new"), state="forwarded", decisionId=None))
            app._provider_tick()
            service.bind(None)
            service.retry_save(final=True)
            self.assertEqual([row["id"] for row in app.db.provider_calls()], ["new"])
            self.assertEqual([entry["provider"]["id"] for entry in app.db._load_all()], ["new"])

    async def test_quit_saves_all_provider_events_delivered_during_observer_cleanup(self):
        path = self.settings_path.parent / "provider-quit.noxen"
        app = NoxenApp(SimpleNamespace(project=None, new_project=str(path), skip_device_scan=True))
        async with app.run_test(size=(130, 42)) as pilot:
            session = SimpleNamespace(_config=SimpleNamespace(target_label=lambda: "demo"),
                                      stop_monitor=lambda: None, cleanup=lambda: enqueue_queries(session, 80))
            app.frida_session = session
            app._connection_state = "connected"
            app.provider_service.bind(session)
            await pilot.press("ctrl+q")
            await app.workers.wait_for_complete()
        reopened = ProjectDB(str(path))
        try:
            restored = reopened.open_existing()
            self.assertEqual(len(restored), 80)
            self.assertTrue(all(row["provider"]["state"] == "returned" for row in restored))
        finally:
            reopened.close()

    async def test_get_type_response_can_be_edited_without_read_cursor(self):
        app = NoxenApp(SimpleNamespace(project=None, new_project=str(self.settings_path.parent / "mime-response"),
                                       skip_device_scan=True))
        async with app.run_test(size=(140, 48)):
            service = app.provider_service
            session = SimpleNamespace(_config=SimpleNamespace(target_label=lambda: "demo"), is_ready=lambda: True)
            service.bind(session)
            app.frida_session = session
            app._connection_state = "connected"
            app._intercept_mode = True
            service.receive(service.connection, dict(request(), method="getType"))
            service.receive(service.connection, {
                "noxenEvent": "provider_response", "id": "provider-1", "state": "held",
                "phase": "response", "decisionId": "provider-1:response",
                "result": {"type": "java.lang.String", "value": "text/plain"},
                "editableResult": {"value": "text/plain"},
            })
            app._provider_tick()
            self.assertFalse(app.query_one("#btn_read_cursor").display)
            self.assertFalse(app.query_one("#btn_edit").disabled)
            app._enter_edit_mode()
            area = app.query_one("#edit_form", JsonRequestEditor).area
            self.assertEqual(area.root, "providerResponse")
            self.assertEqual(area.operation, "getType")
            self.assertEqual(json.loads(area.text),
                             {"value": "text/plain"})
            service.receive(service.connection, {
                "noxenEvent": "provider_update", "id": "provider-1", "state": "modified_forwarded",
                "phase": "response", "sentResult": {"type": "java.lang.String", "value": None},
            })
            service.receive(service.connection, {
                "noxenEvent": "provider_result", "id": "provider-1", "state": "returned", "time": 30,
                "result": {"type": "java.lang.String", "value": "text/plain"},
            })
            app._provider_tick()
            entry = app.db._load_all()[0]
            self.assertEqual(entry["outcome"], "modified_forwarded")
            self.assertIn('Sent value', render_provider(entry))
            self.assertIsNone(json.loads(NoxenApp._entry_renderable(
                SimpleNamespace(_detail_json=True, theme="noxen-dark"), entry).plain)["response"]["sentValue"])
            app.frida_session = None
            service.bind(None)

    async def test_saving_cursor_preview_setting_updates_the_connected_agent(self):
        app = NoxenApp(SimpleNamespace(project=None, new_project=str(self.settings_path.parent / "preview-settings"),
                                       skip_device_scan=True))
        async with app.run_test(size=(120, 40)) as pilot:
            app._init_session(SessionConfig(attach_pid=1))
            session = app.frida_session
            values = []
            script = SimpleNamespace(exports_sync=SimpleNamespace(
                set_cursor_previews=lambda value: values.append(value) or True,
            ))
            session._script = session._provider_script = script
            session._ready = True
            try:
                await pilot.click("#--content-tab-tab_settings")
                app.query_one("#settings_cursor_previews", Switch).value = True
                await pilot.click("#settings_save")
                await app.workers.wait_for_complete()
                self.assertEqual(values, [True])
                self.assertTrue(load_settings()["cursor_previews"])
                self.assertIs(app.frida_session, session)

                app.query_one("#settings_cursor_previews", Switch).value = False
                app.query_one("#settings_depth_input").focus()
                await pilot.press("enter")
                await app.workers.wait_for_complete()
                self.assertEqual(values, [True, False])
                self.assertFalse(load_settings()["cursor_previews"])
                self.assertIs(app.frida_session, session)
            finally:
                session._script = session._provider_script = None

    async def test_mcp_edits_the_same_provider_hold_and_lists_its_history(self):
        app = NoxenApp(SimpleNamespace(project=None, new_project=str(self.settings_path.parent / "provider-mcp"),
                                       skip_device_scan=True))
        async with app.run_test(size=(140, 48)):
            calls = []
            rpc = SimpleNamespace(resolve_provider=lambda *args: calls.append(args) or True)
            session = SimpleNamespace(_config=SimpleNamespace(target_label=lambda: "demo"),
                                      _script=SimpleNamespace(exports_sync=rpc), is_ready=lambda: True)
            app.provider_service.bind(session)
            app.frida_session = session
            app._connection_state = "connected"
            app._intercept_mode = True
            app.mcp_service.enabled = True
            app.mcp_service.allow_control = True
            session.provider_cb(request())
            app._provider_tick()
            mcp = app.mcp_service
            hold = await mcp.get_provider_interception()
            self.assertEqual((await mcp.interception())["event_type"], "provider")
            edited = {"uri": "content://demo/notes", "selection": "changed"}
            self.assertEqual(await mcp.resolve_provider_interception(
                hold["connection"], "provider-1", "forward", mcp.connection_token(), edited),
                {"accepted": True})
            self.assertEqual(calls, [("provider-1", "forward", edited)])
            session.provider_cb({"noxenEvent": "provider_update", "id": "provider-1", "phase": "request",
                                 "state": "modified_forwarded", "sentArguments": edited})
            session.provider_cb({"noxenEvent": "provider_result", "id": "provider-1", "state": "returned",
                                 "time": 30, "result": {"type": "int", "value": 1}})
            app._provider_tick()
            self.assertEqual((await mcp.list_provider_calls())["calls"][0]["sentArguments"], edited)
            self.assertEqual(app.db._load_all()[0]["outcome"], "modified_forwarded")
            app.frida_session = None
            app.provider_service.bind(None)

    async def test_provider_request_and_response_share_intercept_and_history(self):
        app = NoxenApp(SimpleNamespace(project=None, new_project=str(self.settings_path.parent / "providers"),
                                       skip_device_scan=True))
        async with app.run_test(size=(140, 48)) as pilot:
            app.query_one("#main_tabs", TabbedContent).active = "tab_intercept"
            await pilot.pause()
            service = app.provider_service
            session = SimpleNamespace(_config=SimpleNamespace(target_label=lambda: "demo"), is_ready=lambda: True,
                                      cleanup=lambda: None)
            service.bind(session)
            app.frida_session = session
            app._connection_state = "connected"
            app._intercept_mode = True
            service.receive(service.connection, request())
            app._provider_tick()
            await pilot.pause(.1)
            self.assertEqual(app._current_decision_id, "provider-1")
            self.assertTrue(app._intent_blocked)
            app._enter_edit_mode()
            self.assertIn("content://demo/notes", app.query_one("#edit_form", JsonRequestEditor).area.text)
            service.receive(service.connection, {"noxenEvent": "provider_update", "id": "provider-1", "state": "forwarded"})
            service.receive(service.connection, {"noxenEvent": "provider_response", "id": "provider-1", "state": "held",
                            "phase": "response", "decisionId": "provider-1:response", "time": 20,
                            "result": {"type": "android.database.Cursor", "opaque": True}})
            app._provider_tick()
            await pilot.pause(.1)
            self.assertFalse(app._edit_mode)
            self.assertEqual(app._current_decision_id, "provider-1:response")
            self.assertTrue(app.query_one("#btn_read_cursor").display)
            self.assertTrue(app.query_one("#btn_edit").disabled)
            table = {"columns": ["_display_name"], "rows": [[{"type": "string", "value": "report.txt"}]]}
            service.receive(service.connection, {"noxenEvent": "provider_response", "id": "provider-1", "state": "held",
                            "phase": "response", "decisionId": "provider-1:response", "cursor": table})
            app._provider_tick()
            await pilot.pause()
            self.assertFalse(app.query_one("#btn_read_cursor").display)
            self.assertFalse(app.query_one("#btn_edit").disabled)
            intercept_text = "\n".join(line.text for line in app.query_one("#intercept_output", RichLog).lines)
            self.assertIn("[RESPONSE]", intercept_text)
            self.assertIn("_display_name", intercept_text)
            self.assertIn("report.txt", intercept_text)
            app._enter_edit_mode()
            self.assertIn("report.txt", app.query_one("#edit_form", JsonRequestEditor).area.text)
            service.receive(service.connection, {"noxenEvent": "provider_result", "id": "provider-1", "state": "returned",
                            "decisionId": None, "time": 30})
            app._provider_tick()
            self.assertFalse(app._intent_blocked)
            self.assertFalse(app._edit_mode)
            self.assertEqual(len(app._all_intents), 1)
            self.assertEqual(app._all_intents[0]["provider"]["responseAt"], 20)
            self.assertEqual(len(app.db._load_all()), 1)
            app.frida_session = None
            service.bind(None)
