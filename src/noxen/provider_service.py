"""Provider request decisions and durable records shared by TUI and MCP."""

import copy
import json
from collections import deque
from threading import Lock
from uuid import uuid4

from noxen.sender_service import sender_io


class ProviderService:
    INBOX_LIMIT = 512
    DRAIN_BATCH = 32

    def __init__(self, db, changed=None):
        self.db = db
        self.changed = changed
        self.session = None
        self.connection = uuid4().hex
        self._receive_lock = Lock()
        self._accepting_connection = None
        self.inbox = deque()
        self.control_inbox = deque()
        self._control_ids = set()
        self._cleared_request_ids = set()
        self.lost = 0
        self.enabled = {"outgoing": False, "incoming": False}
        self.hooks = []
        self.records = {}
        self.filter_admissions = {}
        self.held = None
        self.version = 0
        self.error = None
        self.unsaved = {}
        self.busy = False
        self.db.interrupt_provider_calls()

    def bind(self, session):
        if session is self.session:
            return
        # Stop admitting events atomically with enqueueing. Keep the old session
        # and connection ID valid until every accepted event has been consumed.
        with self._receive_lock:
            self._accepting_connection = None
        self.drain(final=True)
        for record in self.records.values():
            if record["state"] in ("held", "forwarded", "modified_forwarded"):
                record.update(state="unknown", decisionId=None, error="Connection ended before a result was recorded.")
                self.persist(record)
        self.held = None
        self.session = session
        self.connection = uuid4().hex
        self.busy = False
        self._control_ids.clear()
        self._cleared_request_ids.clear()
        self.enabled = {"outgoing": False, "incoming": False}
        self.hooks = []
        self.records = {}
        self.filter_admissions.clear()
        self.version += 1
        if session is not None:
            connection = self.connection
            with self._receive_lock:
                session.provider_cb = lambda event: self.receive(connection, event)
                self._accepting_connection = connection

    def receive(self, connection, event):
        id_ = event.get("id")
        if not isinstance(id_, str):
            return
        with self._receive_lock:
            if self._accepting_connection is None or connection != self._accepting_connection:
                return
            # Prioritize a held call without overtaking its own earlier events.
            if event.get("decisionId") and id_ not in self._control_ids:
                self._control_ids.add(id_)
                passive = deque()
                for pending in self.inbox:
                    if pending[1]["id"] == id_:
                        self.control_inbox.append(pending)
                    else:
                        passive.append(pending)
                self.inbox = passive
            if id_ in self._control_ids:
                self.control_inbox.append((connection, event))
                if event.get("noxenEvent") == "provider_result":
                    self._control_ids.discard(id_)
            elif len(self.inbox) < self.INBOX_LIMIT:
                self.inbox.append((connection, event))
            else:
                self.lost += 1

    def history_cleared(self):
        """Exclude existing captures and queued requests after History commits its clear."""
        with self._receive_lock:
            self._cleared_request_ids.update(self.records)
            for queue in (self.control_inbox, self.inbox):
                self._cleared_request_ids.update(
                    event["id"] for _, event in queue if event.get("noxenEvent") == "provider_request"
                )
        self.unsaved.clear()
        self.error = None

    def persist(self, record):
        self.version += 1
        if record["id"] in self._cleared_request_ids:
            return
        key = (self.connection, record["id"])
        history_id = None
        record_error = None
        try:
            history_id = self.db.save_provider_call(self.connection, record["id"], record)
            self.unsaved.pop(key, None)
            if not self.unsaved:
                self.error = None
        except Exception as error:
            if key in self.unsaved or len(self.unsaved) < 512:
                self.unsaved[key] = copy.deepcopy(record)
            else:
                with self._receive_lock:
                    self.lost += 1
            record_error = f"Provider call could not be saved: {error}"
            self.error = record_error
        if self.changed:
            self.changed(record, self.connection, history_id, record_error)

    def drain(self, *, final=False):
        with self._receive_lock:
            events = list(self.control_inbox)
            self.control_inbox.clear()
            count = len(self.inbox) if final else min(self.DRAIN_BATCH, len(self.inbox))
            events.extend(self.inbox.popleft() for _ in range(count))
        for item in events:
            self.consume(*item)
        self.trim()

    def retry_save(self, *, final=False):
        saved = False
        pending = list(self.unsaved.items())
        if not final:
            pending = pending[:self.DRAIN_BATCH]
        for (connection, id_), record in pending:
            try:
                history_id = self.db.save_provider_call(connection, id_, record)
                if self.changed:
                    self.changed(record, connection, history_id, None)
            except Exception as error:
                self.error = f"Provider call could not be saved: {error}"
                break
            del self.unsaved[connection, id_]
            saved = True
        if saved:
            self.version += 1
        if not self.unsaved:
            self.error = None

    def consume(self, connection, event):
        if connection != self.connection or not isinstance(event.get("id"), str):
            return
        id_ = event["id"]
        if event.get("noxenEvent") == "provider_request":
            record = copy.deepcopy(event)
            record["target"] = self.session._config.target_label()
            self.db.observe_capture_order(record)
            self.records[id_] = record
            if record["state"] == "held":
                self.held = id_
        else:
            record = self.records.get(id_)
            if record is None:
                with self._receive_lock:
                    self.lost += 1
                return
            if event.get("noxenEvent") == "provider_update":
                field = "responseDecision" if event.get("phase") == "response" else "requestDecision"
                record[field] = event["state"]
                record["decision"] = "modified_forwarded" if "modified_forwarded" in (record.get("requestDecision"), record.get("responseDecision")) else event["state"]
            update = copy.deepcopy(event)
            if event.get("noxenEvent") == "provider_response" and "time" in update:
                update["responseAt"] = update.pop("time")
                update["responseCaptureSequence"] = update.pop("captureSequence", None)
            if event.get("noxenEvent") == "provider_result":
                self.filter_admissions.pop(id_, None)
                update["finishedAt"] = update.pop("time", None)
                update["resultCaptureSequence"] = update.pop("captureSequence", None)
            record.update(update)
            if record["state"] == "held":
                self.held = id_
            elif id_ == self.held:
                self.held = None
        self.persist(record)

    def trim(self):
        # Completed records stay on disk; retain only a bounded live snapshot.
        if len(self.records) > 256:
            for id_ in list(self.records):
                if len(self.records) <= 256:
                    break
                if id_ != self.held and self.records[id_]["state"] in ("returned", "exception", "dropped"):
                    del self.records[id_]
                    self._cleared_request_ids.discard(id_)

    def status(self):
        self.drain()
        return {"connection": self.connection, "enabled": dict(self.enabled),
                "held": copy.deepcopy(self.records.get(self.held)), "hooks": copy.deepcopy(self.hooks),
                "busy": self.busy, "error": self.error, "lost_events": self.lost}

    async def resolve(self, connection, decision_id, action, arguments=None, *, skip_response=False):
        self.drain()
        held = self.records.get(self.held)
        if (connection != self.connection or not decision_id or not held
                or decision_id != held.get("decisionId") or self.session is None):
            raise ValueError("Provider hold changed; read the current request again")
        if action not in ("forward", "drop", "inspect"):
            raise ValueError("Choose forward, drop or inspect")
        if self.busy:
            raise ValueError("Wait for the current provider operation")
        if arguments is not None:
            try:
                encoded = json.dumps(arguments, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8")
            except (ValueError, TypeError, RecursionError) as error:
                raise ValueError("Provider edit must contain valid UTF-8 JSON values") from error
            if len(encoded) > 65536:
                raise ValueError("Provider arguments exceed 64 KiB")
        self.busy = True
        try:
            rpc = self.session._script.exports_sync.resolve_provider
            args = (decision_id, action, arguments)
            accepted = await sender_io(rpc, *args, True) if skip_response else await sender_io(rpc, *args)
            if connection != self.connection or not accepted:
                raise ValueError("Provider hold changed; read the current request again")
            self.drain()
            return {"accepted": True}
        finally:
            if connection == self.connection:
                self.busy = False
