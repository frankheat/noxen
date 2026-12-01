import copy
import json
import os
import sqlite3
import threading
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

from noxen.history_columns import normalize_history_column_widths
from noxen.monitor import event_search_text, event_sort_value
from noxen.rendering import capture_order

_MIGRATED_INTENT_COLUMNS = {
    "outcome": "TEXT",
    "original_intent": "TEXT",
    "attack_surface": "TEXT",
    "mime_type": "TEXT",
    "selector": "TEXT",
    "clip_data": "TEXT",
    "modification_error": "TEXT",
    "intent_package": "TEXT",
    "capture_metadata": "TEXT",
    "capture_order": "TEXT",
    "released_at": "INTEGER",
    "provider_payload": "TEXT",
}

_CAPTURE_METADATA_KEYS = (
    "extrasMeta", "categoriesTruncated", "categoriesReadError",
    "errors", "unreadableFields", "truncatedFields",
)
_CAPTURE_ORDER_KEY = "last_capture_order"
_CAPTURE_SESSION_KEY = "last_capture_session"
_MAX_CAPTURE_ORDER = (1 << 53) - 1


def _stored_capture_metadata(info: dict):
    """Persist capture completeness and lossless field-encoding metadata."""
    metadata = {key: info[key] for key in _CAPTURE_METADATA_KEYS if key in info}
    # Keep the legacy MIME column convention (empty = observed null). Only new
    # captures of a real empty string need this marker; old rows stay unchanged.
    if info.get("mimeType") == "":
        metadata["emptyMimeType"] = True
    return json.dumps(metadata) if metadata else None


def _stored_mime_type(info: dict):
    """Distinguish an uncaptured field (NULL) from a captured absent type (empty)."""
    return (info.get("mimeType") or "") if "mimeType" in info else None


def _stored_selector(info: dict):
    """Distinguish legacy captures from a captured absent/present selector."""
    return json.dumps(info.get("selector")) if "selector" in info else None


def _stored_clip_data(info: dict):
    """Preserve the distinction between old captures and an absent ClipData."""
    return json.dumps(info.get("clipData")) if "clipData" in info else None


def _stored_package(info: dict):
    """SQL NULL means uncaptured; JSON preserves null and exact package strings."""
    return json.dumps(info.get("package")) if "package" in info else None


class ProjectDB:
    def __init__(self, path: str):
        self._path = path
        self._conn: sqlite3.Connection | None = None
        self._lock = threading.Lock()
        self._capture_order_lock = threading.Lock()
        self._observed_capture_order = 0
        self.load_warnings: list[str] = []

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def create(self, name: str) -> None:
        """Create a new project DB. Raises FileExistsError if path already exists."""
        if os.path.exists(self._path):
            raise FileExistsError(
                f"Project file already exists: {self._path}\n"
                "Use --project to open it."
            )
        self._connect()
        now = datetime.now(timezone.utc).isoformat()
        with self._lock:
            self._conn.executemany(
                "INSERT OR REPLACE INTO project_info (key, value) VALUES (?, ?)",
                [("name", name), ("created_at", now)],
            )
            self._conn.commit()

    def open_existing(self) -> list[dict]:
        """Open an existing project DB and return all stored intents.
        Raises FileNotFoundError if path does not exist."""
        if not os.path.exists(self._path):
            raise FileNotFoundError(f"Project not found: {self._path}")
        self._connect()
        self.load_warnings = []
        return self._load_all()

    def set_info(self, key: str, value: str) -> None:
        """Store or update a metadata key in project_info."""
        with self._lock:
            if self._conn is None:
                return
            with self._conn as conn:
                conn.execute(
                    "INSERT OR REPLACE INTO project_info (key, value) VALUES (?, ?)",
                    (key, value),
                )

    def get_info(self, key: str, default: str = "") -> str:
        """Return a metadata value from project_info."""
        with self._lock:
            if self._conn is None:
                return default
            row = self._conn.execute(
                "SELECT value FROM project_info WHERE key=?",
                (key,),
            ).fetchone()
        if not row or row[0] is None:
            return default
        return str(row[0])

    def close(self) -> None:
        with self._lock:
            if self._conn:
                try:
                    self._conn.close()
                except Exception:
                    pass
                self._conn = None

    def observe_capture_order(self, event):
        sequence = event.get("captureSequence")
        if event.get("captureOrderScope") == "project" and type(sequence) is int and 0 < sequence <= _MAX_CAPTURE_ORDER:
            with self._capture_order_lock:
                self._observed_capture_order = max(self._observed_capture_order, sequence)

    def capture_order_start(self):
        saved = int(self.get_info(_CAPTURE_ORDER_KEY, "0"))
        with self._capture_order_lock:
            return max(saved, self._observed_capture_order)

    def begin_capture_session(self):
        previous = self.capture_order_start()
        with self._lock, self._require_connection() as conn:
            conn.execute("""
                INSERT INTO project_info (key, value) VALUES (?, '1')
                ON CONFLICT(key) DO UPDATE SET value=CAST(project_info.value AS INTEGER) + 1
            """, (_CAPTURE_SESSION_KEY,))
            number = conn.execute(
                "SELECT value FROM project_info WHERE key=?", (_CAPTURE_SESSION_KEY,)
            ).fetchone()[0]
        return previous, int(number)

    @staticmethod
    def _save_capture_order(conn, sequence):
        conn.execute("""
            INSERT INTO project_info (key, value) VALUES (?, ?)
            ON CONFLICT(key) DO UPDATE SET value=excluded.value
            WHERE CAST(project_info.value AS INTEGER) < CAST(excluded.value AS INTEGER)
        """, (_CAPTURE_ORDER_KEY, str(sequence)))

    def save_monitor_batch(self, recording, started, events, lost, unsaved, status):
        rows = []
        size = 0
        last_capture = 0
        for event in events:
            payload = json.dumps(event, separators=(",", ":"))
            # The escaped payload is already sufficient for ASCII-only rows.
            search_text = event_search_text(event) if r"\u" in payload else None
            rows.append((recording, payload, search_text))
            size += len(payload)
            order = capture_order(event)
            if order:
                last_capture = max(last_capture, order["captureSequence"])
        with self._lock, self._require_connection() as conn:
            conn.execute("""
                INSERT INTO monitor_recordings (id, started, lost, unsaved, status, bytes)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET lost=excluded.lost, unsaved=excluded.unsaved,
                    status=excluded.status, bytes=monitor_recordings.bytes+excluded.bytes
            """, (recording, started, lost, unsaved, status, size))
            conn.executemany(
                "INSERT INTO monitor_events (recording, payload, search_text) VALUES (?, ?, ?)",
                rows,
            )
            if last_capture:
                self._save_capture_order(conn, last_capture)

    def monitor_event_summary(self):
        with self._lock:
            conn = self._require_connection()
            return conn.execute("""
                SELECT COALESCE(SUM(lost), 0), COALESCE(SUM(unsaved), 0),
                       COALESCE(SUM(status != 'complete'), 0)
                FROM monitor_recordings
            """).fetchone()

    def monitor_event_page(self, query, before, limit, cancelled=None, *, sort=None):
        column, reverse = sort or ("id", True)
        direction = "DESC" if reverse else "ASC"
        comparison = "<" if reverse else ">"
        sort_key = "id" if column == "id" else "monitor_sort_key(payload)"
        order_by = f"sort_key {direction}"
        if column != "id":
            order_by += f", id {direction}"
        conditions, params = [], []
        if before is not None:
            if column == "id":
                conditions.append(f"id {comparison} ?")
                params.append(before[1] if sort else before)
            else:
                conditions.append(f"({sort_key}, id) {comparison} (?, ?)")
                params.extend(before)
        if query:
            match = "instr(COALESCE(search_text, lower(payload)), ?) > 0"
            params.append(query)
            if r"\u" in query:
                # Details also show escaped Unicode, which users can paste into search.
                match = f"({match} OR instr(lower(payload), ?) > 0)"
                params.append(query)
            conditions.append(match)
        where = "WHERE " + " AND ".join(conditions) if conditions else ""
        # Search can scan the project. Use a separate read-only connection so
        # SQLite's WAL lets capture continue while a page is being read.
        uri = Path(self._path).resolve().as_uri() + "?mode=ro"
        with closing(sqlite3.connect(uri, uri=True)) as conn:
            if cancelled is not None:
                conn.set_progress_handler(cancelled, 1000)
            conn.execute("BEGIN")
            latest_id = conn.execute("SELECT COALESCE(MAX(id), 0) FROM monitor_events").fetchone()[0]
            if column != "id":
                conn.create_function(
                    "monitor_sort_key", 1,
                    lambda payload: event_sort_value(json.loads(payload), column, reverse=reverse),
                    deterministic=True,
                )
            rows = conn.execute(
                f"""SELECT id, recording, payload, {sort_key} AS sort_key
                    FROM monitor_events {where} ORDER BY {order_by} LIMIT ?""",
                (*params, limit + 1),
            ).fetchall()
        page = rows[:limit]
        if sort is None:
            page.reverse()
        events = [dict(json.loads(payload), _db_id=row_id, _recording=recording, _sort_key=value)
                  for row_id, recording, payload, value in page]
        return events, len(rows) > limit, latest_id

    def clear_monitor_events(self):
        with self._lock, self._require_connection() as conn:
            self._save_observed_capture_order(conn)
            conn.execute("DELETE FROM monitor_recordings")

    def _save_observed_capture_order(self, conn):
        with self._capture_order_lock:
            observed = self._observed_capture_order
        if observed:
            self._save_capture_order(conn, observed)

    def _require_connection(self):
        if self._conn is None:
            raise sqlite3.ProgrammingError("Project database is closed")
        return self._conn

    # ------------------------------------------------------------------
    # Internal
    # ------------------------------------------------------------------

    def _connect(self) -> None:
        self._conn = sqlite3.connect(self._path, check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA foreign_keys=ON")
        self._create_tables()
        self._migrate()

    def _create_tables(self) -> None:
        self._conn.executescript("""
            CREATE TABLE IF NOT EXISTS project_info (
                key   TEXT PRIMARY KEY,
                value TEXT
            );
            CREATE TABLE IF NOT EXISTS crashes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                payload TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS provider_calls (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                connection TEXT NOT NULL,
                request_id TEXT NOT NULL,
                payload TEXT NOT NULL,
                UNIQUE(connection, request_id)
            );
            CREATE TABLE IF NOT EXISTS sender_requests (
                id TEXT PRIMARY KEY,
                revision INTEGER NOT NULL,
                name TEXT NOT NULL,
                payload TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sender_drafts (
                request_id TEXT PRIMARY KEY REFERENCES sender_requests(id) ON DELETE CASCADE,
                revision INTEGER NOT NULL,
                text TEXT NOT NULL,
                error TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sender_recovered_drafts (
                request_id TEXT NOT NULL,
                revision INTEGER NOT NULL,
                name TEXT NOT NULL,
                text TEXT NOT NULL,
                PRIMARY KEY (request_id, revision)
            );
            CREATE TABLE IF NOT EXISTS sender_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                execution_key TEXT NOT NULL UNIQUE,
                payload TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS monitor_recordings (
                id TEXT PRIMARY KEY,
                started TEXT NOT NULL,
                lost INTEGER NOT NULL,
                unsaved INTEGER NOT NULL,
                status TEXT NOT NULL,
                bytes INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS monitor_events (
                id INTEGER PRIMARY KEY,
                recording TEXT NOT NULL REFERENCES monitor_recordings(id) ON DELETE CASCADE,
                payload TEXT NOT NULL,
                search_text TEXT
            );
            CREATE INDEX IF NOT EXISTS monitor_events_recording ON monitor_events(recording, id);
            CREATE TABLE IF NOT EXISTS intents (
                id                   INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp            TEXT    NOT NULL,
                class                TEXT,
                method               TEXT,
                action               TEXT,
                component            TEXT,
                data                 TEXT,
                mime_type            TEXT,
                selector             TEXT,
                clip_data            TEXT,
                intent_package       TEXT,
                flags                INTEGER,
                categories           TEXT,
                extras               TEXT,
                stack_trace          TEXT,
                pending_intent_flags INTEGER,
                outcome              TEXT CHECK (outcome IN ('forwarded', 'dropped', 'modified_forwarded'))
            );
        """)
        self._conn.commit()

    def save_crash(self, crash: dict) -> int:
        with self._lock, self._require_connection() as conn:
            return conn.execute("INSERT INTO crashes (payload) VALUES (?)", (json.dumps(crash),)).lastrowid

    def save_provider_call(self, connection, request_id, payload):
        from noxen.providers import provider_entry
        entry = provider_entry(payload, connection)
        with self._lock, self._require_connection() as conn:
            old = conn.execute("SELECT history_id FROM provider_calls WHERE connection=? AND request_id=?",
                               (connection, request_id)).fetchone()
            history_id = old[0] if old else None
            values = (entry["timestamp"], entry["class"], entry["method"], entry["outcome"],
                      json.dumps(entry["provider"]), json.dumps(capture_order(entry)), entry.get("released_at"))
            if history_id is not None and conn.execute("SELECT 1 FROM intents WHERE id=?", (history_id,)).fetchone():
                conn.execute("UPDATE intents SET timestamp=?, class=?, method=?, outcome=?, provider_payload=?, capture_order=?, released_at=? WHERE id=?",
                             (*values, history_id))
            else:
                history_id = conn.execute("INSERT INTO intents(timestamp,class,method,outcome,provider_payload,capture_order,released_at) VALUES (?,?,?,?,?,?,?)",
                                          values).lastrowid
            conn.execute("""
                INSERT INTO provider_calls(connection, request_id, payload, history_id) VALUES (?, ?, ?, ?)
                ON CONFLICT(connection, request_id) DO UPDATE SET payload=excluded.payload, history_id=excluded.history_id
            """, (connection, request_id, json.dumps(payload), history_id))
            if entry.get("captureSequence"):
                self._save_capture_order(conn, entry["captureSequence"])
            return history_id

    def provider_calls(self, before=None, limit=100):
        with self._lock:
            rows = self._require_connection().execute("""
                SELECT id, connection, payload FROM provider_calls WHERE ? IS NULL OR id<?
                ORDER BY id DESC LIMIT ?
            """, (before, before, limit)).fetchall()
        return [dict(json.loads(payload), db_id=id_, connection=connection) for id_, connection, payload in rows]

    def interrupt_provider_calls(self):
        with self._lock, self._require_connection() as conn:
            conn.execute("""
                UPDATE provider_calls SET payload=json_set(payload, '$.state', 'unknown',
                    '$.error', 'Controller closed before a result was recorded')
                WHERE json_extract(payload, '$.state') IN ('held', 'forwarded', 'modified_forwarded')
            """)

        for row in self.provider_calls(limit=-1):
            if row.get("state") == "unknown":
                self.save_provider_call(row["connection"], row["id"],
                                        {k: v for k, v in row.items() if k not in ("db_id", "connection")})

    def sender_requests(self):
        with self._lock:
            # `number` is the creation sequence that orders the Sender request tabs; edits keep it.
            return [dict(id=row[0], revision=row[1], name=row[2], request=json.loads(row[3]), number=row[4])
                    for row in self._require_connection().execute(
                        "SELECT id, revision, name, payload, rowid FROM sender_requests ORDER BY name, id")]

    def sender_run_ids(self, request_id, limit=1000):
        """Runs of one request, newest first."""
        with self._lock:
            return [row[0] for row in self._require_connection().execute(
                "SELECT id FROM sender_runs WHERE json_extract(payload, '$.request_id')=? ORDER BY id DESC LIMIT ?",
                (request_id, limit))]

    def sender_request(self, request_id):
        with self._lock:
            row = self._require_connection().execute(
                "SELECT id, revision, name, payload FROM sender_requests WHERE id=?", (request_id,)
            ).fetchone()
        return dict(id=row[0], revision=row[1], name=row[2], request=json.loads(row[3])) if row else None

    def sender_draft(self, request_id, revision):
        with self._lock:
            row = self._require_connection().execute(
                "SELECT text, error FROM sender_drafts WHERE request_id=? AND revision=?",
                (request_id, revision),
            ).fetchone()
        return tuple(row) if row else None

    def save_sender_draft(self, request_id, revision, text, error):
        with self._lock, self._require_connection() as conn:
            if conn.execute(
                """INSERT INTO sender_drafts (request_id, revision, text, error)
                   SELECT id, revision, ?, ? FROM sender_requests WHERE id=? AND revision=?
                   ON CONFLICT(request_id) DO UPDATE SET revision=excluded.revision, text=excluded.text, error=excluded.error""",
                (text, error, request_id, revision),
            ).rowcount != 1:
                raise ValueError("Request changed; reload it before saving the draft")

    def clear_sender_draft(self, request_id, revision):
        with self._lock, self._require_connection() as conn:
            conn.execute("DELETE FROM sender_drafts WHERE request_id=? AND revision=?", (request_id, revision))

    @staticmethod
    def _recover_saved_sender_draft(conn, request_id):
        conn.execute(
            """INSERT INTO sender_recovered_drafts (request_id, revision, name, text)
               SELECT d.request_id, d.revision, r.name, d.text FROM sender_drafts d
               JOIN sender_requests r ON r.id=d.request_id WHERE d.request_id=?
               ON CONFLICT(request_id, revision) DO NOTHING""", (request_id,))

    def recover_sender_draft(self, request_id, revision, name, text):
        with self._lock, self._require_connection() as conn:
            conn.execute(
                """INSERT INTO sender_recovered_drafts VALUES (?, ?, ?, ?)
                   ON CONFLICT(request_id, revision) DO UPDATE SET name=excluded.name, text=excluded.text""",
                (request_id, revision, name, text))

    def sender_recovered_drafts(self):
        with self._lock:
            return self._require_connection().execute(
                "SELECT request_id, revision, name, text FROM sender_recovered_drafts ORDER BY rowid DESC").fetchall()

    def has_sender_recovered_drafts(self):
        with self._lock:
            return self._require_connection().execute(
                "SELECT 1 FROM sender_recovered_drafts LIMIT 1").fetchone() is not None

    def discard_sender_recovered_draft(self, request_id, revision, text):
        with self._lock, self._require_connection() as conn:
            if conn.execute(
                    "DELETE FROM sender_recovered_drafts WHERE request_id=? AND revision=? AND text=?",
                    (request_id, revision, text)).rowcount != 1:
                raise ValueError("Recovered draft changed; reopen Drafts")

    def save_sender_request(self, request_id, revision, name, request, *, consume_draft=False, draft=None):
        with self._lock, self._require_connection() as conn:
            if revision == 0:
                conn.execute("INSERT INTO sender_requests VALUES (?, 1, ?, ?)",
                             (request_id, name, json.dumps(request, ensure_ascii=False)))
                if draft is not None:
                    conn.execute("INSERT INTO sender_drafts VALUES (?, 1, ?, ?)", (request_id, *draft))
                return 1
            previous = conn.execute("SELECT payload FROM sender_requests WHERE id=? AND revision=?",
                                    (request_id, revision)).fetchone()
            if previous is None:
                raise ValueError("Request changed; reload it before saving")
            same_payload = json.dumps(json.loads(previous[0]), sort_keys=True) == json.dumps(request, sort_keys=True)
            follow_revision = not consume_draft and same_payload
            if not follow_revision and not consume_draft:
                self._recover_saved_sender_draft(conn, request_id)
            if conn.execute(
                    "UPDATE sender_requests SET revision=revision+1, name=?, payload=? WHERE id=? AND revision=?",
                    (name, json.dumps(request, ensure_ascii=False), request_id, revision)).rowcount != 1:
                raise ValueError("Request changed; reload it before saving")
            if follow_revision:
                conn.execute("UPDATE sender_drafts SET revision=? WHERE request_id=? AND revision=?",
                             (revision + 1, request_id, revision))
            else:
                conn.execute("DELETE FROM sender_drafts WHERE request_id=?", (request_id,))
        return revision + 1

    def remove_sender_requests(self, requests, *, recover_drafts=True):
        with self._lock, self._require_connection() as conn:
            for request_id, revision in requests:
                if recover_drafts:
                    self._recover_saved_sender_draft(conn, request_id)
                if conn.execute("DELETE FROM sender_requests WHERE id=? AND revision=?",
                                (request_id, revision)).rowcount != 1:
                    raise ValueError("Request changed; reload it before removing")
                if not recover_drafts:
                    conn.execute("DELETE FROM sender_recovered_drafts WHERE request_id=?", (request_id,))
                conn.execute("DELETE FROM sender_runs WHERE json_extract(payload, '$.request_id')=?",
                             (request_id,))

    def create_sender_run(self, execution_key, payload):
        with self._lock, self._require_connection() as conn:
            return conn.execute("INSERT INTO sender_runs (execution_key, payload) VALUES (?, ?)",
                                (execution_key, json.dumps(payload, ensure_ascii=False))).lastrowid

    def save_sender_run(self, run_id, payload):
        with self._lock, self._require_connection() as conn:
            if conn.execute("UPDATE sender_runs SET payload=? WHERE id=?", (json.dumps(payload, ensure_ascii=False), run_id)).rowcount != 1:
                raise ValueError("Unknown Sender run")

    def sender_run(self, *, run_id=None, execution_key=None):
        with self._lock:
            row = self._require_connection().execute(
                "SELECT id, execution_key, payload FROM sender_runs WHERE id=? OR execution_key=?",
                (run_id, execution_key),
            ).fetchone()
            return dict(json.loads(row[2]), id=row[0], execution_key=row[1]) if row else None

    def sender_runs(self, before=None, limit=100):
        with self._lock:
            return [dict(json.loads(row[2]), id=row[0], execution_key=row[1])
                    for row in self._require_connection().execute(
                        "SELECT id, execution_key, payload FROM sender_runs WHERE ? IS NULL OR id<? ORDER BY id DESC LIMIT ?",
                        (before, before, limit))]

    def sender_run_summaries(self, query="", limit=200, sort=("id", True), before=None):
        expressions = {"id": "id", "name": "json_extract(payload, '$.name')",
                       "state": "json_extract(payload, '$.state')",
                       "sender": "json_extract(payload, '$.sender.package')",
                       "createdAt": "json_extract(payload, '$.createdAt')"}
        column, reverse = sort
        expression = expressions[column]
        direction = "DESC" if reverse else "ASC"
        # JSON extracts keep the table lightweight; only a selected run loads
        # its potentially large arguments and result.
        with self._lock:
            rows = self._require_connection().execute(f"""
                SELECT id, json_extract(payload, '$.name'), json_extract(payload, '$.state'),
                       json_extract(payload, '$.sender.package'), json_extract(payload, '$.createdAt')
                FROM sender_runs WHERE (? IS NULL OR id < ?)
                    AND (? = '' OR instr(lower(payload), lower(?)) > 0)
                ORDER BY {expression} {direction}, id DESC LIMIT ?
            """, (before, before, query, query, limit)).fetchall()
        return [dict(id=row[0], name=row[1], state=row[2], sender={"package": row[3]}, createdAt=row[4])
                for row in rows]

    def interrupt_sender_runs(self):
        with self._lock, self._require_connection() as conn:
            conn.execute("""UPDATE sender_runs SET payload = json_set(payload,
                '$.state', 'unknown', '$.error', 'Controller closed before a result was recorded')
                WHERE json_extract(payload, '$.state') IN ('preparing', 'running')""")

    def list_crashes(self, limit: int = -1, before_id: int | None = None) -> list[dict]:
        with self._lock:
            rows = self._require_connection().execute(
                "SELECT id, payload FROM crashes WHERE ? IS NULL OR id < ? ORDER BY id DESC LIMIT ?",
                (before_id, before_id, limit),
            )
            summaries = []
            for crash_id, payload in rows:
                summary = json.loads(payload)
                summary.pop("report", None)
                summary["id"] = crash_id
                summaries.append(summary)
            return summaries

    def get_crash(self, crash_id: int) -> dict | None:
        with self._lock:
            row = self._require_connection().execute("SELECT payload FROM crashes WHERE id = ?", (crash_id,)).fetchone()
        return dict(json.loads(row[0]), id=crash_id) if row else None

    def _migrate(self) -> None:
        """Add columns introduced after the initial schema, if missing."""
        existing = self._table_columns("intents")
        for name, definition in _MIGRATED_INTENT_COLUMNS.items():
            if name not in existing:
                self._conn.execute(f"ALTER TABLE intents ADD COLUMN {name} {definition}")
        if "history_id" not in self._table_columns("provider_calls"):
            self._conn.execute("ALTER TABLE provider_calls ADD COLUMN history_id INTEGER")
        self._conn.commit()
        for connection, request_id, payload in self._conn.execute(
                "SELECT connection, request_id, payload FROM provider_calls WHERE history_id IS NULL").fetchall():
            self.save_provider_call(connection, request_id, json.loads(payload))
        if "search_text" not in self._table_columns("monitor_events"):
            self._migrate_monitor_search()
        if not self.get_info(_CAPTURE_ORDER_KEY):
            self._initialize_capture_order()

    def _initialize_capture_order(self):
        with self._conn as conn:
            last_capture = 0
            for sql in (
                "SELECT capture_order FROM intents WHERE capture_order IS NOT NULL",
                "SELECT payload FROM monitor_events WHERE instr(payload, 'captureSequence') > 0",
            ):
                for (raw,) in conn.execute(sql):
                    try:
                        event = json.loads(raw)
                    except (ValueError, RecursionError):
                        continue
                    if isinstance(event, dict) and (order := capture_order(event)):
                        last_capture = max(last_capture, order["captureSequence"])
            self._save_capture_order(conn, last_capture)

    def _migrate_monitor_search(self):
        def legacy_search_text(payload):
            try:
                return event_search_text(json.loads(payload))
            except (ValueError, RecursionError):
                return None

        with self._conn as conn:
            conn.execute("BEGIN IMMEDIATE")
            if "search_text" in self._table_columns("monitor_events"):
                return
            conn.execute("ALTER TABLE monitor_events ADD COLUMN search_text TEXT")
            conn.create_function("monitor_search_text", 1, legacy_search_text)
            try:
                conn.execute(
                    "UPDATE monitor_events SET search_text = monitor_search_text(payload) WHERE instr(payload, ?) > 0",
                    (r"\u",),
                )
            finally:
                conn.create_function("monitor_search_text", 1, None)

    def _table_columns(self, table_name: str) -> set[str]:
        rows = self._conn.execute(f"PRAGMA table_info({table_name})").fetchall()
        return {row[1] for row in rows}

    def _load_all(self) -> list[dict]:
        self._conn.row_factory = sqlite3.Row
        rows = self._conn.execute("SELECT * FROM intents ORDER BY id").fetchall()
        self._conn.row_factory = None
        entries = []
        for row in rows:
            row_id = row["id"]
            if row["provider_payload"] is not None:
                from noxen.providers import provider_entry
                record = self._load_json_field(row_id, "provider_payload", row["provider_payload"], {}, dict)
                if record:
                    entries.append(dict(provider_entry(record, record.get("connection", "")), id=row_id))
                continue
            intent = {
                "action": row["action"],
                "component": row["component"],
                "data": row["data"],
                "flags": int(raw_flags) if (raw_flags := row["flags"]) is not None else None,
                "categories": self._load_json_field(row_id, "categories", row["categories"], [], list),
                "extras": self._load_json_field(row_id, "extras", row["extras"], {}, dict),
            }
            # NULL identifies captures made before MIME type recording. An empty string
            # means an observed absent type unless emptyMimeType below marks a real
            # empty string. Rows without that marker retain their legacy meaning.
            if row["mime_type"] is not None:
                intent["mimeType"] = row["mime_type"] or None
            if row["intent_package"] is not None:
                intent["package"] = self._load_json_field(
                    row_id, "intent_package", row["intent_package"], None, (str, type(None))
                )
            # SQL NULL means the capture predates selector recording. JSON null means
            # the selector was inspected and absent; an object is the captured tree.
            if row["selector"] is not None:
                intent["selector"] = self._load_json_field(
                    row_id,
                    "selector",
                    row["selector"],
                    None,
                    (dict, type(None)),
                )
            if row["clip_data"] is not None:
                intent["clipData"] = self._load_json_field(
                    row_id, "clip_data", row["clip_data"], None, (dict, type(None))
                )
            if row["capture_metadata"] is not None:
                metadata = self._load_json_field(
                    row_id, "capture_metadata", row["capture_metadata"],
                    {"extrasMeta": {"error": "Capture metadata unavailable in project"}}, dict,
                )
                intent.update({key: metadata[key] for key in _CAPTURE_METADATA_KEYS if key in metadata})
                if metadata.get("emptyMimeType") is True and row["mime_type"] == "":
                    intent["mimeType"] = ""
            entries.append({
                "id": row_id,
                "timestamp": row["timestamp"],
                "class": row["class"],
                "method": row["method"],
                "intent": intent,
                "stackTrace": self._load_json_field(row_id, "stack_trace", row["stack_trace"], [], list),
                "pendingIntentFlags": row["pending_intent_flags"],
                "outcome": row["outcome"],
                "modification_error": row["modification_error"],
                "original_intent": self._load_json_field(
                    row_id,
                    "original_intent",
                    row["original_intent"],
                    None,
                    dict,
                ),
                "attackSurface": self._load_json_field(
                    row_id,
                    "attack_surface",
                    row["attack_surface"] if "attack_surface" in row.keys() else None,
                    {},
                    dict,
                ),
                **(capture_order(self._load_json_field(row_id, "capture_order", row["capture_order"], {}, dict))
                   if row["capture_order"] is not None else {}),
                **({"released_at": row["released_at"]} if row["released_at"] is not None else {}),
            })
        return entries

    def _load_json_field(
        self,
        row_id: int,
        field: str,
        raw_value,
        default,
        expected_type: type | tuple[type, ...],
    ):
        if raw_value in (None, ""):
            return copy.deepcopy(default)
        try:
            value = json.loads(raw_value)
        except (json.JSONDecodeError, TypeError):
            self.load_warnings.append(
                f"Invalid JSON in intents row #{row_id}, field '{field}'. Using a safe default."
            )
            return copy.deepcopy(default)
        if not isinstance(value, expected_type):
            self.load_warnings.append(
                f"Invalid JSON type in intents row #{row_id}, field '{field}'. Using a safe default."
            )
            return copy.deepcopy(default)
        return value

    # ------------------------------------------------------------------
    # Write
    # ------------------------------------------------------------------

    def save_intent(self, entry: dict) -> int:
        """Insert an intent row. Returns the DB-assigned id, or 0 if unavailable."""
        if self._conn is None:
            return 0
        with self._lock, self._conn:
            return self._write_intent(self._conn, entry)

    def retry_intent(self, entry: dict) -> int | None:
        """Save the current snapshot without waiting for a busy database."""
        if not self._lock.acquire(blocking=False):
            return None
        try:
            conn = self._require_connection()
            timeout = conn.execute("PRAGMA busy_timeout").fetchone()[0]
            conn.execute("PRAGMA busy_timeout=0")
            try:
                with conn:
                    return self._write_intent(conn, entry, update=entry["id"] > 0)
            finally:
                conn.execute(f"PRAGMA busy_timeout={timeout}")
        finally:
            self._lock.release()

    def _write_intent(self, conn, entry: dict, *, update=False) -> int:
        info = entry.get("intent") or {}
        order = capture_order(entry)
        columns = (
            "timestamp, class, method, action, component, data, mime_type, selector, clip_data, flags, "
            "categories, extras, stack_trace, pending_intent_flags, attack_surface, intent_package, "
            "capture_metadata, capture_order, outcome, original_intent, modification_error, released_at"
        )
        values = (
            entry.get("timestamp"),
            entry.get("class"),
            entry.get("method"),
            info.get("action"),
            info.get("component"),
            info.get("data"),
            _stored_mime_type(info),
            _stored_selector(info),
            _stored_clip_data(info),
            info.get("flags"),
            json.dumps(info.get("categories") or []),
            json.dumps(info.get("extras") or {}),
            json.dumps(entry.get("stackTrace") or []),
            entry.get("pendingIntentFlags"),
            json.dumps(entry["attackSurface"]) if entry.get("attackSurface") else None,
            _stored_package(info),
            _stored_capture_metadata(info),
            json.dumps(order) if order else None,
            entry.get("outcome"),
            json.dumps(entry["original_intent"]) if entry.get("original_intent") is not None else None,
            entry.get("modification_error"),
            entry.get("released_at"),
        )
        placeholders = ", ".join("?" for _ in values)
        if update:
            conn.execute(f"UPDATE intents SET ({columns}) = ({placeholders}) WHERE id=?", (*values, entry["id"]))
            row_id = entry["id"]
        else:
            row_id = conn.execute(f"INSERT INTO intents ({columns}) VALUES ({placeholders})", values).lastrowid
        if order:
            self._save_capture_order(conn, order["captureSequence"])
        return row_id

    def save_intercept_filters(self, filters: list) -> None:
        """Persist the intercept filter list to project_info."""
        self.set_info("intercept_filters", json.dumps(filters))

    def load_intercept_filters(self) -> list:
        """Return the saved intercept filter list, or [] if none."""
        return self._load_json_info("intercept_filters", [], list)

    def save_history_columns(self, visible: list) -> None:
        """Persist visible history column keys."""
        self.set_info("history_columns", json.dumps(visible))

    def load_history_columns(self) -> list | None:
        """Return saved visible column keys, or None if not set."""
        return self._load_json_info("history_columns", None, list)

    def save_history_column_widths(self, widths: dict) -> None:
        """Persist optional history column widths."""
        self.set_info("history_column_widths", json.dumps(normalize_history_column_widths(widths)))

    def load_history_column_widths(self) -> dict[str, int]:
        """Return saved history column widths, or {} if none."""
        return normalize_history_column_widths(self._load_json_info("history_column_widths", {}, dict))

    def save_monitor_event_columns(self, visible: list[str], widths: dict[str, int]) -> None:
        self.set_info("monitor_event_columns", json.dumps({"visible": visible, "widths": widths}))

    def load_monitor_event_columns(self) -> dict:
        return self._load_json_info("monitor_event_columns", {}, dict)

    def save_history_filters(self, filters: list) -> None:
        """Persist the history filter list to project_info."""
        self.set_info("history_filters", json.dumps(filters))

    def load_history_filters(self) -> list:
        """Return the saved history filter list, or [] if none."""
        return self._load_json_info("history_filters", [], list)

    def save_hook_config_path(self, path: str) -> None:
        """Persist the project-specific custom hook config path."""
        self.set_info("hook_config_path", path)

    def load_hook_config_path(self) -> str:
        """Return the saved project-specific custom hook config path."""
        return self.get_info("hook_config_path")

    def save_extra_script_path(self, path: str) -> None:
        """Persist the project-specific extra script path."""
        self.set_info("extra_script_path", path)

    def load_extra_script_path(self) -> str:
        """Return the saved project-specific extra script path."""
        return self.get_info("extra_script_path")

    def _load_json_info(self, key: str, default, expected_type: type):
        if self._conn is None:
            return default
        row = self._conn.execute(
            "SELECT value FROM project_info WHERE key=?",
            (key,),
        ).fetchone()
        if not row:
            return default
        try:
            value = json.loads(row[0])
        except (json.JSONDecodeError, TypeError):
            return default
        return value if isinstance(value, expected_type) else default

    def clear_intents(self) -> None:
        """Delete all rows from the intents table."""
        if self._conn is None:
            raise RuntimeError("Project database is unavailable")
        with self._lock, self._conn:
            self._save_observed_capture_order(self._conn)
            self._conn.execute("DELETE FROM intents")
            self._conn.execute("DELETE FROM provider_calls")

    def update_modified_intent(self, intent_id: int, original_info: dict, modified_info: dict) -> None:
        """Persist the modified intent fields and the original snapshot."""
        if intent_id is None:
            return
        with self._lock, self._require_connection() as conn:
            conn.execute(
                """UPDATE intents SET
                   action=?, component=?, data=?, mime_type=?, flags=?, categories=?, extras=?, original_intent=?, intent_package=?,
                   capture_metadata=?, selector=?, clip_data=?
                   WHERE id=?""",
                (
                    modified_info.get("action"),
                    modified_info.get("component"),
                    modified_info.get("data"),
                    _stored_mime_type(modified_info),
                    modified_info.get("flags"),
                    json.dumps(modified_info.get("categories") or []),
                    json.dumps(modified_info.get("extras") or {}),
                    json.dumps(original_info),
                    _stored_package(modified_info),
                    _stored_capture_metadata(modified_info),
                    _stored_selector(modified_info),
                    _stored_clip_data(modified_info),
                    intent_id,
                ),
            )

    def update_capture_metadata(self, intent_id: int, info: dict) -> None:
        """Refresh completeness markers without claiming the Intent was modified."""
        if intent_id is None:
            return
        with self._lock, self._require_connection() as conn:
            conn.execute(
                "UPDATE intents SET capture_metadata=? WHERE id=?",
                (_stored_capture_metadata(info), intent_id),
            )

    def update_modification_error(self, intent_id: int, error: str | None) -> None:
        if intent_id is None:
            return
        with self._lock, self._require_connection() as conn:
            conn.execute(
                "UPDATE intents SET modification_error=? WHERE id=?", (error, intent_id)
            )

    def update_outcome(self, intent_id: int, outcome: str) -> None:
        """Set the outcome ('forwarded' or 'dropped') for a stored intent."""
        if intent_id is None:
            return
        with self._lock, self._require_connection() as conn:
            conn.execute(
                "UPDATE intents SET outcome=? WHERE id=?",
                (outcome, intent_id),
            )

    def update_released_at(self, intent_id: int, milliseconds: int) -> None:
        with self._lock, self._require_connection() as conn:
            conn.execute("UPDATE intents SET released_at=? WHERE id=?", (milliseconds, intent_id))

    # ------------------------------------------------------------------
    # Properties
    # ------------------------------------------------------------------

    @property
    def path(self) -> str:
        return self._path

    @property
    def name(self) -> str | None:
        if self._conn is None:
            return None
        row = self._conn.execute(
            "SELECT value FROM project_info WHERE key='name'"
        ).fetchone()
        return row[0] if row else None
