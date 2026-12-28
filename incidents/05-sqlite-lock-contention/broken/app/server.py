import datetime
import json
import os
import sqlite3
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(os.environ.get("PORT", "8080"))
DB_PATH = os.environ.get("DB_PATH", "/tmp/orders.db")
ALLOWED_JOURNAL_MODES = {"DELETE", "WAL", "TRUNCATE", "PERSIST", "MEMORY", "OFF"}
RAW_JOURNAL_MODE = os.environ.get("SQLITE_JOURNAL_MODE", "DELETE").strip().upper()
SQLITE_JOURNAL_MODE = RAW_JOURNAL_MODE if RAW_JOURNAL_MODE in ALLOWED_JOURNAL_MODES else "DELETE"
SQLITE_BUSY_TIMEOUT_MS = max(0, int(os.environ.get("SQLITE_BUSY_TIMEOUT_MS", "1")))
WRITE_HOLD_MS = max(0, int(os.environ.get("WRITE_HOLD_MS", "40")))


def open_connection() -> sqlite3.Connection:
    timeout_s = max(0.001, SQLITE_BUSY_TIMEOUT_MS / 1000.0)
    conn = sqlite3.connect(DB_PATH, timeout=timeout_s, isolation_level=None)
    conn.execute(f"PRAGMA busy_timeout = {SQLITE_BUSY_TIMEOUT_MS}")
    return conn


def init_db() -> None:
    db_dir = os.path.dirname(DB_PATH)
    if db_dir:
        os.makedirs(db_dir, exist_ok=True)
    conn = open_connection()
    try:
        mode = conn.execute(f"PRAGMA journal_mode = {SQLITE_JOURNAL_MODE}").fetchone()[0]
        conn.execute("PRAGMA synchronous = NORMAL")
        conn.execute(
            "CREATE TABLE IF NOT EXISTS events ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, "
            "payload TEXT NOT NULL, "
            "created_at TEXT NOT NULL)"
        )
        print(
            f"events-api initialized db={DB_PATH} journal_mode={mode} "
            f"busy_timeout_ms={SQLITE_BUSY_TIMEOUT_MS} write_hold_ms={WRITE_HOLD_MS}",
            flush=True,
        )
    finally:
        conn.close()


class EventsHandler(BaseHTTPRequestHandler):
    def _send_json(self, status_code: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path == "/healthz":
            self._send_json(
                200,
                {
                    "status": "ok",
                    "journal_mode": SQLITE_JOURNAL_MODE.lower(),
                    "busy_timeout_ms": SQLITE_BUSY_TIMEOUT_MS,
                },
            )
            return

        if self.path == "/stats":
            conn = open_connection()
            try:
                mode = str(conn.execute("PRAGMA journal_mode").fetchone()[0]).lower()
                count = int(conn.execute("SELECT COUNT(*) FROM events").fetchone()[0])
            except sqlite3.OperationalError as exc:
                self._send_json(500, {"error": "sqlite_error", "detail": str(exc)})
                return
            finally:
                conn.close()

            self._send_json(
                200,
                {
                    "journal_mode": mode,
                    "busy_timeout_ms": SQLITE_BUSY_TIMEOUT_MS,
                    "events_count": count,
                    "write_hold_ms": WRITE_HOLD_MS,
                },
            )
            return

        self._send_json(404, {"error": "not_found", "path": self.path})

    def do_POST(self) -> None:
        if self.path != "/events":
            self._send_json(404, {"error": "not_found", "path": self.path})
            return

        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length > 0 else b"{}"
        try:
            body_text = raw.decode("utf-8")
            json.loads(body_text)
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json(400, {"error": "invalid_json"})
            return

        conn = open_connection()
        in_tx = False
        try:
            conn.execute("BEGIN IMMEDIATE")
            in_tx = True
            if WRITE_HOLD_MS > 0:
                time.sleep(WRITE_HOLD_MS / 1000.0)
            now = datetime.datetime.now(datetime.timezone.utc).isoformat()
            cur = conn.execute(
                "INSERT INTO events (payload, created_at) VALUES (?, ?)",
                (body_text, now),
            )
            conn.execute("COMMIT")
            in_tx = False
            row_id = cur.lastrowid
        except sqlite3.OperationalError as exc:
            if in_tx:
                try:
                    conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
            print(f"ERROR sqlite write failed: {exc}", file=sys.stderr, flush=True)
            self._send_json(500, {"error": "sqlite_lock_error", "detail": str(exc)})
            return
        finally:
            conn.close()

        self._send_json(201, {"id": row_id, "status": "created"})


def main() -> None:
    init_db()
    server = ThreadingHTTPServer(("0.0.0.0", PORT), EventsHandler)
    print(f"events-api listening on 0.0.0.0:{PORT}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
