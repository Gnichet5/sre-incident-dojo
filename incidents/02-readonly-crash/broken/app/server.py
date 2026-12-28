import json
import os
import sqlite3
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(os.environ.get("PORT", "8080"))
DB_PATH = os.environ.get("DB_PATH", "/app/data/orders.db")
DB_LOCK = threading.Lock()


def init_db() -> None:
    uid = os.getuid() if hasattr(os, "getuid") else -1
    print(f"inventory-api starting uid={uid} db_path={DB_PATH}", flush=True)
    db_dir = os.path.dirname(DB_PATH)
    if db_dir:
        os.makedirs(db_dir, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=5.0)
    try:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS items ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, "
            "name TEXT NOT NULL)"
        )
        conn.commit()
    finally:
        conn.close()


class InventoryHandler(BaseHTTPRequestHandler):
    def _send_json(self, status_code: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path == "/healthz":
            try:
                with DB_LOCK:
                    conn = sqlite3.connect(DB_PATH, timeout=5.0)
                    try:
                        conn.execute("SELECT 1").fetchone()
                    finally:
                        conn.close()
                uid = os.getuid() if hasattr(os, "getuid") else -1
                self._send_json(200, {"status": "ok", "db_path": DB_PATH, "uid": uid})
            except Exception as exc:
                self._send_json(500, {"status": "error", "detail": str(exc)})
            return

        if self.path == "/items":
            with DB_LOCK:
                conn = sqlite3.connect(DB_PATH, timeout=5.0)
                try:
                    rows = conn.execute("SELECT id, name FROM items ORDER BY id").fetchall()
                finally:
                    conn.close()
            items = [{"id": r[0], "name": r[1]} for r in rows]
            self._send_json(200, {"items": items})
            return

        self._send_json(404, {"error": "not_found", "path": self.path})

    def do_POST(self) -> None:
        if self.path != "/items":
            self._send_json(404, {"error": "not_found", "path": self.path})
            return

        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length > 0 else b"{}"
        try:
            data = json.loads(raw.decode("utf-8"))
        except json.JSONDecodeError:
            self._send_json(400, {"error": "invalid_json"})
            return

        name = str(data.get("name", "")).strip()
        if not name:
            self._send_json(400, {"error": "missing_name"})
            return

        with DB_LOCK:
            conn = sqlite3.connect(DB_PATH, timeout=5.0)
            try:
                cur = conn.execute("INSERT INTO items (name) VALUES (?)", (name,))
                conn.commit()
                item_id = cur.lastrowid
            finally:
                conn.close()

        self._send_json(200, {"id": item_id, "name": name, "status": "created"})


def main() -> None:
    try:
        init_db()
    except Exception as exc:
        print(f"FATAL: failed to initialize SQLite database at {DB_PATH}: {exc}", file=sys.stderr, flush=True)
        sys.exit(1)

    server = ThreadingHTTPServer(("0.0.0.0", PORT), InventoryHandler)
    print(f"inventory-api listening on 0.0.0.0:{PORT}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
