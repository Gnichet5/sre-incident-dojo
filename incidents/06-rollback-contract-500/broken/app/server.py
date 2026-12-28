import json
import os
import re
import sqlite3
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(os.environ.get("PORT", "8080"))
DB_PATH = os.environ.get("DB_PATH", "/tmp/orders_rollback.db")
APP_VERSION = os.environ.get("APP_VERSION", "v1").strip().lower()
ALLOW_EM_SEPARACAO_WRITE = (
    os.environ.get("ALLOW_EM_SEPARACAO_WRITE", "true").strip().lower()
    in {"1", "true", "yes", "on"}
)

LEGACY_STATUSES = {"CRIADO", "PAGO", "ENVIADO", "ENTREGUE", "CANCELADO"}
EXPANDED_STATUSES = LEGACY_STATUSES | {"EM_SEPARACAO"}
DB_LOCK = threading.Lock()

SEED_ORDERS = [
    (1001, "Cliente Alpha", "EM_SEPARACAO"),
    (1002, "Cliente Beta", "PAGO"),
    (1003, "Cliente Gama", "ENTREGUE"),
]

ORDER_GET_RE = re.compile(r"^/pedidos/(\d+)$")
ORDER_STATUS_POST_RE = re.compile(r"^/pedidos/(\d+)/status$")


def init_db() -> None:
    db_dir = os.path.dirname(DB_PATH)
    if db_dir:
        os.makedirs(db_dir, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=5.0)
    try:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS pedidos ("
            "id INTEGER PRIMARY KEY, "
            "customer TEXT NOT NULL, "
            "status TEXT NOT NULL)"
        )
        for order_id, customer, status in SEED_ORDERS:
            conn.execute(
                "INSERT OR IGNORE INTO pedidos (id, customer, status) VALUES (?, ?, ?)",
                (order_id, customer, status),
            )
        conn.commit()
    finally:
        conn.close()


def serialize_order(order_id: int, customer: str, status: str) -> dict:
    if APP_VERSION == "v1":
        if status not in LEGACY_STATUSES:
            raise ValueError(f"Unknown status {status}")
        return {
            "id": order_id,
            "customer": customer,
            "status": status,
            "app_version": APP_VERSION,
        }

    # v1.1+ backward-compatible reader: handles EM_SEPARACAO and unknown future states safely
    known = status in EXPANDED_STATUSES
    return {
        "id": order_id,
        "customer": customer,
        "status": status,
        "app_version": APP_VERSION,
        "compat_reader": True,
        "known_status": known,
    }


class RollbackOrdersHandler(BaseHTTPRequestHandler):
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
                    "app_version": APP_VERSION,
                    "allow_em_separacao_write": ALLOW_EM_SEPARACAO_WRITE,
                },
            )
            return

        if self.path == "/pedidos":
            with DB_LOCK:
                conn = sqlite3.connect(DB_PATH, timeout=5.0)
                try:
                    rows = conn.execute("SELECT id, customer, status FROM pedidos ORDER BY id").fetchall()
                finally:
                    conn.close()
            try:
                orders = [serialize_order(r[0], r[1], r[2]) for r in rows]
            except ValueError as exc:
                print(f"ERROR GET /pedidos failed: ValueError: {exc}", file=sys.stderr, flush=True)
                self._send_json(
                    500,
                    {
                        "error": "internal_server_error",
                        "detail": f"ValueError: {exc}",
                        "app_version": APP_VERSION,
                    },
                )
                return
            self._send_json(200, {"orders": orders})
            return

        match = ORDER_GET_RE.match(self.path)
        if match:
            order_id = int(match.group(1))
            with DB_LOCK:
                conn = sqlite3.connect(DB_PATH, timeout=5.0)
                try:
                    row = conn.execute(
                        "SELECT id, customer, status FROM pedidos WHERE id = ?",
                        (order_id,),
                    ).fetchone()
                finally:
                    conn.close()
            if row is None:
                self._send_json(404, {"error": "order_not_found", "id": order_id})
                return
            try:
                payload = serialize_order(row[0], row[1], row[2])
            except ValueError as exc:
                print(
                    f"ERROR GET /pedidos/{order_id} failed: ValueError: {exc}",
                    file=sys.stderr,
                    flush=True,
                )
                self._send_json(
                    500,
                    {
                        "error": "internal_server_error",
                        "detail": f"ValueError: {exc}",
                        "app_version": APP_VERSION,
                    },
                )
                return
            self._send_json(200, payload)
            return

        self._send_json(404, {"error": "not_found", "path": self.path})

    def do_POST(self) -> None:
        match = ORDER_STATUS_POST_RE.match(self.path)
        if not match:
            self._send_json(404, {"error": "not_found", "path": self.path})
            return

        order_id = int(match.group(1))
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length > 0 else b"{}"
        try:
            data = json.loads(raw.decode("utf-8"))
        except json.JSONDecodeError:
            self._send_json(400, {"error": "invalid_json"})
            return

        new_status = str(data.get("status", "")).strip().upper()
        if not new_status:
            self._send_json(400, {"error": "missing_status"})
            return

        if new_status == "EM_SEPARACAO" and not ALLOW_EM_SEPARACAO_WRITE:
            self._send_json(
                400,
                {
                    "error": "status_disabled_by_feature_flag",
                    "message": (
                        "Writes for EM_SEPARACAO are blocked during rollback stabilization "
                        "(ALLOW_EM_SEPARACAO_WRITE=false)"
                    ),
                },
            )
            return

        if new_status not in EXPANDED_STATUSES:
            self._send_json(
                400,
                {
                    "error": "invalid_status",
                    "allowed_statuses": sorted(LEGACY_STATUSES),
                },
            )
            return

        with DB_LOCK:
            conn = sqlite3.connect(DB_PATH, timeout=5.0)
            try:
                cur = conn.execute(
                    "UPDATE pedidos SET status = ? WHERE id = ?",
                    (new_status, order_id),
                )
                conn.commit()
                updated = cur.rowcount
            finally:
                conn.close()

        if updated == 0:
            self._send_json(404, {"error": "order_not_found", "id": order_id})
            return

        self._send_json(
            200,
            {
                "id": order_id,
                "status": new_status,
                "updated": True,
                "app_version": APP_VERSION,
            },
        )


def main() -> None:
    init_db()
    print(
        f"orders-api listening on 0.0.0.0:{PORT} app_version={APP_VERSION} "
        f"allow_em_separacao_write={ALLOW_EM_SEPARACAO_WRITE}",
        flush=True,
    )
    server = ThreadingHTTPServer(("0.0.0.0", PORT), RollbackOrdersHandler)
    server.serve_forever()


if __name__ == "__main__":
    main()
