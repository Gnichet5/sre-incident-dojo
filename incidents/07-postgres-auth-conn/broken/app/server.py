import json
import os
import subprocess
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(os.environ.get("PORT", "8080"))
PGHOST = os.environ.get("PGHOST", "db")
PGPORT = os.environ.get("PGPORT", "5432")
PGUSER = os.environ.get("PGUSER", "orders_admin")
PGPASSWORD = os.environ.get("PGPASSWORD", "wrong_password_123")
PGDATABASE = os.environ.get("PGDATABASE", "orders_staging")


def run_psql(sql: str) -> tuple[bool, str, str]:
    env = dict(os.environ)
    env["PGPASSWORD"] = PGPASSWORD
    env["PGCONNECT_TIMEOUT"] = "3"
    cmd = [
        "psql",
        "-X",
        "-q",
        "-t",
        "-A",
        "-h",
        PGHOST,
        "-p",
        PGPORT,
        "-U",
        PGUSER,
        "-d",
        PGDATABASE,
        "-v",
        "ON_ERROR_STOP=1",
        "-c",
        sql,
    ]
    try:
        proc = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=5, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        err = f"psql execution error: {exc}"
        print(f"[ERROR] {err}", file=sys.stderr, flush=True)
        return False, "", err

    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or f"psql exited with code {proc.returncode}").strip()
        print(
            f"[ERROR] PostgreSQL query failed (host={PGHOST} db={PGDATABASE} user={PGUSER}): {err}",
            file=sys.stderr,
            flush=True,
        )
        return False, "", err
    return True, proc.stdout.strip(), ""


class OrdersDbHandler(BaseHTTPRequestHandler):
    def _send_json(self, status_code: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        try:
            self.send_response(status_code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]

        if path == "/healthz":
            self._send_json(200, {"status": "alive", "service": "orders-api"})
            return

        if path == "/readyz":
            ok, out, err = run_psql("SELECT current_database() || '|' || current_user;")
            if not ok:
                self._send_json(
                    503,
                    {
                        "status": "not_ready",
                        "database": "error",
                        "pg_host": PGHOST,
                        "pg_port": PGPORT,
                        "pg_user": PGUSER,
                        "pg_database": PGDATABASE,
                        "error": err,
                    },
                )
                return
            self._send_json(
                200,
                {
                    "status": "ready",
                    "database": "ok",
                    "connection": out,
                },
            )
            return

        if path == "/api/orders":
            sql = (
                "SELECT COALESCE(json_agg(row_to_json(t)), '[]'::json)::text "
                "FROM ("
                "SELECT id, order_code, customer_code, status, amount_cents "
                "FROM orders ORDER BY id"
                ") t;"
            )
            ok, out, err = run_psql(sql)
            if not ok:
                self._send_json(
                    503,
                    {
                        "error": "database_unavailable",
                        "detail": err,
                    },
                )
                return
            try:
                orders = json.loads(out) if out else []
            except json.JSONDecodeError as exc:
                self._send_json(500, {"error": "invalid_db_json", "detail": str(exc)})
                return
            self._send_json(200, {"status": "ok", "count": len(orders), "orders": orders})
            return

        self._send_json(404, {"error": "not_found", "path": path})


def main() -> None:
    server = ThreadingHTTPServer(("0.0.0.0", PORT), OrdersDbHandler)
    print(
        f"orders-api listening on 0.0.0.0:{PORT} (target pg={PGHOST}:{PGPORT}/{PGDATABASE} user={PGUSER})",
        flush=True,
    )
    server.serve_forever()


if __name__ == "__main__":
    main()
