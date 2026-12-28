import json
import os
import re
import subprocess
import sys
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

PORT = int(os.environ.get("PORT", "8080"))
PGHOST = os.environ.get("PGHOST", "db")
PGPORT = os.environ.get("PGPORT", "5432")
PGUSER = os.environ.get("PGUSER", "audit_app")
PGPASSWORD = os.environ.get("PGPASSWORD", "dojo_pg_secret_08")
PGDATABASE = os.environ.get("PGDATABASE", "orders_audit_db")

CUSTOMER_CODE_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
INDEX_SCAN_TYPES = {"Index Scan", "Index Only Scan", "Bitmap Index Scan"}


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
        proc = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=10, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        err = f"psql execution error: {exc}"
        print(f"[ERROR] {err}", file=sys.stderr, flush=True)
        return False, "", err

    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or f"psql exited with code {proc.returncode}").strip()
        print(f"[ERROR] PostgreSQL query failed: {err}", file=sys.stderr, flush=True)
        return False, "", err
    return True, proc.stdout.strip(), ""


def _walk_plan_nodes(node: dict[str, Any], collected: list[dict[str, Any]]) -> None:
    collected.append(node)
    children = node.get("Plans")
    if isinstance(children, list):
        for child in children:
            if isinstance(child, dict):
                _walk_plan_nodes(child, collected)


def inspect_explain_plan(plan_payload: Any) -> dict[str, Any]:
    if not isinstance(plan_payload, list) or not plan_payload or not isinstance(plan_payload[0], dict):
        raise ValueError("Unexpected EXPLAIN JSON root structure")
    top = plan_payload[0]
    root_plan = top.get("Plan")
    if not isinstance(root_plan, dict):
        raise ValueError("Missing Plan node in EXPLAIN JSON")

    nodes: list[dict[str, Any]] = []
    _walk_plan_nodes(root_plan, nodes)

    node_types = [str(n.get("Node Type", "")) for n in nodes]
    has_seq_scan = any(
        n.get("Node Type") == "Seq Scan" and n.get("Relation Name") in ("orders_audit", None)
        for n in nodes
    )
    indexes_used = [
        str(n["Index Name"])
        for n in nodes
        if isinstance(n.get("Index Name"), str) and n["Index Name"]
    ]
    plan_uses_index = (not has_seq_scan) and any(nt in INDEX_SCAN_TYPES for nt in node_types)
    exec_ms = float(top.get("Execution Time", 0.0))

    primary_scan = "Seq Scan" if has_seq_scan else (
        next((nt for nt in node_types if nt in INDEX_SCAN_TYPES), node_types[0] if node_types else "Unknown")
    )
    return {
        "has_seq_scan": has_seq_scan,
        "plan_uses_index": plan_uses_index,
        "plan_node_type": primary_scan,
        "plan_nodes": node_types,
        "indexes_used": indexes_used,
        "execution_time_ms": round(exec_ms, 3),
    }


class OrdersAuditHandler(BaseHTTPRequestHandler):
    def _send_json(self, status_code: int, payload: dict[str, Any]) -> None:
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
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path

        if path == "/healthz":
            self._send_json(200, {"status": "alive", "service": "orders-audit-api"})
            return

        if path == "/readyz":
            ok, out, err = run_psql("SELECT COUNT(*) FROM orders_audit;")
            if not ok:
                self._send_json(503, {"status": "not_ready", "database": "error", "error": err})
                return
            try:
                rows = int(out)
            except ValueError:
                self._send_json(503, {"status": "not_ready", "database": "error", "error": f"invalid count: {out}"})
                return
            if rows < 30000:
                self._send_json(
                    503,
                    {"status": "seeding", "database": "initializing", "rows": rows},
                )
                return
            self._send_json(200, {"status": "ready", "database": "ok", "rows": rows})
            return

        if path == "/api/orders/search":
            params = urllib.parse.parse_qs(parsed.query)
            customer_code = params.get("customer_code", ["CUST-0042"])[0].strip()
            if not CUSTOMER_CODE_RE.fullmatch(customer_code):
                self._send_json(400, {"error": "invalid_customer_code", "customer_code": customer_code})
                return

            explain_sql = (
                "EXPLAIN (ANALYZE, FORMAT JSON) "
                "SELECT id, customer_code, status, amount_cents, created_at "
                "FROM orders_audit "
                f"WHERE customer_code = '{customer_code}' "
                "ORDER BY created_at DESC "
                "LIMIT 20;"
            )
            ok, explain_out, err = run_psql(explain_sql)
            if not ok:
                self._send_json(503, {"error": "database_unavailable", "detail": err})
                return

            try:
                plan_info = inspect_explain_plan(json.loads(explain_out))
            except (json.JSONDecodeError, ValueError) as exc:
                self._send_json(500, {"error": "explain_parse_error", "detail": str(exc)})
                return

            if plan_info["has_seq_scan"] or not plan_info["plan_uses_index"]:
                print(
                    f"[WARN] slow_query_guardrail: Seq Scan on orders_audit for customer_code={customer_code} "
                    f"(execution_time_ms={plan_info['execution_time_ms']})",
                    flush=True,
                )
                self._send_json(
                    503,
                    {
                        "error": "slow_query_guardrail",
                        "plan_node_type": plan_info["plan_node_type"],
                        "plan_nodes": plan_info["plan_nodes"],
                        "has_seq_scan": plan_info["has_seq_scan"],
                        "plan_uses_index": plan_info["plan_uses_index"],
                        "execution_time_ms": plan_info["execution_time_ms"],
                        "hint": "Run EXPLAIN ANALYZE on orders_audit and create a B-Tree index on (customer_code, created_at DESC)",
                    },
                )
                return

            data_sql = (
                "SELECT COALESCE(json_agg(row_to_json(t)), '[]'::json)::text "
                "FROM ("
                "SELECT id, customer_code, status, amount_cents, created_at "
                "FROM orders_audit "
                f"WHERE customer_code = '{customer_code}' "
                "ORDER BY created_at DESC "
                "LIMIT 20"
                ") t;"
            )
            ok_rows, rows_out, err_rows = run_psql(data_sql)
            if not ok_rows:
                self._send_json(503, {"error": "database_unavailable", "detail": err_rows})
                return
            try:
                orders = json.loads(rows_out) if rows_out else []
            except json.JSONDecodeError as exc:
                self._send_json(500, {"error": "invalid_db_json", "detail": str(exc)})
                return

            self._send_json(
                200,
                {
                    "customer_code": customer_code,
                    "plan_uses_index": plan_info["plan_uses_index"],
                    "has_seq_scan": plan_info["has_seq_scan"],
                    "plan_node_type": plan_info["plan_node_type"],
                    "plan_nodes": plan_info["plan_nodes"],
                    "indexes_used": plan_info["indexes_used"],
                    "execution_time_ms": plan_info["execution_time_ms"],
                    "count": len(orders),
                    "orders": orders,
                },
            )
            return

        self._send_json(404, {"error": "not_found", "path": path})


def main() -> None:
    server = ThreadingHTTPServer(("0.0.0.0", PORT), OrdersAuditHandler)
    print(f"orders-audit-api listening on 0.0.0.0:{PORT} (pg={PGHOST}:{PGPORT}/{PGDATABASE})", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
