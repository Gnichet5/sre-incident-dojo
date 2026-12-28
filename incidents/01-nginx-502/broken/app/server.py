import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(os.environ.get("PORT", "8080"))

ORDERS = [
    {"id": "ORD-101", "item": "cloud-backup-plan", "status": "PAID", "amount_brl": 149.90},
    {"id": "ORD-102", "item": "observability-addon", "status": "PROCESSING", "amount_brl": 89.00},
    {"id": "ORD-103", "item": "managed-dns-zone", "status": "PAID", "amount_brl": 39.50},
]


class OrdersHandler(BaseHTTPRequestHandler):
    def _send_json(self, status_code: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path == "/healthz":
            self._send_json(200, {"status": "ok", "service": "orders-backend", "port": PORT})
            return
        if self.path == "/api/orders":
            self._send_json(200, {"service": "orders-backend", "orders": ORDERS})
            return
        self._send_json(404, {"error": "not_found", "path": self.path})


def main() -> None:
    server = ThreadingHTTPServer(("0.0.0.0", PORT), OrdersHandler)
    print(f"orders-backend listening on 0.0.0.0:{PORT}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
