import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(os.environ.get("PORT", "8080"))
COUNTER_LOCK = threading.Lock()
REQUESTS_TOTAL = 1


class MetricsAppHandler(BaseHTTPRequestHandler):
    def _send_json(self, status_code: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        global REQUESTS_TOTAL

        if self.path == "/healthz":
            self._send_json(200, {"status": "ok", "service": "orders-app"})
            return

        if self.path == "/orders":
            with COUNTER_LOCK:
                REQUESTS_TOTAL += 1
                total = REQUESTS_TOTAL
            self._send_json(200, {"status": "ok", "orders_requests_total": total})
            return

        if self.path == "/metrics":
            with COUNTER_LOCK:
                total = REQUESTS_TOTAL
            lines = [
                "# HELP dojo_orders_requests_total Total HTTP order requests handled by orders-app",
                "# TYPE dojo_orders_requests_total counter",
                f"dojo_orders_requests_total {total}",
                "# HELP dojo_orders_up Orders application availability gauge",
                "# TYPE dojo_orders_up gauge",
                "dojo_orders_up 1",
                "",
            ]
            body = "\n".join(lines).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        self._send_json(404, {"error": "not_found", "path": self.path})


def main() -> None:
    server = ThreadingHTTPServer(("0.0.0.0", PORT), MetricsAppHandler)
    print(f"orders-app metrics server listening on 0.0.0.0:{PORT}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
