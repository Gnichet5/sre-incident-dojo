import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(os.environ.get("PORT", "8080"))


class DegradedMetricsHandler(BaseHTTPRequestHandler):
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
            self._send_json(200, {"status": "degraded", "service": "orders-api", "dojo_service_up": 0})
            return

        if path == "/metrics":
            lines = [
                "# HELP dojo_service_up Availability gauge for orders-api (0=degraded, 1=healthy)",
                "# TYPE dojo_service_up gauge",
                'dojo_service_up{job="orders-api",env="lab"} 0',
                "# HELP dojo_http_errors_total Total HTTP 5xx errors observed on orders-api",
                "# TYPE dojo_http_errors_total counter",
                'dojo_http_errors_total{job="orders-api"} 42',
                "",
            ]
            body = "\n".join(lines).encode("utf-8")
            try:
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass
            return

        self._send_json(404, {"error": "not_found", "path": path})


def main() -> None:
    server = ThreadingHTTPServer(("0.0.0.0", PORT), DegradedMetricsHandler)
    print(f"degraded orders-api metrics exporter listening on 0.0.0.0:{PORT}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
