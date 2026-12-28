import json
import os
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(os.environ.get("PORT", "8080"))
REPORT_SLEEP_S = float(os.environ.get("REPORT_SLEEP_S", "1.4"))
MIN_IMPORT_BYTES = 3000


class ReportsHandler(BaseHTTPRequestHandler):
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
            self._send_json(200, {"status": "ok", "service": "reports-api"})
            return

        if path == "/api/report":
            time.sleep(REPORT_SLEEP_S)
            self._send_json(200, {"report": "ready", "duration_s": REPORT_SLEEP_S})
            return

        self._send_json(404, {"error": "not_found", "path": path})

    def do_POST(self) -> None:
        path = self.path.split("?", 1)[0]

        if path == "/api/import":
            try:
                content_length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                self._send_json(400, {"error": "invalid_content_length"})
                return

            raw_body = self.rfile.read(max(0, content_length))
            if len(raw_body) < MIN_IMPORT_BYTES:
                self._send_json(
                    400,
                    {
                        "error": "payload_too_small",
                        "min_bytes": MIN_IMPORT_BYTES,
                        "received_bytes": len(raw_body),
                    },
                )
                return

            try:
                parsed = json.loads(raw_body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                self._send_json(400, {"error": "invalid_json", "detail": str(exc)})
                return

            if not isinstance(parsed, (dict, list)):
                self._send_json(400, {"error": "json_root_must_be_object_or_array"})
                return

            self._send_json(201, {"status": "imported", "imported_bytes": len(raw_body)})
            return

        self._send_json(404, {"error": "not_found", "path": path})


def main() -> None:
    server = ThreadingHTTPServer(("0.0.0.0", PORT), ReportsHandler)
    print(f"reports-api listening on 0.0.0.0:{PORT} (report_sleep_s={REPORT_SLEEP_S})", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
