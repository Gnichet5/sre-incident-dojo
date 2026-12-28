import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(os.environ.get("PORT", "8080"))


class PaymentsGatewayHandler(BaseHTTPRequestHandler):
    def _send_json(self, status_code: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path == "/healthz":
            self._send_json(200, {"status": "healthy", "service": "payments-gateway"})
            return

        if self.path == "/api/secure":
            proto = self.headers.get("X-Forwarded-Proto", "").strip().lower()
            if proto != "https":
                self._send_json(
                    403,
                    {
                        "error": "insecure_transport",
                        "message": "HTTPS required behind TLS-terminating proxy (expected X-Forwarded-Proto: https)",
                        "received_proto": proto or None,
                    },
                )
                return
            self._send_json(
                200,
                {
                    "status": "authorized",
                    "tls_terminated_at_proxy": True,
                    "forwarded_for": self.headers.get("X-Forwarded-For", ""),
                    "host": self.headers.get("Host", ""),
                },
            )
            return

        self._send_json(404, {"error": "not_found", "path": self.path})


def main() -> None:
    server = ThreadingHTTPServer(("0.0.0.0", PORT), PaymentsGatewayHandler)
    print(f"payments-gateway listening on 0.0.0.0:{PORT}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
