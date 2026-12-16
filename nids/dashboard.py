"""Serve the dashboard, for this computer only.

It listens on 127.0.0.1, so other devices on the network can't open it.
"""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

WEB = Path(__file__).with_name("web")
FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/dashboard.css": ("dashboard.css", "text/css; charset=utf-8"),
    "/dashboard.js": ("dashboard.js", "text/javascript; charset=utf-8"),
}


def our_names(port):
    """The Host values a browser sends for this dashboard."""
    names = {f"127.0.0.1:{port}", f"localhost:{port}"}
    if port == 80:  # browsers leave out the usual port
        names |= {"127.0.0.1", "localhost"}
    return names


def make_handler(monitor):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            # A hostile website could point its own name at 127.0.0.1 to read
            # this page. Its requests would carry its name, so check for ours.
            if self.headers.get("Host") not in our_names(
                    self.server.server_port):
                self.send_error(403)
            elif self.path == "/api/state":
                self.reply(json.dumps(monitor.snapshot()).encode(),
                           "application/json")
            elif self.path in FILES:
                name, kind = FILES[self.path]
                self.reply((WEB / name).read_bytes(), kind)
            else:
                self.send_error(404)

        def reply(self, body, kind):
            self.send_response(200)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            # Only our own files may run. Alerts contain attackers' text.
            self.send_header("Content-Security-Policy", "default-src 'self'")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            pass  # keep the terminal for alerts

    return Handler


def start_dashboard(monitor, port):
    """Start serving in the background and return the server."""
    server = ThreadingHTTPServer(("127.0.0.1", port), make_handler(monitor))
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server
