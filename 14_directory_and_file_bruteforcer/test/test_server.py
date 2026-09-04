#!/usr/bin/env python3
"""
Minimal local test target for the buster directory bruteforcer.

It serves known responses so you can verify buster reports the right hits:
  - Paths in OK_PATHS         -> 200
  - Paths in REDIRECT_PATHS   -> 301
  - Everything else           -> 404

Run:   python3 test/test_server.py
Then:  ./buster -l http://localhost:8000/ -w wordlist.txt
"""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOST = "127.0.0.1"
PORT = 8000

# These must match entries in wordlist.txt so buster actually probes them.
OK_PATHS = {"/", "/admin", "/login", "/config", "/robots.txt"}
REDIRECT_PATHS = {"/dashboard", "/api"}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        path = self.path.rstrip("/") or "/"

        if self.path in OK_PATHS or path in OK_PATHS:
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"OK\n")
        elif self.path in REDIRECT_PATHS or path in REDIRECT_PATHS:
            self.send_response(301)
            self.send_header("Location", "/")
            self.end_headers()
        else:
            self.send_response(404)
            self.end_headers()

    # Silence the default per-request logging to keep buster's output readable.
    def log_message(self, fmt, *args):
        pass


if __name__ == "__main__":
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    print(f"Test target running at http://{HOST}:{PORT}/")
    print(f"  200 paths: {sorted(OK_PATHS)}")
    print(f"  301 paths: {sorted(REDIRECT_PATHS)}")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping test server.")
        server.shutdown()
