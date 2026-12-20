"""The attacker's look-alike site for the real-time phishing test (FR-C2).

It copies each page of our own service over HTTP and forwards what the victim submits to
that same service at once, keeping any session cookie it gets back. It listens on 127.0.0.1
only and can only forward to the test service given to it."""
import threading
from contextlib import contextmanager
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx


@dataclass
class PhishingSite:
    port: int = 0
    stolen: list[str] = field(default_factory=list)        # Cookie header values taken from the service
    forwarded: list[tuple[str, int]] = field(default_factory=list)   # (path, status of the service)


@contextmanager
def phishing_site(target_base_url: str):
    site = PhishingSite()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _forward(self, method: str):
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            headers = {"Content-Type": self.headers.get("Content-Type", "application/json")}
            # a new client each time: the relay sends only what this request carried
            with httpx.Client(base_url=target_base_url, timeout=30) as upstream:
                r = upstream.request(method, self.path, content=body, headers=headers)
                if r.cookies:
                    site.stolen.append("; ".join(f"{k}={v}" for k, v in r.cookies.items()))
            if method == "POST":
                site.forwarded.append((self.path, r.status_code))
            self.send_response(r.status_code)
            self.send_header("Content-Type", r.headers.get("content-type", "text/plain"))
            self.send_header("Content-Length", str(len(r.content)))
            self.end_headers()
            self.wfile.write(r.content)

        def do_GET(self):
            self._forward("GET")

        def do_POST(self):
            self._forward("POST")

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    site.port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield site
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=10)
