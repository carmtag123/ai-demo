#!/usr/bin/env python3
# Tiny HTTP server that serves files from the ./mock directory.
# Run it with: python3 serve_vendor.py &
# It will listen on 0.0.0.0:8080 and serve vendor_page.html plus any other mock assets.

import http.server
import socketserver
import pathlib
import sys

PORT = 8080
WEB_ROOT = pathlib.Path(__file__).parent / "mock"

class Handler(http.server.SimpleHTTPRequestHandler):
    def translate_path(self, path):
        # Serve files from the mock directory irrespective of request path.
        rel_path = pathlib.Path(path.lstrip("/"))
        return WEB_ROOT / rel_path

Handler.directory = str(WEB_ROOT)

with socketserver.TCPServer(("0.0.0.0", PORT), Handler) as httpd:
    print(f"Serving mock files at http://localhost:{PORT}")
    httpd.serve_forever()
