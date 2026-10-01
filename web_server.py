"""Local web server that renders the takeover page on port 80."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from config import REDIRECT_PAGE


def http_server():
    """Serve REDIRECT_PAGE for any plain-HTTP request. Blocks forever."""
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(REDIRECT_PAGE)))
            self.end_headers()
            self.wfile.write(REDIRECT_PAGE)

        do_POST = do_HEAD = do_GET

        def log_message(self, *args):
            pass  # don't spam the console

    try:
        ThreadingHTTPServer(("0.0.0.0", 80), Handler).serve_forever()
    except Exception as e:
        print(f"[!] HTTP server error: {e}")
