import argparse
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def message() -> str:
    return "Northlift example"


class Handler(BaseHTTPRequestHandler):
    structured: bool = False

    def do_GET(self) -> None:
        if self.path != "/":
            if self.structured:
                print(json.dumps({"event": "request-missed", "status": 404}), flush=True)
            self.send_error(404)
            return
        body = message().encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--serve", action="store_true")
    parser.add_argument("--structured", action="store_true")
    args = parser.parse_args()
    if args.serve:
        Handler.structured = args.structured
        with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
            if args.structured:
                print(json.dumps({"event": "ready", "port": server.server_port}), flush=True)
            else:
                print(f"Example ready at http://127.0.0.1:{server.server_port}", flush=True)
            server.serve_forever()
    else:
        print(message())
