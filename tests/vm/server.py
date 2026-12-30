"""Receives the results of the virtual machine: PUT /name saves the body as <folder>/name and prints it."""
import http.server, pathlib, sys

folder = pathlib.Path(sys.argv[1])

class Handler(http.server.BaseHTTPRequestHandler):
    def do_PUT(self):
        name = pathlib.PurePosixPath(self.path).name
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        (folder / name).write_bytes(body)
        if name != "alive":  # the heartbeat: only its time counts, see run.sh
            print(f"\n##### {name}\n" + body.decode("utf-8-sig", "replace").strip(), flush=True)
        self.send_response(204)
        self.end_headers()

    def log_message(self, *args):
        pass

http.server.ThreadingHTTPServer(("127.0.0.1", 8099), Handler).serve_forever()
