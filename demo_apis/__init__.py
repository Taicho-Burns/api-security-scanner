"""Two small demo APIs used to test and demonstrate the scanner, plus helpers
to run a web app on this PC (used by the demo APIs, the one-command demo and
the tests)."""
from __future__ import annotations

import socket
import threading


def _keep_alive() -> None:
    """Make Werkzeug's development server speak HTTP/1.1.

    By default it speaks HTTP/1.0, which closes the connection after every
    response. The scanner reuses one connection for the whole scan, so
    HTTP/1.1 makes a scan noticeably faster, especially on Windows where
    opening a local connection is slow."""
    from werkzeug.serving import WSGIRequestHandler   # imported here: only needed when serving

    WSGIRequestHandler.protocol_version = "HTTP/1.1"


def serve(app, port: int) -> None:
    """Run an app in the foreground on 127.0.0.1 (until Ctrl+C)."""
    _keep_alive()
    app.run(host="127.0.0.1", port=port, threaded=True)


def port_is_free(port: int, host: str = "127.0.0.1") -> bool:
    """True if nothing is listening on host:port yet.

    Two tests, because operating systems differ: on Windows a second program
    can sometimes bind a port that is already in use, so we also try to
    connect, which succeeds only if something is already listening there."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        if s.connect_ex((host, port)) == 0:   # 0 = connected: the port is taken
            return False
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        try:
            s.bind((host, port))   # binding fails if another program owns the port
        except OSError:
            return False
    return True


class BackgroundServer:
    """Run a web app in a background thread, for the demo launcher and tests.

    port=0 asks the operating system for any free port; the chosen one is in
    .port / .url afterwards."""

    def __init__(self, app, port: int = 0, host: str = "127.0.0.1"):
        """Start serving `app` right away; see .url for where."""
        from werkzeug.serving import make_server

        _keep_alive()
        self.server = make_server(host, port, app, threaded=True)
        self.port = self.server.server_port
        self.url = f"http://{host}:{self.port}"
        # daemon=True: the thread never keeps Python running after the main program ends.
        # poll_interval: how often the loop checks for stop(); 0.1 s makes stopping quick.
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.1},
                                       daemon=True)
        self.thread.start()

    def stop(self) -> None:
        """Stop serving and release the port."""
        self.server.shutdown()
        self.server.server_close()
