"""`python -m server` starts the platform on http://127.0.0.1:5000 (development server).

For a real deployment use gunicorn instead (see Dockerfile.server). For a
one-window demo with everything set up, use `python -m demo`.
"""
from werkzeug.serving import WSGIRequestHandler

from .app import create_app

# HTTP/1.1 keeps connections open between requests (see demo_apis.serve).
WSGIRequestHandler.protocol_version = "HTTP/1.1"
# 127.0.0.1: reachable from this PC only. threaded: one thread per request.
create_app().run(host="127.0.0.1", port=5000, threaded=True)
