import os
import sys

BACKEND_DIR = os.path.dirname(os.path.abspath(__file__))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from app import application as _flask_app  # noqa: E402


class PrefixFixMiddleware:
    """Restore /api prefix when cPanel/Phusion Passenger mounts the app at /api and strips it."""

    def __init__(self, wsgi_app):
        self.wsgi_app = wsgi_app

    def __call__(self, environ, start_response):
        script_name = environ.get("SCRIPT_NAME", "").rstrip("/")
        path_info = environ.get("PATH_INFO", "")
        request_uri = environ.get("REQUEST_URI", "").split("?", 1)[0]

        if script_name == "/api" and not path_info.startswith("/api"):
            environ["PATH_INFO"] = "/api" + (path_info if path_info.startswith("/") else "/" + path_info)
            environ["SCRIPT_NAME"] = ""
        elif request_uri.startswith("/api/") and not path_info.startswith("/api"):
            environ["PATH_INFO"] = "/api" + (path_info if path_info.startswith("/") else "/" + path_info)
        elif request_uri == "/api" and path_info in ("", "/"):
            environ["PATH_INFO"] = "/api"

        return self.wsgi_app(environ, start_response)


application = PrefixFixMiddleware(_flask_app)
