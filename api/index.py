"""Vercel Python Function adapter for the existing HTTP API.

SQLite is placed in /tmp because the function filesystem is read-only. This is
only suitable for preview use: /tmp is ephemeral and does not provide durable,
shared account, task, or payment storage. Use a managed database before launch.
"""
from __future__ import annotations

import os
import tempfile
from pathlib import Path

os.environ.setdefault("A2A_DB_PATH", str(Path(tempfile.gettempdir()) / "a2a-offerwall-preview.sqlite3"))

import app as application

application.init_db()


class handler(application.Handler):
    server_version = "A2AOfferwallPreview/1.0"

    def log_message(self, fmt, *args):
        return

