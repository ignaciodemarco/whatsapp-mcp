"""Optional KEY=VALUE settings file read when the server starts.

Some MCP clients rewrite their own config file and hand servers only a short
allowlist of environment variables, so a setting placed in the client config can
silently disappear. A `.env` file next to main.py is not managed by any client.

Values already in the process environment win, so client config still overrides
the file. The file is read in main's startup block, after the other modules were
imported: it covers settings read per request or at startup (for example
WHATSAPP_EXCLUDE_ARCHIVED_CHATS and WHATSAPP_MCP_TRANSPORT), not paths that
whatsapp.py resolves at import time (WHATSAPP_DB_PATH, WHATSMEOW_DB_PATH,
WHATSAPP_API_URL), which must still come from the client config.
"""

from __future__ import annotations

import os
from pathlib import Path

_QUOTES = ("'", '"')


def load_env_file(path: str | os.PathLike[str]) -> list[str]:
    """Set each KEY=VALUE from `path` that is not already set; return the keys set.

    Blank lines, `#` comments, lines without `=`, and lines with an empty key are
    skipped. An optional leading `export ` is accepted and one pair of matching
    quotes around the value is removed. A missing or unreadable file is a no-op.
    """
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError:
        return []

    applied: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        if key.startswith("export "):
            key = key[len("export ") :].strip()
        if not key:
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in _QUOTES:
            value = value[1:-1]
        if key in os.environ:
            continue
        os.environ[key] = value
        applied.append(key)
    return applied
