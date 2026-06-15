from __future__ import annotations

import hashlib
from pathlib import Path


def sha256_file(path: str) -> str:
    if not path:
        return ""
    file_path = Path(path).expanduser()
    if not file_path.is_file():
        return ""
    digest = hashlib.sha256()
    try:
        with file_path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                digest.update(chunk)
    except OSError:
        return ""
    return digest.hexdigest()
