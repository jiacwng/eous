# Gives a path past the Windows length limit its extended-length form, for opening only.

from __future__ import annotations

import os
import sys
from pathlib import Path

WINDOWS_PATH_LIMIT = 260
EXTENDED = "\\\\?\\"


def long_path(path: Path) -> Path:
    if sys.platform != "win32":
        return path
    full = os.path.abspath(path)
    if len(full) < WINDOWS_PATH_LIMIT or full.startswith(EXTENDED):
        return path
    if full.startswith("\\\\"):
        return Path(EXTENDED + "UNC\\" + full[2:])
    return Path(EXTENDED + full)
